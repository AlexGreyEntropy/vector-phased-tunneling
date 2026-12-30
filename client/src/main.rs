// the vt command: it creates a Vector account on Edgenet with one of the four post-quantum keys, funds it and withdraws from it.
// Every transaction goes out as a V2 transaction paid by the payer key, and vt waits until Edgenet has finalized it.
// Each key is made on this machine and stored in a file only its owner can read, and an existing key file is never replaced.
// The accounts a tunnel names are created only when they must sign, and each one moves to a new key in the transaction it signs.
// With vt tunnel recover the recovery account names a new key 4, once the start of the new address has been typed back.


use std::{
    fs::{OpenOptions, Permissions},
    future::Future,
    io::{Error as IoError, ErrorKind, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    str::FromStr,
    task::Poll,
    time::{Duration, Instant},
};



use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use solana_address::{address, Address};
use solana_instruction::Instruction;
use solana_quicknet::{round_at, Proof};
use solana_rpc_client::nonblocking::rpc_client::RpcClient;
use solana_rpc_client_api::request::RpcRequest;
use vector_signer::{
    create_withdraw_instruction, fetch_vector_account, Account, Options, VectorAccount,
    DEFAULT_VALID_SLOTS, ID as VECTOR,
};
use vector_tunneling_client::{
    ask,
    chain::{self, ChainFile, CHAIN_LEN},
    drand, keys,
    moment::{self, Next},
    ops,
    party::{self, key_path, named, party, Party},
    peer::{self, Door, Joined, Link, Message, Moved, Ready, Role, Start},
    policy, prepare, sealed,
    store::{first_holding, per_transaction, Held, Slot},
    v2,
};
use vector_tunneling_sdk::{
    program::{approve, chain_seed},
    Identity, Path as Way, Stage, Tunnel, Update, POOL,
};
use zeroize::Zeroizing;


type Error = Box<dyn std::error::Error + Send + Sync>;


// A step that is still running, so several of them can go on side by side.
type Running<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;



const USAGE: &str = "usage: vt <address | account create | account fund <lamports> | withdraw <lamports>> --scheme <mldsa44 | falcon512 | mayo2 | xmss> [--cosign <scheme>], or vt tunnel";


enum Action {
    Address,
    Create,
    Fund(u64),
    Withdraw(u64),
}


struct Ctx {
    rpc: RpcClient,
    payer: SigningKey,
    payer_address: Address,
}



#[tokio::main(flavor = "current_thread")]
async fn main() {
    let ended = run(std::env::args().skip(1).collect()).await;
    sealed::forget_all();
    if let Err(error) = ended {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}


async fn run(args: Vec<String>) -> Result<(), Error> {
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.first() == Some(&"tunnel") {
        let (home, ctx) = context()?;
        return tunnel(&ctx, &home, args.split_off(1)).await;
    }
    let scheme = take_flag(&mut args, "--scheme")?.ok_or(USAGE)?;
    let cosign = take_flag(&mut args, "--cosign")?;
    let action = match args.as_slice() {
        ["address"] => Action::Address,
        ["account", "create"] => Action::Create,
        ["account", "fund", lamports] => Action::Fund(lamports.parse()?),
        ["withdraw", lamports] => Action::Withdraw(lamports.parse()?),
        _ => return Err(USAGE.into()),
    };
    let (home, ctx) = context()?;
    let mut folders = vec![home.clone()];
    if cosign.is_some() {
        if let Ok(other) = std::env::var("VT_COSIGNER_HOME") {
            folders.push(PathBuf::from(other));
        }
    }
    unlock(&folders)?;
    if let Action::Withdraw(lamports) = &action {
        for folder in &folders {
            policy::check(folder, *lamports, &ctx.payer_address)?;
        }
    }
    let creating = matches!(action, Action::Create);
    let first = account(scheme, &home, creating)?;
    let second = match cosign {
        // The co-signer's keys sit in a folder of their own, so a scheme can sign beside itself.
        Some(scheme) => {
            let home = PathBuf::from(
                std::env::var("VT_COSIGNER_HOME")
                    .map_err(|_| "set VT_COSIGNER_HOME to the folder of the co-signer's keys")?,
            );
            Some(account(scheme, &home, false)?)
        }
        None => None,
    };
    act(&ctx, first, second, &action).await
}


fn context() -> Result<(PathBuf, Ctx), Error> {
    let home = folder("VT_HOME")?;
    let payer = payer_key(
        &std::env::var("VT_PAYER").map_err(|_| "set VT_PAYER to the payer's keypair file")?,
    )?;
    let ctx = Ctx {
        rpc: RpcClient::new(
            std::env::var("VT_RPC").unwrap_or_else(|_| "https://edgenet.solana.com".into()),
        ),
        payer_address: Address::new_from_array(payer.verifying_key().to_bytes()),
        payer,
    };
    Ok((home, ctx))
}


fn folder(name: &str) -> Result<PathBuf, Error> {
    Ok(PathBuf::from(
        std::env::var(name).map_err(|_| format!("set {name} to a folder of keys"))?,
    ))
}



fn take_flag<'a>(args: &mut Vec<&'a str>, flag: &str) -> Result<Option<&'a str>, Error> {
    let Some(at) = args.iter().position(|arg| *arg == flag) else {
        return Ok(None);
    };
    let value = *args.get(at + 1).ok_or(USAGE)?;
    args.drain(at..at + 2);
    Ok(Some(value))
}


// The key of an account that is no tunnel's, kept in `home` under the file name of its scheme.
fn account(scheme: &str, home: &Path, creating: bool) -> Result<Party, Error> {
    let at = named(scheme).ok_or(USAGE)?;
    Ok(party(at, &key_path(at, home, ""), creating)?)
}



// What every scheme does the same way. A transaction with a key that signs only once never gets a finite expiry, as Blueshift's SDK asks.
async fn act(ctx: &Ctx, first: Party, second: Option<Party>, action: &Action) -> Result<(), Error> {
    match action {
        Action::Address => println!("{}", first.address),
        Action::Create => {
            println!("vector account {}", first.address);
            if fetch_vector_account(&ctx.rpc, &first.address).await.is_ok() {
                println!("it is already created");
                return Ok(());
            }
            // each Initialize in a transaction of its own, as Blueshift's harness sends them.
            for initialize in first.show(&ctx.payer_address, &first.address)? {
                land(ctx, &[initialize]).await?;
            }
            let account = fetch_vector_account(&ctx.rpc, &first.address).await?;
            println!("created, nonce {}", hex(&account.nonce));
        }
        Action::Fund(lamports) => {
            land(
                ctx,
                &[ops::fund(&ctx.payer_address, &first.address, *lamports)],
            )
            .await?;
        }
        Action::Withdraw(lamports) => {
            let parties: Vec<Party> = std::iter::once(first).chain(second).collect();
            let mut before = vec![];
            for party in &parties {
                before.push(fetch_vector_account(&ctx.rpc, &party.address).await?.nonce);
            }
            let valid_until = expiry(ctx, parties.iter().any(|party| party.one_time)).await?;
            let withdraw =
                create_withdraw_instruction(&parties[0].address, &ctx.payer_address, *lamports);
            let addresses: Vec<Address> = parties.iter().map(|party| party.address).collect();
            let mut signers = vec![];
            for (party, nonce) in parties.into_iter().zip(&before) {
                let approval = party.approval(&party.address, *nonce)?;
                signers.push((approval, party.sign));
            }
            let options = Options {
                before: &[],
                after: &[],
                valid_until,
            };
            let instructions =
                prepare::execute(signers, &ctx.payer_address, &[withdraw], &options)?;
            land(ctx, &instructions).await?;
            for (address, nonce) in addresses.iter().zip(&before) {
                let after = fetch_vector_account(&ctx.rpc, address).await?;
                println!(
                    "{address} nonce moved from {} to {}",
                    hex(nonce),
                    hex(&after.nonce)
                );
            }
        }
    }
    Ok(())
}


// the last slot a transaction is valid in: none at all with a key that signs only so many times, else the window the SDK gives after `slot`.
fn valid_until(one_time: bool, slot: u64) -> u64 {
    match one_time {
        true => u64::MAX,
        false => slot + DEFAULT_VALID_SLOTS,
    }
}


async fn expiry(ctx: &Ctx, one_time: bool) -> Result<u64, Error> {
    let slot = match one_time {
        true => 0,
        false => ctx.rpc.get_slot().await?,
    };
    Ok(valid_until(one_time, slot))
}



async fn land(ctx: &Ctx, instructions: &[Instruction]) -> Result<(), Error> {
    land_with(ctx, instructions, v2::COMPUTE_LIMIT).await
}


/// Sends one V2 transaction and waits until it is finalized, then prints what Edgenet says about it.
/// Two transactions with the same instructions get different compute limits, so Edgenet takes them as two.
async fn land_with(ctx: &Ctx, instructions: &[Instruction], compute: u32) -> Result<(), Error> {
    let tx = compiled(ctx, instructions, compute).await?;
    let signature: String = ctx
        .rpc
        .send(
            RpcRequest::SendTransaction,
            json!([STANDARD.encode(&tx), { "encoding": "base64", "preflightCommitment": "confirmed" }]),
        )
        .await?;
    println!("sent {signature} ({} bytes)", tx.len());
    finalized(ctx, &signature).await.map(|_| ())
}


// the V2 transaction of `instructions` with the newest finalized blockhash, paid and signed by the payer.
async fn compiled(ctx: &Ctx, instructions: &[Instruction], compute: u32) -> Result<Vec<u8>, Error> {
    let latest: Value = ctx
        .rpc
        .send(
            RpcRequest::GetLatestBlockhash,
            json!([{ "commitment": "finalized" }]),
        )
        .await?;
    let blockhash = latest["value"]["blockhash"]
        .as_str()
        .ok_or("no blockhash")?;
    let blockhash = Address::from_str(blockhash)
        .map_err(|_| "a blockhash that is not 32 bytes")?
        .to_bytes();
    Ok(v2::compile(
        &ctx.payer,
        instructions,
        compute,
        v2::LOADED_DATA_LIMIT,
        blockhash,
    )?)
}


// waits until the transaction `signature` is finalized, prints what Edgenet says about it and gives the slot it landed in.
async fn finalized(ctx: &Ctx, signature: &str) -> Result<u64, Error> {
    for _ in 0..120 {
        let statuses: Value = ctx
            .rpc
            .send(
                RpcRequest::GetSignatureStatuses,
                json!([[signature], { "searchTransactionHistory": true }]),
            )
            .await?;
        let status = &statuses["value"][0];
        if !status["err"].is_null() {
            return Err(format!("{signature} failed: {}", status["err"]).into());
        }
        if status["confirmationStatus"] == "finalized" {
            let landed: Value = ctx
                .rpc
                .send(
                    RpcRequest::GetTransaction,
                    json!([signature, { "encoding": "json", "commitment": "finalized", "maxSupportedTransactionVersion": 2 }]),
                )
                .await?;
            let meta = &landed["meta"];
            println!(
                "finalized in slot {} fee {} compute {}",
                landed["slot"], meta["fee"], meta["computeUnitsConsumed"]
            );
            for line in meta["logMessages"].as_array().into_iter().flatten() {
                println!("  {}", line.as_str().unwrap_or_default());
            }
            return landed["slot"].as_u64().ok_or_else(unread);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(format!("{signature} was not finalized in 60 seconds").into())
}


///the newest slot the RPC node has processed.
async fn newest(ctx: &Ctx) -> Result<u64, Error> {
    Ok(ctx
        .rpc
        .send(RpcRequest::GetSlot, json!([{ "commitment": "processed" }]))
        .await?)
}



// Whether the account at `address` holds another nonce than `nonce` by the newest slot, so the transaction it signed at that nonce has landed.
async fn advanced(ctx: &Ctx, address: &Address, nonce: &[u8; 32]) -> Result<bool, Error> {
    let reply: Value = ctx
        .rpc
        .send(
            RpcRequest::GetAccountInfo,
            json!([address.to_string(), { "encoding": "base64", "commitment": "processed" }]),
        )
        .await?;
    let data = reply["value"]["data"][0]
        .as_str()
        .ok_or("no such account")?;
    let data = STANDARD.decode(data)?;
    Ok(data.first_chunk::<32>() != Some(nonce))
}


// Sends a step's `instructions` aimed at its slot window: once the newest slot is the window's first slot minus 1, without the RPC's preflight and with no retries by the RPC.
// While the step has not landed the same instructions go again for the next window, up to moment::TRIES windows. It gives the slot the step landed in and how many slots after its window opened, or nothing if it missed every window.
#[allow(clippy::too_many_arguments)]
async fn aimed(
    ctx: &Ctx,
    instructions: &[Instruction],
    x: u64,
    span: u32,
    late: u32,
    step: u8,
    tunnel: &Address,
    nonce: &[u8; 32],
) -> Result<Option<(u64, u64)>, Error> {
    let mut start = moment::window(newest(ctx).await? + 1, x, span);
    for tried in 1..=moment::TRIES {
        while newest(ctx).await? + 1 < start {
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        let tx = compiled(ctx, instructions, v2::COMPUTE_LIMIT).await?;
        let signature: String = ctx
            .rpc
            .send(
                RpcRequest::SendTransaction,
                json!([STANDARD.encode(&tx), { "encoding": "base64", "skipPreflight": true, "maxRetries": 0 }]),
            )
            .await?;
        println!("sent {signature} ({} bytes)", tx.len());
        let end = start + u64::from(late);
        // Once the window is over by the newest slot, the tunnel's nonce tells whether the step landed in it.
        let landed = loop {
            let statuses: Value = ctx
                .rpc
                .send(
                    RpcRequest::GetSignatureStatuses,
                    json!([[signature], { "searchTransactionHistory": true }]),
                )
                .await?;
            let status = &statuses["value"][0];
            if let Some(slot) = status["slot"].as_u64() {
                let inside = slot <= end && vector_tunneling_sdk::in_window(slot, x, span, late);
                match (status["err"].is_null(), inside) {
                    (true, _) => break true,
                    (false, true) => {
                        return Err(format!("{signature} failed: {}", status["err"]).into())
                    }
                    (false, false) => break false,
                }
            }
            if newest(ctx).await? > end {
                break advanced(ctx, tunnel, nonce).await?;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        };
        if landed {
            let slot = finalized(ctx, &signature).await?;
            let span = u64::from(span);
            return Ok(Some((slot, (slot % span + span - x % span) % span)));
        }
        let next = moment::window((end + 1).max(newest(ctx).await? + 1), x, span);
        if tried < moment::TRIES {
            println!("{}", moment::again(step, end, next));
        }
        start = next;
    }
    Ok(None)
}


// The payer key file is the usual Solana keypair file: 64 numbers, the secret then the public key.
fn payer_key(path: &str) -> Result<SigningKey, Error> {
    let bytes: Vec<u8> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let pair: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "the payer file does not hold 64 bytes")?;
    let key = SigningKey::from_keypair_bytes(&pair)
        .map_err(|_| "the payer file's two halves do not match")?;
    Ok(key)
}



fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}


//runs the steps side by side and gives their results in the order they were given.
async fn side_by_side<T>(mut running: Vec<Running<'_, T>>) -> Vec<T> {
    let mut done: Vec<Option<T>> = running.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        for (step, result) in running.iter_mut().zip(&mut done) {
            if result.is_none() {
                if let Poll::Ready(value) = step.as_mut().poll(context) {
                    *result = Some(value);
                }
            }
        }
        match done.iter().all(Option::is_some) {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }
    })
    .await;
    done.into_iter().flatten().collect()
}



/// The account of the ledger's clock.
const CLOCK: Address = address!("SysvarC1ock11111111111111111111111111111111");



// the tunnel's numbers: a round opens it with a chance of 1 in 16, and the first step has 3 rounds to land.
// Each later step lands in a slot drawn out of every 32 or the 8 slots after it, and an action lives 20 rounds.
const ODDS: u64 = 16;
const WINDOW: u32 = 3;
const SPAN: u32 = 32;
const LATE: u32 = 8;
const LIFE: u32 = 20;



const TUNNEL_USAGE: &str = "usage: vt tunnel <create [--with <file>] [--key4 winternitz] [--recovery winternitz] | join | fund <lamports> | moment <lamports> | finish <lamports> | manual <lamports> [--person1 <scheme>] [--person2 <scheme>] | recover [--person1 <scheme>] [--person2 <scheme>]> --people <1 | 2> [--as 1 [--connect <host:port>] | --as 2 [--listen <port>] --to <address>]";


// The folders of a tunnel's keys on this machine: each person's with the person's number, and key 4's if it is kept here.
// A person that is a program has no folder: only the program's address is known of it.
struct Homes {
    people: u8,
    persons: Vec<(u8, PathBuf)>,
    key4: Option<PathBuf>,
    programs: [Option<Address>; 2],
}



// the file beside the tunnel's identity that keeps the address of the program a person is.
fn program_file(saved: &Path, person: u8) -> PathBuf {
    saved.with_extension(format!("program{person}"))
}



/// where the two people are: both on this machine, or one here and the other on a machine of its own.
/// On the manual and recovery paths the two machines talk over a link. A moment needs none, so its commands name no host or port.
enum Side {
    Both,
    One { connect: Option<String> },
    Two { listen: Option<u16>, to: Address },
}


/// the flags of two machines: person 1's side connects, person 2's side listens, and person 2's side names the address it signs for.
fn side(args: &mut Vec<&str>, people: u8) -> Result<Side, Error> {
    let who = take_flag(args, "--as")?;
    let connect = take_flag(args, "--connect")?;
    let listen = take_flag(args, "--listen")?;
    let to = take_flag(args, "--to")?;
    match (who, connect, listen, to) {
        (None, None, None, None) => Ok(Side::Both),
        (Some("1"), connect, None, None) if people == 2 => Ok(Side::One {
            connect: connect.map(String::from),
        }),
        (Some("2"), None, listen, Some(to)) if people == 2 => Ok(Side::Two {
            listen: listen.map(str::parse).transpose()?,
            to: Address::from_str(to).map_err(|_| TUNNEL_USAGE)?,
        }),
        _ => Err(TUNNEL_USAGE.into()),
    }
}


// what the system says of a message that cannot be read.
fn unread() -> Error {
    IoError::from(ErrorKind::InvalidData).into()
}


// the tunnel commands. On one machine person 1's keys are in VT_HOME, person 2's in VT_COSIGNER_HOME, key 4's in VT_KEY4_HOME and the recovery account's in VT_RECOVERY_HOME.
//On two machines each person's keys are in the VT_HOME of its own machine, with key 4 and the recovery account on person 1's.
async fn tunnel(ctx: &Ctx, home: &Path, mut args: Vec<&str>) -> Result<(), Error> {
    let people: u8 = take_flag(&mut args, "--people")?
        .ok_or(TUNNEL_USAGE)?
        .parse()?;
    if !(1..=2).contains(&people) {
        return Err(TUNNEL_USAGE.into());
    }
    let wanted = [
        take_flag(&mut args, "--person1")?,
        take_flag(&mut args, "--person2")?,
    ];
    let with = take_flag(&mut args, "--with")?;
    // Key 4 and the recovery account start with an ML-DSA-44 key, or with a Winternitz key when the create command names one.
    let mut lasts = [0; 2];
    for (kind, flag) in lasts.iter_mut().zip([
        take_flag(&mut args, "--key4")?,
        take_flag(&mut args, "--recovery")?,
    ]) {
        *kind = match flag {
            None => 0,
            Some("winternitz") if args.as_slice() == ["create"] => party::WINTERNITZ,
            Some(_) => return Err(TUNNEL_USAGE.into()),
        };
    }
    let named = [
        take_flag(&mut args, "--program1")?,
        take_flag(&mut args, "--program2")?,
    ];
    // This vt names no person that is a program.
    if named.iter().any(Option::is_some) {
        return Err(moment::PROGRAMS.into());
    }
    let side = side(&mut args, people)?;
    let joins = args.as_slice() == ["join"];
    let creates = args.as_slice() == ["create"];
    let alone = matches!(side, Side::Both);
    if (joins || with.is_some()) && !(alone && people == 2) {
        return Err(TUNNEL_USAGE.into());
    }
    if with.is_some() && !creates {
        return Err(TUNNEL_USAGE.into());
    }
    // a person that is a program is named when the tunnel is created, and every later command reads its address from beside the tunnel's identity.
    let saved = home.join(format!("tunnel{people}.identity"));
    let mut programs = [None; 2];
    for (person, flag) in (1..).zip(named) {
        let file = program_file(&saved, person);
        programs[usize::from(person) - 1] = match flag {
            Some(address) if creates => Some(Address::from_str(address).map_err(|_| TUNNEL_USAGE)?),
            Some(_) => return Err(TUNNEL_USAGE.into()),
            None if !creates && file.exists() => {
                let kept: [u8; 32] = std::fs::read(&file)?.try_into().map_err(|_| unread())?;
                Some(Address::new_from_array(kept))
            }
            None => None,
        };
    }
    // a program stands for a person of the tunnel on one machine: it has no machine of its own, no join file and no second person without two people.
    let any = programs.iter().any(Option::is_some);
    if any && (!alone || joins || with.is_some() || (people == 1 && programs[1].is_some())) {
        return Err(TUNNEL_USAGE.into());
    }
    let keys = |person: u8| programs[usize::from(person) - 1].is_none();
    // The persons whose keys this machine holds. Funding uses no key and key 4's finish only key 4's, so they ask for no person's folder.
    let funds = matches!(args.as_slice(), ["fund", _]);
    let finishes = matches!(args.as_slice(), ["finish", _]);
    let persons = match (&side, people) {
        (Side::One { .. }, _) => vec![(1, home.to_path_buf())],
        (Side::Two { .. }, _) => vec![(2, home.to_path_buf())],
        (Side::Both, _) if funds || finishes => vec![],
        (Side::Both, 2) if joins => vec![(2, home.to_path_buf())],
        (Side::Both, 2) if with.is_some() => vec![(1, home.to_path_buf())],
        (Side::Both, _) => {
            let mut persons = vec![];
            if keys(1) {
                persons.push((1, home.to_path_buf()));
            }
            if people == 2 && keys(2) {
                persons.push((2, folder("VT_COSIGNER_HOME")?));
            }
            persons
        }
    };
    let homes = Homes {
        people,
        persons,
        key4: match (&side, joins || funds) {
            (Side::Two { .. }, _) | (_, true) => None,
            _ => Some(folder("VT_KEY4_HOME")?),
        },
        programs,
    };
    // The key folders of the command on this machine, each command opens them at its start, before anything is read from the ledger. Funding opens none.
    let mut folders: Vec<PathBuf> = homes.persons.iter().map(|(_, home)| home.clone()).collect();
    folders.extend(homes.key4.clone());
    if let Ok(recovery) = folder("VT_RECOVERY_HOME") {
        folders.push(recovery);
    }
    let opened = || unlock(&folders);

    match (args.as_slice(), &side) {
        (["create"], Side::Both) => {
            opened()?;
            create(ctx, &homes, &saved, with, lasts).await
        }
        (["join"], Side::Both) => {
            opened()?;
            join(&homes, home)
        }
        (["fund", lamports], Side::Both) => {
            let vector = Account::new(Tunnel::from_identity(std::fs::read(&saved)?));
            let fund = ops::fund(&ctx.payer_address, &vector.address(), lamports.parse()?);
            land(ctx, &[fund]).await
        }
        // Person 1's machine and a machine of both persons pay out to their payer, person 2's machine to the address it names.
        (["moment", lamports], Side::Both | Side::One { connect: None }) => {
            let to = ctx.payer_address;
            opened()?;
            moment(ctx, &homes, &saved, lamports.parse()?, &to).await
        }
        (["moment", lamports], Side::Two { listen: None, to }) => {
            opened()?;
            moment(ctx, &homes, &saved, lamports.parse()?, to).await
        }
        (["finish", lamports], Side::Both) => {
            opened()?;
            finish(ctx, &homes, &saved, lamports.parse()?).await
        }
        (["manual", lamports], Side::Both) => {
            opened()?;
            manual(ctx, &homes, &saved, &wanted, lamports.parse()?, None).await
        }
        (
            ["manual", lamports],
            Side::One {
                connect: Some(connect),
            },
        ) => {
            opened()?;
            manual(
                ctx,
                &homes,
                &saved,
                &wanted,
                lamports.parse()?,
                Some(connect),
            )
            .await
        }
        (
            ["manual", lamports],
            Side::Two {
                listen: Some(listen),
                to,
            },
        ) => {
            opened()?;
            manual_two(ctx, &homes, &saved, &wanted, lamports.parse()?, *listen, to).await
        }
        (["recover"], Side::Both) => {
            opened()?;
            recover(ctx, &homes, &saved, &wanted, None).await
        }
        (
            ["recover"],
            Side::One {
                connect: Some(connect),
            },
        ) => {
            opened()?;
            recover(ctx, &homes, &saved, &wanted, Some(connect)).await
        }
        (
            ["recover"],
            Side::Two {
                listen: Some(listen),
                to,
            },
        ) => {
            opened()?;
            recover_two(ctx, &homes, &saved, &wanted, *listen, to).await
        }
        _ => Err(TUNNEL_USAGE.into()),
    }
}


// Writes `bytes` to a file that only its owner can read. A file that is there is kept unless `replace`.
// A file that is replaced becomes its owner's alone too, whatever it was before, and a link in its place is refused.
fn keep(path: &Path, bytes: &[u8], replace: bool) -> Result<(), Error> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(replace)
        .truncate(replace)
        .create_new(!replace)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    Ok(file.sync_all()?)
}


// the key of the link between the two machines, kept beside the tunnel's identity on each of them.
// Person 2's side makes it with its join file, and person 1's side takes it from that file.
fn link_key(saved: &Path) -> Result<[u8; 32], Error> {
    link_of(&saved.with_extension("link"))
}


// The link key in the file at `path`, sealed with the key of its folder or plain from before.
fn link_of(path: &Path) -> Result<[u8; 32], Error> {
    let bytes = sealed::opened(path, std::fs::read(path)?, Some(32))?;
    bytes.try_into().map_err(|_| unread())
}



// opens every key folder of the command that is on this machine with one passphrase, or makes the first folder file of a folder.
// The passphrase is asked a second time only when a first folder file is made, and only once in a run.
fn unlock(folders: &[PathBuf]) -> Result<(), Error> {
    let mut found: Vec<PathBuf> = vec![];
    for folder in folders {
        if let Ok(folder) = std::fs::canonicalize(folder) {
            if folder.is_dir() && !found.contains(&folder) {
                found.push(folder);
            }
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    let passphrase = ask::passphrase(&found)?;
    let mut given: Option<Zeroizing<Vec<u8>>> = None;
    let mut again = || -> Result<Zeroizing<Vec<u8>>, sealed::Error> {
        if let Some(given) = &given {
            return Ok(given.clone());
        }
        let typed = match ask::terminal() {
            true => ask::hidden(ask::AGAIN)?,
            false => passphrase.clone(),
        };
        given = Some(typed.clone());
        Ok(typed)
    };
    for folder in &found {
        sealed::unlock(folder, &passphrase, &mut again)?;
    }
    Ok(())
}



// Before key 4 signs a payout: the amount and the receiver are shown, and only the receiver's first 8 characters typed back go on.
fn confirm_payout(lamports: u64, to: &Address) -> Result<(), Error> {
    let typed = ask::asked(&[
        format!("the tunnel pays {lamports} lamports to {to}"),
        String::from("type its first 8 characters to go on:"),
    ])?;
    match confirmed(to, &typed) {
        true => Ok(()),
        false => Err("not confirmed, nothing was sent".into()),
    }
}


// The folder of key 4's keys, which a machine that is only person 2's does not have.
fn key4_home(homes: &Homes) -> Result<&Path, Error> {
    homes.key4.as_deref().ok_or_else(|| TUNNEL_USAGE.into())
}


// Person 2's part before the tunnel exists, on its own machine: the first key of each of its four accounts, its chain and the key of the link.
// The addresses, the chain end and the link key go into a file for person 1 alone, and no key of an account leaves this machine.
fn join(homes: &Homes, home: &Path) -> Result<(), Error> {
    let people = homes.people;
    let mut accounts = [Address::default(); POOL];
    for (place, account) in accounts.iter_mut().enumerate() {
        *account = Slot::new(home, people, place as u32).first(place)?;
    }
    let path = home.join(format!("chain{people}"));
    let chain = match path.exists() {
        true => ChainFile::open(&path)?,
        false => ChainFile::create(&path)?,
    };
    //the link key is made once, so a second run writes the same file again.
    let kept = home.join(format!("tunnel{people}.link"));
    if !kept.exists() {
        sealed::write_new(&kept, &keys::random::<32>()?)?;
    }
    let joined = Joined {
        accounts,
        end: chain.end(),
        link: link_of(&kept)?,
    };
    // The file holds the link key, so it is its owner's alone like a key file.
    let file = home.join(format!("tunnel{people}.join"));
    keep(&file, &joined.to_bytes(), true)?;
    println!("{}", peer::wrote(&file));
    Ok(())
}



// Makes the first key of every account the tunnel names, one of each scheme for a person and for key 4 and the recovery account ML-DSA-44 or the Winternitz key the command names, and creates the tunnel account alone.
// None of the accounts it names is created, so none of their keys is on the ledger.
async fn create(
    ctx: &Ctx,
    homes: &Homes,
    saved: &Path,
    with: Option<&str>,
    lasts: [usize; 2],
) -> Result<(), Error> {
    let people = homes.people;
    let recovery = folder("VT_RECOVERY_HOME")?;
    let mut accounts = vec![];
    let mut ends = [[0; 32]; 2];
    for person in 1..=people {
        let n = usize::from(person) - 1;
        //a person that is a program: the four accounts the program speaks for, and the end of its public chain.
        // A wrong address would leave the tunnel with a person that can never sign, so it must be a program on the ledger...
        if let Some(program) = homes.programs[n] {
            if !executable(ctx, &program).await? {
                return Err(format!("{program} is not a program").into());
            }
            for tag in 0..POOL as u8 {
                accounts.push(party::program(&program, tag).address);
            }
            ends[n] = chain::value(&chain_seed(&program), CHAIN_LEN);
            continue;
        }
        let Some((_, home)) = homes.persons.iter().find(|(held, _)| *held == person) else {
            continue;
        };
        for place in 0..POOL {
            accounts.push(Slot::new(home, people, place as u32).first(place)?);
        }
        let path = home.join(format!("chain{people}"));
        let chain = match path.exists() {
            true => ChainFile::open(&path)?,
            false => ChainFile::create(&path)?,
        };
        ends[n] = chain.end();
    }
    //Person 2's accounts, chain end and link key come from its own machine, in the file vt tunnel join wrote there.
    if let Some(file) = with {
        let joined = Joined::from_bytes(&std::fs::read(file)?)?;
        accounts.extend(joined.accounts);
        ends[1] = joined.end;
        sealed::write_over(&saved.with_extension("link"), &joined.link)?;
    }
    let key4 = Slot::new(key4_home(homes)?, people, 0).first(lasts[0])?;
    accounts.push(Slot::new(&recovery, people, 0).first(lasts[1])?);
    if lasts.contains(&party::WINTERNITZ) {
        println!("{}", party::WINTERNITZ_ONCE);
    }
    let tunnel = Tunnel::new(
        0, ends, &key4, ODDS, WINDOW, SPAN, LATE, LIFE, people, &accounts,
    )?;
    let vector = Account::new(tunnel.clone());
    println!("tunnel account {}", vector.address());
    for (person, program) in (1..).zip(homes.programs) {
        if let Some(program) = program {
            keep(&program_file(saved, person), &program.to_bytes(), true)?;
        }
    }
    if fetch_vector_account(&ctx.rpc, &vector.address())
        .await
        .is_ok()
    {
        println!("it is already created");
        return Ok(());
    }
    if !saved.exists() {
        keep(saved, tunnel.identity_bytes(), false)?;
    }
    for initialize in ops::create(&ctx.payer_address, &vector)? {
        land(ctx, &[initialize]).await?;
    }
    println!("created, odds 1 in {ODDS}, window {WINDOW} rounds");
    Ok(())
}



// One account that signs with the tunnel: the key it holds now, which of the account's keys that is, and whether it can sign as it stands.
//Its keys are kept in a folder, or its key is a program, which is then named with the account's place among that program's accounts.
struct Signer {
    slot: Option<Slot>,
    address: Address,
    key: Party,
    n: u32,
    held: Held,
    complete: bool,
    program: Option<(Address, u8)>,
}



impl Signer {
    // the key the account moves to when it signs: the next one of its folder, or the same key again for a program's account.
    fn next(&self) -> Result<Party, Error> {
        match (&self.slot, self.program) {
            (Some(slot), _) => Ok(slot.next(self.n)?),
            (None, Some((program, tag))) => Ok(party::program(&program, tag)),
            (None, None) => Err(unread()),
        }
    }
}



// Whether `address` is a program on the ledger.
async fn executable(ctx: &Ctx, address: &Address) -> Result<bool, Error> {
    let reply: Value = ctx
        .rpc
        .send(
            RpcRequest::GetAccountInfo,
            json!([address.to_string(), { "encoding": "base64", "commitment": "finalized" }]),
        )
        .await?;
    Ok(reply["value"]["executable"] == true)
}



// The account of a person that is a program, as the ledger holds it now: the one at `place` among the program's four, which the tunnel names as `named`.
// `file` is where the program's address was read from.
async fn spoken(
    ctx: &Ctx,
    program: &Address,
    place: usize,
    named: &[u8; 32],
    file: &Path,
) -> Result<Signer, Error> {
    let key = party::program(program, place as u8);
    if key.address.as_array() != named {
        return Err(format!(
            "{} holds no key of the account the tunnel names",
            file.display()
        )
        .into());
    }
    let data = ledger(ctx, &key.address).await?;
    let held = match data.as_deref() {
        None => Held::Never,
        Some(data) if key.holds(data) => Held::Shown,
        Some(_) => Held::Hidden,
    };
    let nonce = data.as_deref().and_then(|data| data.first_chunk::<32>());
    let complete = held == Held::Shown && nonce.is_some_and(|nonce| *nonce != [0; 32]);
    Ok(Signer {
        slot: None,
        address: key.address,
        key,
        n: 0,
        held,
        complete,
        program: Some((*program, place as u8)),
    })
}


/// the account the tunnel names as `named`, whose keys `slot` keeps, as the ledger holds it now.
async fn signer(ctx: &Ctx, slot: Slot, named: &[u8; 32]) -> Result<Signer, Error> {
    if slot.kept() == 0 || slot.address()?.as_array() != named {
        return Err(format!(
            "{} holds no key of the account the tunnel names",
            slot.home().display()
        )
        .into());
    }
    let address = Address::new_from_array(*named);
    let data = ledger(ctx, &address).await?;
    let (n, key, held) = slot.current(data.as_deref())?;
    //a key signs once all of it is written, which the nonce of its account tells...
    let nonce = data.as_deref().and_then(|data| data.first_chunk::<32>());
    let complete = held == Held::Shown && nonce.is_some_and(|nonce| *nonce != [0; 32]);
    Ok(Signer {
        slot: Some(slot),
        address,
        key,
        n,
        held,
        complete,
        program: None,
    })
}



// What the ledger holds at `address`: nothing for an account that was never created.
async fn ledger(ctx: &Ctx, address: &Address) -> Result<Option<Vec<u8>>, Error> {
    let reply: Value = ctx
        .rpc
        .send(
            RpcRequest::GetAccountInfo,
            json!([address.to_string(), { "encoding": "base64", "commitment": "finalized" }]),
        )
        .await?;
    let value = &reply["value"];
    let Some(data) = value["data"][0].as_str() else {
        return Ok(None);
    };
    let data = STANDARD.decode(data)?;
    if data.is_empty() {
        return Ok(None);
    }
    if value["owner"] != VECTOR.to_string() {
        return Err(format!("{address} is not a vector account").into());
    }
    Ok(Some(data))
}


// Shows the account's key on the ledger unless it is complete there: its Initialize instructions, several in a transaction.
// The first transaction carries the key, so it lands before the others are sent side by side.
async fn show(ctx: &Ctx, account: &Signer) -> Result<(), Error> {
    if account.complete {
        return Ok(());
    }
    let all = account.key.show(&ctx.payer_address, &account.address)?;
    let mut transactions = all.chunks(per_transaction(account.key.scheme));
    if let Some(first) = transactions.next() {
        land(ctx, first).await?;
    }
    let mut rest: Vec<Running<'_, Result<(), Error>>> = vec![];
    for (n, transaction) in (1..).zip(transactions) {
        rest.push(Box::pin(land_with(ctx, transaction, v2::COMPUTE_LIMIT - n)));
    }
    for landed in side_by_side(rest).await {
        landed?;
    }
    Ok(())
}


// Proof that no Winternitz key among the signers has signed another transaction, which showing the signers asks for.
// Only `unspent` can make it, so a command cannot show its signers without the check.
mod spent {
    use super::{party, Error, Slot};

    pub struct Unspent(());

    // A Winternitz key that has signed stops the command before any account is shown, unless its record holds the tunnel's nonce now, since then the same transaction goes out again.
    pub fn unspent(winternitz: &[(Slot, u32, bool)], nonce: &[u8; 32]) -> Result<Unspent, Error> {
        for (slot, n, signed) in winternitz {
            if *signed && slot.noted(*n)?.map(|noted| noted.nonce) != Some(*nonce) {
                return Err(party::WINTERNITZ_SPENT.into());
            }
        }
        Ok(Unspent(()))
    }
}



use spent::{unspent, Unspent};


async fn show_all(ctx: &Ctx, accounts: &[Signer], _unspent: Unspent) -> Result<(), Error> {
    let mut showing: Vec<Running<'_, Result<(), Error>>> = vec![];
    for account in accounts {
        showing.push(Box::pin(show(ctx, account)));
    }
    for shown in side_by_side(showing).await {
        shown?;
    }
    Ok(())
}


// Moves an account whose key is on the ledger to its next key, signed by the account alone, so the key that was shown signs for nothing more.
// A key that was only partly written is completed first, since an account signs only once its key is whole.
async fn hide(ctx: &Ctx, slot: &Slot, named: &[u8; 32]) -> Result<(), Error> {
    let account = signer(ctx, slot.clone(), named).await?;
    if account.held != Held::Shown {
        return Ok(());
    }
    show(ctx, &account).await?;
    let nonce = fetch_vector_account(&ctx.rpc, &account.address)
        .await?
        .nonce;
    let moves = account
        .next()?
        .moves(&account.address, &ctx.payer_address)?;
    let options = Options {
        before: &[],
        after: &[],
        valid_until: expiry(ctx, account.key.one_time).await?,
    };
    let approval = account.key.approval(&account.address, nonce)?;
    // A Winternitz key's one signature goes to this move, so the record of a transaction it did not sign goes first.
    if holds_winternitz(&account) {
        slot.forget(account.n, account.key.signed)?;
    }
    let signers = vec![(approval, account.key.sign)];
    // a Winternitz key that refuses has signed a transaction of the tunnel that can no longer land.
    let instructions = match prepare::execute(signers, &ctx.payer_address, &[moves], &options) {
        Err(error) if party::refused(&error) => return Err(party::WINTERNITZ_SPENT.into()),
        instructions => instructions?,
    };
    land(ctx, &instructions).await?;
    println!(
        "{} moved to a new key, the key that was shown signs for nothing more",
        account.address
    );
    Ok(())
}



// The tunnel as the ledger holds it now, on the path the next transaction takes: its account and the bytes of its identity.
async fn open(ctx: &Ctx, saved: &Path, way: Way) -> Result<(Account<Tunnel>, Vec<u8>), Error> {
    let tunnel = Tunnel::from_identity(std::fs::read(saved)?);
    let address = Account::new(tunnel.clone()).address();
    let data = account_data(ctx, &address).await?;
    let held = data
        .get(VectorAccount::HEADER_LEN..)
        .ok_or("not a tunnel account")?;
    Identity::parse(&address, held).ok_or("not a tunnel account")?;
    Ok((
        Account::from_address(address, tunnel.on(way)),
        held.to_vec(),
    ))
}



// The accounts of the persons the tunnel names, each with the slot that keeps its keys.
fn persons(homes: &Homes, key: &Identity<'_>) -> Vec<(Slot, [u8; 32])> {
    let mut named = vec![];
    for (person, home) in &homes.persons {
        for (place, account) in key.person(*person).iter().enumerate() {
            named.push((Slot::new(home, homes.people, place as u32), *account));
        }
    }
    named
}



// Key 4 as the tunnel names it now, with the slot of key 4's folder that keeps its keys.
fn key4(homes: &Homes, key: &Identity<'_>) -> Result<(Slot, [u8; 32]), Error> {
    let home = key4_home(homes)?;
    let slot = Slot::holding(home, homes.people, key.key4)?.ok_or_else(|| {
        format!(
            "{} holds no key of the account the tunnel names",
            home.display()
        )
    })?;
    Ok((slot, *key.key4))
}



//the persons' accounts and key 4, which the moment and the manual path look at before they sign.
// A machine that is only person 2's looks at person 2's accounts alone.
fn usual(homes: &Homes, key: &Identity<'_>) -> Vec<(Slot, [u8; 32])> {
    let mut named = persons(homes, key);
    if homes.key4.is_none() {
        return named;
    }
    match key4(homes, key) {
        Ok(found) => named.push(found),
        Err(error) => println!("an account could not be moved: {error}"),
    }
    named
}


// before a command signs anything: every account in `named` whose key an earlier run left on the ledger moves to its next key.
async fn leftovers(ctx: &Ctx, named: &[(Slot, [u8; 32])]) {
    for (slot, account) in named {
        if let Err(error) = hide(ctx, slot, account).await {
            println!("an account could not be moved: {error}");
        }
    }
}



/// One transaction of the tunnel: every signer gets its next key, is shown, signs and moves to that key, and the tunnel withdraws `lamports` to the payer if any are given.
/// A program's account signs by the word of its program, which stands before the checks.
/// If it does not land, every signer whose key is on the ledger moves to its next key at once, but a program's account stays as it is, since it shows no secret, and nothing moves at all once a Winternitz key among the signers has signed.
async fn transact(
    ctx: &Ctx,
    signers: Vec<Signer>,
    tunnel: &Account<Tunnel>,
    update: Update,
    tunnel_sign: prepare::Sign<'static>,
    lamports: Option<u64>,
) -> Result<(), Error> {
    let named: Vec<(Slot, [u8; 32])> = signers
        .iter()
        .filter_map(|signer| Some((signer.slot.clone()?, signer.address.to_bytes())))
        .collect();
    let words: Vec<Instruction> = signers
        .iter()
        .filter_map(|signer| Some(approve(&signer.program?.0, &signer.address)))
        .collect();
    let winternitz: Vec<(Slot, u32, bool)> = signers
        .iter()
        .filter(|signer| holds_winternitz(signer))
        .filter_map(|signer| Some((signer.slot.clone()?, signer.n, signer.key.signed)))
        .collect();
    let named_key4 = recovery_key4(&update);
    let mut tunnel_nonce = None;
    let started = Instant::now();
    let sent = async {
        let mut run = vec![];
        if let Some(lamports) = lamports {
            run.push(create_withdraw_instruction(
                &tunnel.address(),
                &ctx.payer_address,
                lamports,
            ));
        }
        // The next key of each signer is made now, when it is known who signs, and only its hash goes into the transaction.
        for signer in &signers {
            let next = signer.next()?;
            run.push(next.moves(&signer.address, &ctx.payer_address)?);
        }
        let now = fetch_vector_account(&ctx.rpc, &tunnel.address())
            .await?
            .nonce;
        show_all(ctx, &signers, unspent(&winternitz, &now)?).await?;
        println!(
            "the signers are shown after {:.1} seconds",
            started.elapsed().as_secs_f64()
        );
        let one_time = signers.iter().any(|signer| signer.key.one_time);
        let mut approvals = vec![];
        for signer in signers {
            let nonce = fetch_vector_account(&ctx.rpc, &signer.address).await?.nonce;
            let approval = signer.key.approval(&signer.address, nonce)?;
            approvals.push((approval, signer.key.sign));
        }
        let read = fetch_vector_account(&ctx.rpc, &tunnel.address())
            .await?
            .nonce;
        let nonce = noted(&winternitz, read, named_key4.as_ref())?;
        tunnel_nonce = Some(nonce);
        approvals.push((prepare::approval(tunnel, nonce, update)?, tunnel_sign));
        let options = Options {
            before: &words,
            after: &[],
            valid_until: expiry(ctx, one_time).await?,
        };
        let instructions = prepare::execute(approvals, &ctx.payer_address, &run, &options)?;
        land(ctx, &instructions).await
    };
    let Err(error) = sent.await else {
        return Ok(());
    };
    match still(&error, &winternitz, tunnel_nonce)? {
        Still::Refused(line) => return Err(line.into()),
        Still::Miss => {
            println!("{}", party::WINTERNITZ_MISS);
            return Err(error);
        }
        Still::Moves => {}
    }
    println!("the transaction did not land: {error}");
    for (slot, account) in &named {
        if let Err(error) = hide(ctx, slot, account).await {
            println!("an account could not be moved: {error}");
        }
    }
    Err(error)
}



// whether a signer holds a Winternitz key, which signs only once.
fn holds_winternitz(signer: &Signer) -> bool {
    signer.key.scheme == party::KINDS[party::WINTERNITZ]
}



// the tunnel's nonce, once it is kept beside every Winternitz key of this machine that is about to sign, so a later command can tell whether the transaction still waits.
fn noted(
    winternitz: &[(Slot, u32, bool)],
    nonce: [u8; 32],
    key4: Option<&Address>,
) -> Result<[u8; 32], Error> {
    for (slot, n, signed) in winternitz {
        slot.note(*n, *signed, &nonce, key4)?;
    }
    Ok(nonce)
}



// the schemes asked for, given back only when no XMSS account would sign beside a Winternitz key.
fn beside(schemes: Vec<&str>, winternitz: bool) -> Result<Vec<&str>, Error> {
    party::beside_winternitz(schemes.contains(&party::SCHEMES[3]), winternitz)?;
    Ok(schemes)
}


//The other side's part, given back only when it may sign beside this side's keys: an XMSS key never beside a Winternitz key.
fn allowed_part<T>(part: T, xmss: bool, winternitz: bool) -> Result<T, Error> {
    party::beside_winternitz(xmss, winternitz)?;
    Ok(part)
}



/// the accounts of this machine a command waits for: the persons', key 4's and the recovery account's.
fn waited(homes: &Homes, key: &Identity<'_>, recovery: Option<PathBuf>) -> Vec<(Slot, [u8; 32])> {
    let mut named = persons(homes, key);
    if homes.key4.is_some() {
        if let Ok(found) = key4(homes, key) {
            named.push(found);
        }
    }
    if let Some(home) = recovery {
        named.push((Slot::new(&home, homes.people, 0), *key.recovery()));
    }
    named
}



// The new key 4 a recovery names, which goes into the record beside the recovery account's key.
fn recovery_key4(update: &Update) -> Option<Address> {
    match update {
        Update::Recovery { key4 } => Some(*key4),
        _ => None,
    }
}


// what a failed transaction leaves when a Winternitz key is among its signers.
enum Still {
    Moves,
    Miss,
    Refused(&'static str),
}



// Once the Winternitz key has signed nothing moves, since a move changes a nonce and kills its one signature.
// A key that refused another message tells, by the tunnel's nonce in its record, whether the transaction it signed still waits.
fn still(
    error: &Error,
    winternitz: &[(Slot, u32, bool)],
    nonce: Option<[u8; 32]>,
) -> Result<Still, Error> {
    let Some((slot, n, _)) = winternitz.first() else {
        return Ok(Still::Moves);
    };
    if party::refused(error) {
        let recorded = slot.noted(*n)?.map(|noted| noted.nonce);
        return Ok(Still::Refused(match nonce {
            Some(nonce) => party::refusal(recorded, &nonce),
            None => party::WINTERNITZ_SPENT,
        }));
    }
    Ok(match slot.signed(*n)? {
        true => Still::Miss,
        false => Still::Moves,
    })
}


// Whether the account the tunnel names as `named` holds a Winternitz key on the ledger, shown or moved.
async fn winternitz_on_ledger(ctx: &Ctx, named: &[u8; 32]) -> Result<bool, Error> {
    let data = ledger(ctx, &Address::new_from_array(*named)).await?;
    Ok(data.is_some_and(|data| {
        VectorAccount::load_unchecked(&data)
            .is_ok_and(|account| account.verifier == vector_winternitz::ID)
    }))
}



// whether a transaction signed by a Winternitz key, or signed here for one, still waits to land: an account of this machine still shows the key that signed it, and the record beside that key holds the tunnel's nonce now.
//While one waits nothing moves at the start of a command. Only accounts with a record are read, and a read that fails stops the command.
async fn waiting(
    ctx: &Ctx,
    homes: &Homes,
    key: &Identity<'_>,
    tunnel: &Address,
) -> Result<bool, Error> {
    let mut named = waited(homes, key, folder("VT_RECOVERY_HOME").ok());
    named.retain(|(slot, _)| slot.has_records());
    if named.is_empty() {
        return Ok(false);
    }
    let nonce = fetch_vector_account(&ctx.rpc, tunnel).await?.nonce;
    for (slot, account) in named {
        //the key is let go before its file is read, since the library locks a key file while it is open.
        let (n, shown) = {
            let signer = signer(ctx, slot.clone(), &account).await?;
            (signer.n, signer.held == Held::Shown)
        };
        if slot.waits(n, shown, &nonce)? {
            return Ok(true);
        }
    }
    Ok(false)
}


// One signer of a transaction that two machines build: whose account it is, its approval and its move, and the key that signs if that key is on this machine.
struct Part {
    role: Role,
    approval: prepare::Approval,
    moves: Instruction,
    sign: Option<prepare::Sign<'static>>,
}


// An account of this machine in such a transaction, once its key is shown: its approval is at the nonce the ledger holds for it now.
// With it comes what the other side is sent of the account.
async fn own_part(
    ctx: &Ctx,
    role: Role,
    signer: Signer,
    moves: Instruction,
) -> Result<(Part, Moved), Error> {
    let nonce = fetch_vector_account(&ctx.rpc, &signer.address).await?.nonce;
    let approval = signer.key.approval(&signer.address, nonce)?;
    let moved = Moved {
        moves: moves.clone(),
        writes: approval.writes().to_vec(),
    };
    let part = Part {
        role,
        approval,
        moves,
        sign: Some(signer.key.sign),
    };
    Ok((part, moved))
}



// the other side's account in the transaction, and whether its key signs only so many times. Its move must be of one of `among`.
// Its key is read from the ledger until it is whole there, for the time an answer gets.
async fn their_part(
    ctx: &Ctx,
    sent: &Moved,
    among: &[[u8; 32]],
    role: Role,
    payer: &Address,
    wait: Duration,
) -> Result<(Part, bool), Error> {
    let at = peer::moves_one_of(&sent.moves, among, payer)?;
    let until = Instant::now() + wait;
    loop {
        let shown = ledger(ctx, &at).await?;
        if let Some(other) = shown.and_then(|data| peer::shown(&at, &data, &sent.writes)) {
            let part = Part {
                role,
                approval: other.approval,
                moves: sent.moves.clone(),
                sign: None,
            };
            return Ok((part, other.one_time));
        }
        if Instant::now() >= until {
            return Err(peer::silent(wait));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}



// Person 2's account in a transaction that person 1's side leads: the one move its Ready names, which must be of one of `among`, and its key as the ledger shows it.
async fn second_part(
    ctx: &Ctx,
    link: &mut Link,
    wait: Duration,
    among: &[[u8; 32]],
    payer: &Address,
) -> Result<(Part, bool), Error> {
    let Message::Ready(from) = link.receive(wait)? else {
        return Err(unread());
    };
    let [moved] = &from.accounts[..] else {
        return Err(peer::NOT_ITS_MOVE.into());
    };
    their_part(ctx, moved, among, Role::Person(2), payer, wait).await
}



// What both machines build the same way: the signers in the order they stand, the tunnel's own approval, what the accounts run and the tunnel's nonce it is built at.
// The tunnel pays lamports to an address if `pays` names them.
async fn assemble(
    ctx: &Ctx,
    tunnel: &Account<Tunnel>,
    update: Update,
    first: u8,
    mut parts: Vec<Part>,
    pays: Option<(u64, Address)>,
) -> Result<(Vec<Part>, prepare::Approval, Vec<Instruction>, [u8; 32]), Error> {
    parts.sort_by_key(|part| peer::place(part.role, first));
    let mut run = vec![];
    if let Some((lamports, to)) = pays {
        run.push(create_withdraw_instruction(
            &tunnel.address(),
            &to,
            lamports,
        ));
    }
    run.extend(parts.iter().map(|part| part.moves.clone()));
    let nonce = fetch_vector_account(&ctx.rpc, &tunnel.address())
        .await?
        .nonce;
    Ok((parts, prepare::approval(tunnel, nonce, update)?, run, nonce))
}


/// Person 1's side of a transaction of two machines: its own accounts are shown, person 2's move and signature come over the link, and the transaction is sent from here.
/// It shows its accounts only once person 2's key is whole on the ledger.
/// If it does not land, every account of this machine whose key is on the ledger moves to its next key at once, unless a Winternitz key of this machine has signed, then nothing moves.
#[allow(clippy::too_many_arguments)]
async fn lead(
    ctx: &Ctx,
    link: &mut Link,
    wait: Duration,
    tunnel: &Account<Tunnel>,
    update: Update,
    first: u8,
    lamports: Option<u64>,
    own: Vec<(Role, Signer)>,
    among: &[[u8; 32]],
    tunnel_sign: prepare::Sign<'static>,
) -> Result<(), Error> {
    let named: Vec<(Slot, [u8; 32])> = own
        .iter()
        .filter_map(|(_, signer)| Some((signer.slot.clone()?, signer.address.to_bytes())))
        .collect();
    let winternitz: Vec<(Slot, u32, bool)> = own
        .iter()
        .filter(|(_, signer)| holds_winternitz(signer))
        .filter_map(|(_, signer)| Some((signer.slot.clone()?, signer.n, signer.key.signed)))
        .collect();
    let named_key4 = recovery_key4(&update);
    let mut tunnel_nonce = None;
    let started = Instant::now();
    let sent = async {
        let payer = ctx.payer_address;
        let mut moves = vec![];
        for (_, signer) in &own {
            let next = signer.next()?;
            moves.push(next.moves(&signer.address, &payer)?);
        }
        let (theirs, once) = second_part(ctx, &mut *link, wait, among, &payer).await?;
        let part = allowed_part(theirs, once, !winternitz.is_empty())?;
        let (roles, signers): (Vec<Role>, Vec<Signer>) = own.into_iter().unzip();
        let now = fetch_vector_account(&ctx.rpc, &tunnel.address())
            .await?
            .nonce;
        show_all(ctx, &signers, unspent(&winternitz, &now)?).await?;
        println!(
            "the signers are shown after {:.1} seconds",
            started.elapsed().as_secs_f64()
        );
        let mut one_time = false;
        let (mut parts, mut ready) = (vec![], vec![]);
        for ((role, signer), moves) in roles.into_iter().zip(signers).zip(moves) {
            one_time |= signer.key.one_time;
            let (part, moved) = own_part(ctx, role, signer, moves).await?;
            parts.push(part);
            ready.push(moved);
        }
        parts.push(part);
        let valid_until = expiry(ctx, one_time || once).await?;
        let ready = Ready {
            accounts: ready,
            valid_until,
        };
        link.send(&Message::Ready(ready))?;
        let pays = lamports.map(|lamports| (lamports, payer));
        let (parts, approval, run, assembled) =
            assemble(ctx, tunnel, update, first, parts, pays).await?;
        let nonce = noted(&winternitz, assembled, named_key4.as_ref())?;
        tunnel_nonce = Some(nonce);
        // Person 2's side has built the same transaction and sends its signature, which is read where its key would sign.
        let mut asks = Some(link);
        let mut approvals: Vec<(prepare::Approval, prepare::Sign)> = vec![];
        for part in parts {
            let sign: prepare::Sign = match part.sign {
                Some(sign) => sign,
                None => {
                    let link = asks.take().ok_or_else(unread)?;
                    Box::new(move |_: &[u8]| match link.receive(wait)? {
                        Message::Signature(signature) => Ok(signature),
                        _ => Err(unread()),
                    })
                }
            };
            approvals.push((part.approval, sign));
        }
        approvals.push((approval, tunnel_sign));
        let options = Options {
            before: &[],
            after: &[],
            valid_until,
        };
        let instructions = prepare::execute(approvals, &payer, &run, &options)?;
        land(ctx, &instructions).await
    };
    let Err(error) = sent.await else {
        return Ok(());
    };
    match still(&error, &winternitz, tunnel_nonce)? {
        Still::Refused(line) => return Err(line.into()),
        Still::Miss => {
            println!("{}", party::WINTERNITZ_MISS);
            return Err(error);
        }
        Still::Moves => {}
    }
    println!("the transaction did not land: {error}");
    for (slot, account) in &named {
        if let Err(error) = hide(ctx, slot, account).await {
            println!("an account could not be moved: {error}");
        }
    }
    Err(error)
}



// Person 2's side of a transaction of two machines: its own account is shown, person 1's moves come over the link, and one signature goes back.
// Person 1's side sends the transaction, so this side reads its own account until it has moved. If it has not when the answer's time is over, this side moves it, unless the last signer holds a Winternitz key and this side has sent its signature.
#[allow(clippy::too_many_arguments)]
async fn follow(
    ctx: &Ctx,
    link: &mut Link,
    wait: Duration,
    tunnel: &Account<Tunnel>,
    update: Update,
    first: u8,
    asked: &Start,
    own: Signer,
    theirs: &[(Role, &[[u8; 32]])],
) -> Result<(), Error> {
    let (slot, address, n, signed) = (own.slot.clone(), own.address, own.n, own.key.signed);
    let (mut last_winternitz, mut sent_signature) = (false, false);
    let started = Instant::now();
    let sent = async {
        let next = own.next()?;
        let (moves, moved_to) = (next.moves(&address, &asked.payer)?, next.commitment);
        drop(next);
        let mut one_time = own.key.one_time;
        show(ctx, &own).await?;
        println!(
            "the signers are shown after {:.1} seconds",
            started.elapsed().as_secs_f64()
        );
        let (part, moved) = own_part(ctx, Role::Person(2), own, moves).await?;
        let ready = Ready {
            accounts: vec![moved],
            valid_until: 0,
        };
        link.send(&Message::Ready(ready))?;
        let Message::Ready(from) = link.receive(wait)? else {
            return Err(unread());
        };
        if from.accounts.len() != theirs.len() {
            return Err(peer::NOT_ITS_MOVE.into());
        }
        let mut parts = vec![part];
        for (moved, (role, among)) in from.accounts.iter().zip(theirs) {
            let (part, once) = their_part(ctx, moved, among, *role, &asked.payer, wait).await?;
            one_time |= once;
            parts.push(part);
        }
        if let Some((_, among)) = theirs.iter().find(|(role, _)| *role == Role::Last) {
            last_winternitz = winternitz_on_ledger(ctx, &among[0]).await?;
        }
        //The last slot person 1's side names is taken only within this side's own bound.
        peer::good_until(from.valid_until, ctx.rpc.get_slot().await?, one_time)?;
        let pays = (asked.way != Way::Recovery).then_some((asked.lamports, asked.to));
        let (parts, approval, run, nonce) =
            assemble(ctx, tunnel, update, first, parts, pays).await?;
        let place = parts.iter().position(|part| part.role == Role::Person(2));
        let place = place.ok_or_else(unread)?;
        let (mut approvals, mut sign) = (vec![], None);
        for part in parts {
            sign = sign.or(part.sign);
            approvals.push(part.approval);
        }
        approvals.push(approval);
        let options = Options {
            before: &[],
            after: &[],
            valid_until: from.valid_until,
        };
        // this side signs the digest of the transaction it built here, and no other.
        let prepared = prepare::prepare(&approvals, &asked.payer, &run, &options)?;
        let mut sign = sign.ok_or_else(unread)?;
        let signature = prepared.encode(place, sign(&prepared.messages[place])?)?;
        drop(sign);
        // Beside the key that signed goes the tunnel's nonce, when the last signer's key signs only once.
        if let (true, Some(slot)) = (last_winternitz, &slot) {
            slot.note(n, signed, &nonce, None)?;
        }
        link.send(&Message::Signature(signature))?;
        sent_signature = true;
        let until = Instant::now() + wait;
        loop {
            let held = ledger(ctx, &address).await?.unwrap_or_default();
            if peer::moved_to(&held, &moved_to) {
                return Ok(());
            }
            if Instant::now() >= until {
                return Err(peer::silent(wait));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let Err(error) = sent.await else {
        return Ok(());
    };
    if sent_signature && last_winternitz {
        println!("{}", party::WINTERNITZ_MISS);
        return Err(error);
    }
    println!("the transaction did not land: {error}");
    if let Some(slot) = &slot {
        if let Err(error) = hide(ctx, slot, &address.to_bytes()).await {
            println!("an account could not be moved: {error}");
        }
    }
    Err(error)
}


// Person 2's side opens its door once it is ready to answer, and lets person 1's side in.
fn listens(port: u16, key: &[u8; 32]) -> Result<Link, Error> {
    let door = Door::open(port)?;
    println!("{}", peer::waiting(port));
    let link = door.let_in(peer::ANSWER, key)?;
    println!("{}", peer::CONNECTED);
    Ok(link)
}



/// The tunnel's identity as the ledger holds it now, and the time of the ledger's clock, which the program compares rounds with.
async fn state(ctx: &Ctx, address: &Address) -> Result<(Vec<u8>, i64), Error> {
    let data = account_data(ctx, address).await?;
    let held = data
        .get(VectorAccount::HEADER_LEN..)
        .ok_or("not a tunnel account")?
        .to_vec();
    let clock = account_data(ctx, &CLOCK).await?;
    Ok((held, peer::clock_time(&clock).ok_or_else(unread)?))
}


// The folder of `person`'s keys on this machine.
fn home_of(homes: &Homes, person: u8) -> Result<&Path, Error> {
    homes
        .persons
        .iter()
        .find(|(held, _)| *held == person)
        .map(|(_, home)| home.as_path())
        .ok_or_else(unread)
}


// what signs for the tunnel on the moment path: the round's proof.
fn with_proof(proof: &Proof) -> prepare::Sign<'static> {
    let bytes = proof.as_bytes().to_vec();
    Box::new(move |_: &[u8]| Ok(bytes.clone()))
}


// the round `number` from drand, checked as the program will check it.
async fn round_of(http: &reqwest::Client, number: u64) -> Result<Proof, Error> {
    let beacon = drand::fetch(http, &number.to_string()).await?;
    if beacon.round != number || !drand::checks_out(&beacon) {
        return Err(format!("round {number} does not check out, it is not used").into());
    }
    Ok(Proof::new(beacon.round, &beacon.signature))
}



//the first step, by the person the round puts first: its drawn account is shown, signs beside the round's proof and moves, and the tunnel stores the round, that person's value, the stage and the action.
async fn first_step(
    ctx: &Ctx,
    homes: &Homes,
    vector: &Account<Tunnel>,
    key: &Identity<'_>,
    proof: &Proof,
    action: [u8; 32],
) -> Result<(), Error> {
    let address = vector.address();
    let randomness = proof.randomness();
    let person = moment::first(&address, key, &randomness);
    let home = home_of(homes, person)?;
    let chain = home.join(format!("chain{}", homes.people));
    let value = ChainFile::open(&chain)?.value_before(&key.chains[usize::from(person) - 1])?;
    let (person, pick, update) =
        moment::first_step(&address, key, &randomness, proof.round(), value, action).ok_or_else(
            || format!("person {person}'s chain value does not reach the stored end"),
        )?;
    let slot = Slot::new(home, homes.people, pick as u32);
    let account = signer(ctx, slot, &key.person(person)[pick]).await?;
    println!(
        "person {person} draws account {pick} ({})",
        account.key.scheme
    );
    transact(ctx, vec![account], vector, update, with_proof(proof), None).await
}


// The second step, by `person`, once the tunnel stores this command's action: its drawn account is shown, then signs beside the round's proof and moves in the step's slot window.
//If the step does not land, the shown account moves to its next key at once.
async fn second_step(
    ctx: &Ctx,
    homes: &Homes,
    vector: &Account<Tunnel>,
    key: &Identity<'_>,
    person: u8,
    proof: &Proof,
    action: [u8; 32],
) -> Result<(), Error> {
    moment::agrees(key, &action)?;
    let address = vector.address();
    let randomness = proof.randomness();
    let home = home_of(homes, person)?;
    let chain = home.join(format!("chain{}", homes.people));
    let value = ChainFile::open(&chain)?.value_before(&key.chains[usize::from(person) - 1])?;
    let (person, pick, x, update) = moment::second_step(&address, key, &randomness, value)
        .ok_or_else(|| format!("person {person}'s chain value does not reach the stored end"))?;
    let named = key.person(person)[pick];
    let slot = Slot::new(home, homes.people, pick as u32);
    let account = signer(ctx, slot.clone(), &named).await?;
    println!(
        "person {person} draws account {pick} ({})",
        account.key.scheme
    );
    let sent = async {
        let moves = account
            .next()?
            .moves(&account.address, &ctx.payer_address)?;
        show(ctx, &account).await?;
        let nonce = fetch_vector_account(&ctx.rpc, &account.address)
            .await?
            .nonce;
        let approval = account.key.approval(&account.address, nonce)?;
        let options = Options {
            before: &[],
            after: &[],
            valid_until: expiry(ctx, account.key.one_time).await?,
        };
        let held = fetch_vector_account(&ctx.rpc, &address).await?.nonce;
        let signers = vec![
            (approval, account.key.sign),
            (prepare::approval(vector, held, update)?, with_proof(proof)),
        ];
        let instructions = prepare::execute(signers, &ctx.payer_address, &[moves], &options)?;
        let at = aimed(
            ctx,
            &instructions,
            x,
            key.span,
            key.late,
            2,
            &address,
            &held,
        )
        .await?;
        at.ok_or_else(|| Error::from(moment::missed(2)))
    };
    match sent.await {
        Ok(at) => {
            println!("{}", moment::landed(2, 3, Some(at)));
            Ok(())
        }
        Err(error) => {
            if let Err(hidden) = hide(ctx, &slot, &named).await {
                println!("an account could not be moved: {hidden}");
            }
            Err(error)
        }
    }
}


// the last step: the round's proof alone runs the stored action in the step's slot window. If it misses every window, key 4 can still finish the action while it lives.
#[allow(clippy::too_many_arguments)]
async fn last_step(
    ctx: &Ctx,
    homes: &Homes,
    vector: &Account<Tunnel>,
    key: &Identity<'_>,
    proof: &Proof,
    withdraw: &Instruction,
    action: [u8; 32],
    lamports: u64,
    opened: Option<Instant>,
) -> Result<(), Error> {
    moment::agrees(key, &action)?;
    let address = vector.address();
    let x = moment::last_slot(&address, key, &proof.randomness()).ok_or_else(unread)?;
    let held = fetch_vector_account(&ctx.rpc, &address).await?.nonce;
    let approval = prepare::approval(vector, held, Update::Last)?;
    let options = Options {
        before: &[],
        after: &[],
        valid_until: expiry(ctx, false).await?,
    };
    let signers = vec![(approval, with_proof(proof))];
    let run = std::slice::from_ref(withdraw);
    let instructions = prepare::execute(signers, &ctx.payer_address, run, &options)?;
    let of = homes.people + 1;
    match aimed(
        ctx,
        &instructions,
        x,
        key.span,
        key.late,
        of,
        &address,
        &held,
    )
    .await?
    {
        Some(at) => {
            println!("{}", moment::landed(of, of, Some(at)));
            if let Some(opened) = opened {
                println!("{}", moment::seconds(opened.elapsed().as_secs_f64()));
            }
            Ok(())
        }
        None => {
            let round = moment::last_round(key);
            println!("{}", moment::finish_hint(round, lamports, homes.people));
            sealed::forget_all();
            std::process::exit(1);
        }
    }
}



// watches the tunnel until a first step lands for an action, or `round` has left its window by the ledger's clock. It gives whether a first step landed.
async fn first_landed(
    ctx: &Ctx,
    address: &Address,
    round: u64,
    window: u32,
) -> Result<bool, Error> {
    loop {
        let (held, time) = state(ctx, address).await?;
        let key = Identity::parse(address, &held).ok_or("not a tunnel account")?;
        let stepped = Stage::from_byte(key.stage).is_some_and(|stage| stage.step != 0);
        if stepped && moment::alive(&key, round_at(time)) {
            return Ok(true);
        }
        if peer::still_open(round, time, window).is_err() {
            return Ok(false);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}


// how the action a machine watched came to an end.
enum Watched {
    Ran,
    Ended,
    Replaced,
}



// Watches the action under way while the other machine takes its step, and prints each step it reads on the ledger.
// It ends when the action runs, when its life is over, or when another action takes its place. Key 4's account changes only if key 4 finished it.
async fn watch(ctx: &Ctx, address: &Address, of: u8) -> Result<Watched, Error> {
    let (held, _) = state(ctx, address).await?;
    let key = Identity::parse(address, &held).ok_or("not a tunnel account")?;
    let after = key.after;
    let key4 = Address::new_from_array(*key.key4);
    let before = ledger(ctx, &key4).await?;
    let mut step = Stage::from_byte(key.stage).map_or(0, |stage| stage.step);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (held, time) = state(ctx, address).await?;
        let now = Identity::parse(address, &held).ok_or("not a tunnel account")?;
        if now.after != after {
            return Ok(Watched::Replaced);
        }
        let stage = Stage::from_byte(now.stage).unwrap_or(Stage::IDLE);
        if stage.step == 0 {
            match ledger(ctx, &key4).await? == before {
                true => println!("{}", moment::landed(of, of, None)),
                false => println!("{}", moment::KEY4_FINISHED),
            }
            return Ok(Watched::Ran);
        }
        if stage.step > step {
            step = stage.step;
            println!("{}", moment::landed(step, of, None));
        }
        if !moment::alive(&now, round_at(time)) {
            return Ok(Watched::Ended);
        }
    }
}


// a moment in steps: vt waits for a round that opens the tunnel, takes each step that is this machine's, and watches the ledger while the other machine takes its own.
// The second person's step and the last step land only in their slot windows. It stops after 10 minutes without an opening.
async fn moment(
    ctx: &Ctx,
    homes: &Homes,
    saved: &Path,
    lamports: u64,
    to: &Address,
) -> Result<(), Error> {
    for (_, home) in &homes.persons {
        policy::check(home, lamports, to)?;
    }
    let (vector, held) = open(ctx, saved, Way::Moment).await?;
    let address = vector.address();
    let key = Identity::parse(&address, &held).ok_or("not a tunnel account")?;
    if !waiting(ctx, homes, &key, &address).await? {
        leftovers(ctx, &usual(homes, &key)).await;
    }
    let (withdraw, action) = moment::action(&address, lamports, to);
    let here: Vec<u8> = homes.persons.iter().map(|(person, _)| *person).collect();
    let of = homes.people + 1;
    let http = reqwest::Client::new();
    let started = Instant::now();
    let (mut seen, mut took_part) = (0, false);
    // the opening round this machine fetched, when it fetched it, and its proof.
    let mut opened: Option<(Instant, Proof)> = None;
    loop {
        let (held, time) = state(ctx, &address).await?;
        let key = Identity::parse(&address, &held).ok_or("not a tunnel account")?;
        let proof = |opened: &Option<(Instant, Proof)>| match opened {
            Some((_, proof)) if proof.round() == key.after => Some(*proof),
            _ => None,
        };
        match moment::next(&key, round_at(time), &here) {
            Next::Round if took_part => {
                return Err(moment::ended(moment::last_round(&key)).into());
            }
            Next::Round => {
                if started.elapsed() >= Duration::from_secs(600) {
                    return Err("no round opened the tunnel in 10 minutes".into());
                }
                let beacon = drand::fetch(&http, "latest").await?;
                if beacon.round <= seen || beacon.round <= key.after {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
                seen = beacon.round;
                let fetched = Instant::now();
                // A round is used only once quicknet's signature on it checks out, as the program will check it.
                if !drand::checks_out(&beacon) {
                    println!("round {} does not check out, it is not used", beacon.round);
                    continue;
                }
                let round = Proof::new(beacon.round, &beacon.signature);
                let randomness = round.randomness();
                if !key.opens(&address, &randomness) {
                    println!("round {} does not open the tunnel", beacon.round);
                    continue;
                }
                let first = moment::first(&address, &key, &randomness);
                println!("{}", moment::opens(beacon.round, first));
                opened = Some((fetched, round));
                if here.contains(&first) {
                    first_step(ctx, homes, &vector, &key, &round, action).await?;
                    println!("{}", moment::landed(1, of, None));
                } else if !first_landed(ctx, &address, beacon.round, key.window).await? {
                    continue;
                }
                took_part = true;
            }
            Next::Second(person) => {
                let round = match proof(&opened) {
                    Some(round) => round,
                    None => round_of(&http, key.after).await?,
                };
                second_step(ctx, homes, &vector, &key, person, &round, action).await?;
                took_part = true;
            }
            Next::Last => {
                let round = match proof(&opened) {
                    Some(round) => round,
                    None => round_of(&http, key.after).await?,
                };
                let at = opened.as_ref().map(|(at, _)| *at);
                return last_step(
                    ctx, homes, &vector, &key, &round, &withdraw, action, lamports, at,
                )
                .await;
            }
            Next::Watch => match watch(ctx, &address, of).await? {
                Watched::Ran if took_part => return Ok(()),
                Watched::Ended if took_part => {
                    return Err(moment::ended(moment::last_round(&key)).into());
                }
                _ => {}
            },
        }
    }
}



// Key 4 finishes an action both persons approved while it lives: key 4 signs beside the tunnel and moves to its next key, and the tunnel runs the stored action.
// vt works the action out from the command and signs nothing unless the tunnel stores that one..
async fn finish(ctx: &Ctx, homes: &Homes, saved: &Path, lamports: u64) -> Result<(), Error> {
    policy::check(key4_home(homes)?, lamports, &ctx.payer_address)?;
    confirm_payout(lamports, &ctx.payer_address)?;
    let (vector, held) = open(ctx, saved, Way::Finish).await?;
    let address = vector.address();
    let key = Identity::parse(&address, &held).ok_or("not a tunnel account")?;
    let (_, action) = moment::action(&address, lamports, &ctx.payer_address);
    let (_, time) = state(ctx, &address).await?;
    moment::finishes(&key, round_at(time), &action)?;
    if !waiting(ctx, homes, &key, &address).await? {
        leftovers(ctx, &usual(homes, &key)).await;
    }
    let (slot, account) = key4(homes, &key)?;
    let signers = vec![signer(ctx, slot, &account).await?];
    let no_proof: prepare::Sign<'static> = Box::new(|_: &[u8]| Ok(vec![]));
    transact(
        ctx,
        signers,
        &vector,
        Update::Finish,
        no_proof,
        Some(lamports),
    )
    .await
}


// the scheme each person of this machine signs with now, as the command names it.
fn schemes<'a>(homes: &Homes, wanted: &[Option<&'a str>; 2]) -> Result<Vec<&'a str>, Error> {
    let mut schemes = vec![];
    for (person, _) in &homes.persons {
        let scheme = wanted[usize::from(*person) - 1].ok_or(TUNNEL_USAGE)?;
        if scheme == party::KINDS[party::WINTERNITZ] {
            return Err(party::WINTERNITZ_PERSONS.into());
        }
        named(scheme).ok_or(USAGE)?;
        schemes.push(scheme);
    }
    Ok(schemes)
}



/// the first account of each person that is a program, put among `signers` where its person stands.
async fn with_programs(
    ctx: &Ctx,
    homes: &Homes,
    key: &Identity<'_>,
    saved: &Path,
    signers: &mut Vec<Signer>,
) -> Result<(), Error> {
    for (person, program) in (1..).zip(homes.programs) {
        if let Some(program) = program {
            let named = &key.person(person)[0];
            let file = program_file(saved, person);
            let account = spoken(ctx, &program, 0, named, &file).await?;
            signers.insert(signers.len().min(usize::from(person) - 1), account);
        }
    }
    Ok(())
}



// One account of each person: the first of its accounts that holds a key of the scheme asked for now.
async fn chosen(
    ctx: &Ctx,
    homes: &Homes,
    key: &Identity<'_>,
    schemes: &[&str],
) -> Result<Vec<Signer>, Error> {
    let mut signers = vec![];
    for ((person, home), scheme) in homes.persons.iter().zip(schemes) {
        let mut accounts = vec![];
        for (place, account) in key.person(*person).iter().enumerate() {
            let slot = Slot::new(home, homes.people, place as u32);
            accounts.push(signer(ctx, slot, account).await?);
        }
        let now: Vec<&str> = accounts.iter().map(|account| account.key.scheme).collect();
        let Some(at) = first_holding(&now, scheme) else {
            return Err(format!(
                "person {person} has no {scheme} account now, its accounts are: {}",
                now.join(" ")
            )
            .into());
        };
        signers.push(accounts.swap_remove(at));
    }
    Ok(signers)
}



// The manual path: key 4 signs with one account of each person, and the tunnel withdraws to the payer.
// Key 4 is the account the tunnel names now, which a recovery may have changed.
// With two machines this is person 1's side, which holds key 4, and person 2's account signs on its own machine.
async fn manual(
    ctx: &Ctx,
    homes: &Homes,
    saved: &Path,
    wanted: &[Option<&str>; 2],
    lamports: u64,
    connect: Option<&str>,
) -> Result<(), Error> {
    let asked = schemes(homes, wanted)?;
    for (_, home) in &homes.persons {
        policy::check(home, lamports, &ctx.payer_address)?;
    }
    policy::check(key4_home(homes)?, lamports, &ctx.payer_address)?;
    confirm_payout(lamports, &ctx.payer_address)?;
    let (vector, held) = open(ctx, saved, Way::Manual).await?;
    let key = Identity::parse(&vector.address(), &held).ok_or("not a tunnel account")?;
    let winternitz = key4(homes, &key)?.0.is_winternitz();
    let schemes = beside(asked, winternitz)?;
    // While a Winternitz signature waits nothing moves first, so the same command sends the same signed transaction again.
    if !waiting(ctx, homes, &key, &vector.address()).await? {
        leftovers(ctx, &usual(homes, &key)).await;
    }
    let mut signers = chosen(ctx, homes, &key, &schemes).await?;
    with_programs(ctx, homes, &key, saved, &mut signers).await?;
    let (slot, account) = key4(homes, &key)?;
    signers.push(signer(ctx, slot, &account).await?);
    let no_proof: prepare::Sign<'static> = Box::new(|_: &[u8]| Ok(vec![]));
    let Some(to) = connect else {
        return transact(
            ctx,
            signers,
            &vector,
            Update::Manual,
            no_proof,
            Some(lamports),
        )
        .await;
    };
    let mut link = Link::connect(to, peer::ANSWER, &link_key(saved)?)?;
    let asks = Start {
        way: Way::Manual,
        payer: ctx.payer_address,
        lamports,
        to: ctx.payer_address,
    };
    link.send(&Message::Start(asks))?;
    let own = [Role::Person(1), Role::Last].into_iter().zip(signers);
    lead(
        ctx,
        &mut link,
        peer::ANSWER,
        &vector,
        Update::Manual,
        1,
        Some(lamports),
        own.collect(),
        key.person(2),
        no_proof,
    )
    .await
}



//Person 2's side of the manual path. It signs with one of its accounts for the lamports and the receiver its own command names, and for nothing else.
async fn manual_two(
    ctx: &Ctx,
    homes: &Homes,
    saved: &Path,
    wanted: &[Option<&str>; 2],
    lamports: u64,
    listen: u16,
    to: &Address,
) -> Result<(), Error> {
    let schemes = schemes(homes, wanted)?;
    for (_, home) in &homes.persons {
        policy::check(home, lamports, to)?;
    }
    let (vector, held) = open(ctx, saved, Way::Manual).await?;
    let key = Identity::parse(&vector.address(), &held).ok_or("not a tunnel account")?;
    if !waiting(ctx, homes, &key, &vector.address()).await? {
        leftovers(ctx, &usual(homes, &key)).await;
    }
    let own = chosen(ctx, homes, &key, &schemes).await?.remove(0);
    let mut link = listens(listen, &link_key(saved)?)?;
    let Message::Start(asked) = link.receive(peer::ANSWER)? else {
        return Err(unread());
    };
    if asked.way != Way::Manual {
        return Err(unread());
    }
    peer::agreed(lamports, to, &asked)?;
    let theirs = [
        (Role::Person(1), key.person(1)),
        (Role::Last, std::slice::from_ref(key.key4)),
    ];
    let (wait, update) = (peer::ANSWER, Update::Manual);
    follow(
        ctx, &mut link, wait, &vector, update, 1, &asked, own, &theirs,
    )
    .await
}



/// whether what was typed is the first 8 characters of `address`, without the end of the line.
fn confirmed(address: &Address, typed: &str) -> bool {
    let address = address.to_string();
    typed.trim_end_matches(['\r', '\n']) == &address[..8]
}


// The new key 4 of a recovery the recovery account has signed, while that transaction still waits to land..
async fn waiting_key4(
    ctx: &Ctx,
    tunnel: &Address,
    recovery: &(Slot, [u8; 32]),
) -> Result<Option<Address>, Error> {
    let (slot, account) = recovery;
    if !slot.has_records() {
        return Ok(None);
    }
    let nonce = fetch_vector_account(&ctx.rpc, tunnel).await?.nonce;
    let (n, shown) = {
        let signer = signer(ctx, slot.clone(), account).await?;
        (signer.n, signer.held == Held::Shown)
    };
    if !slot.waits(n, shown, &nonce)? {
        return Ok(None);
    }
    Ok(slot.noted(n)?.and_then(|noted| noted.key4))
}



// a new account for key 4 in key 4's folder, of the kind the old key 4 has: read from its key files here, else from its account on the ledger.
// If neither tells, it is an ML-DSA-44 key, and vt says so.
async fn new_key4(ctx: &Ctx, homes: &Homes, key: &Identity<'_>) -> Result<Address, Error> {
    let home = key4_home(homes)?;
    let kind = match Slot::holding(home, homes.people, key.key4)? {
        Some(old) => Some(old.is_winternitz()),
        None => ledger(ctx, &Address::new_from_array(*key.key4))
            .await?
            .map(|data| {
                VectorAccount::load_unchecked(&data)
                    .is_ok_and(|account| account.verifier == vector_winternitz::ID)
            }),
    };
    let at = match kind {
        Some(true) => party::WINTERNITZ,
        Some(false) => 0,
        None => {
            println!("{}", party::KIND_UNKNOWN);
            0
        }
    };
    Ok(Slot::unused(home, homes.people).first(at)?)
}



// the recovery path: the recovery account signs with one account of each person, and the tunnel names a new key 4.
// The new key 4 is a new account in key 4's folder, of the old key 4's kind, made here unless a recovery that still waits named it already. It stays off the ledger, and nothing is sent before its address is typed back.
async fn recover(
    ctx: &Ctx,
    homes: &Homes,
    saved: &Path,
    wanted: &[Option<&str>; 2],
    connect: Option<&str>,
) -> Result<(), Error> {
    let asked = schemes(homes, wanted)?;
    let home = folder("VT_RECOVERY_HOME")?;
    let (vector, held) = open(ctx, saved, Way::Recovery).await?;
    let key = Identity::parse(&vector.address(), &held).ok_or("not a tunnel account")?;
    let recovery = (Slot::new(&home, homes.people, 0), *key.recovery());
    let schemes = beside(asked, recovery.0.is_winternitz())?;
    // While a recovery the recovery account signed still waits, its new key 4 is named again, so the same transaction goes out again.
    let key4 = match waiting_key4(ctx, &vector.address(), &recovery).await? {
        Some(key4) => key4,
        None => new_key4(ctx, homes, &key).await?,
    };
    let typed = ask::asked(&[
        format!("the new key 4 is {key4}"),
        String::from("type its first 8 characters to go on:"),
    ])?;
    if !confirmed(&key4, &typed) {
        return Err("not confirmed, nothing was sent".into());
    }
    let mut named = persons(homes, &key);
    named.push(recovery.clone());
    if !waiting(ctx, homes, &key, &vector.address()).await? {
        leftovers(ctx, &named).await;
    }
    let mut signers = chosen(ctx, homes, &key, &schemes).await?;
    with_programs(ctx, homes, &key, saved, &mut signers).await?;
    signers.push(signer(ctx, recovery.0, &recovery.1).await?);
    let no_proof: prepare::Sign<'static> = Box::new(|_: &[u8]| Ok(vec![]));
    let update = Update::Recovery { key4 };
    // With two machines this is person 1's side, which holds the recovery account. Person 2's side signs only for the new key 4 its own command names.
    match connect {
        None => transact(ctx, signers, &vector, update, no_proof, None).await?,
        Some(to) => {
            let mut link = Link::connect(to, peer::ANSWER, &link_key(saved)?)?;
            let asks = Start {
                way: Way::Recovery,
                payer: ctx.payer_address,
                lamports: 0,
                to: key4,
            };
            link.send(&Message::Start(asks))?;
            let own = [Role::Person(1), Role::Last].into_iter().zip(signers);
            let (wait, others) = (peer::ANSWER, key.person(2));
            lead(
                ctx,
                &mut link,
                wait,
                &vector,
                update,
                1,
                None,
                own.collect(),
                others,
                no_proof,
            )
            .await?;
        }
    }
    println!("key 4 is now {key4}");
    Ok(())
}


// Person 2's side of the recovery path. It signs only if the new key 4 that person 1's side asks for is the one its own command names.
async fn recover_two(
    ctx: &Ctx,
    homes: &Homes,
    saved: &Path,
    wanted: &[Option<&str>; 2],
    listen: u16,
    to: &Address,
) -> Result<(), Error> {
    let schemes = schemes(homes, wanted)?;
    let (vector, held) = open(ctx, saved, Way::Recovery).await?;
    let key = Identity::parse(&vector.address(), &held).ok_or("not a tunnel account")?;
    if !waiting(ctx, homes, &key, &vector.address()).await? {
        leftovers(ctx, &persons(homes, &key)).await;
    }
    let own = chosen(ctx, homes, &key, &schemes).await?.remove(0);
    let mut link = listens(listen, &link_key(saved)?)?;
    let Message::Start(asked) = link.receive(peer::ANSWER)? else {
        return Err(unread());
    };
    if asked.way != Way::Recovery {
        return Err(unread());
    }
    if let Err(error) = peer::same_key4(to, &asked) {
        println!("the new key 4 is {}", asked.to);
        return Err(error);
    }
    let update = Update::Recovery { key4: asked.to };
    let theirs = [
        (Role::Person(1), key.person(1)),
        (Role::Last, std::slice::from_ref(key.recovery())),
    ];
    let wait = peer::ANSWER;
    follow(
        ctx, &mut link, wait, &vector, update, 1, &asked, own, &theirs,
    )
    .await?;
    println!("key 4 is now {}", asked.to);
    Ok(())
}



async fn account_data(ctx: &Ctx, address: &Address) -> Result<Vec<u8>, Error> {
    let reply: Value = ctx
        .rpc
        .send(
            RpcRequest::GetAccountInfo,
            json!([address.to_string(), { "encoding": "base64", "commitment": "finalized" }]),
        )
        .await?;
    let data = reply["value"]["data"][0]
        .as_str()
        .ok_or("no such account")?;
    Ok(STANDARD.decode(data)?)
}


#[cfg(test)]
mod tests {
    use super::*;

    // A key folder of the run, opened as vt opens it at the start of a command..
    fn keyed() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        sealed::register(sealed::FolderKey::create(home.path(), b"a test passphrase").unwrap());
        home
    }

    #[test]
    fn a_kept_file_is_its_owners_alone_and_is_replaced_only_when_asked() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("tunnel2.link");
        keep(&path, &[7; 32], false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), [7; 32]);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // a file that is there is kept as it is.
        assert!(keep(&path, &[8; 32], false).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), [7; 32]);
        // when it is to be replaced, nothing of the old file stays.
        keep(&path, &[8; 16], true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), [8; 16]);
        let other = home.path().join("tunnel2.program2");
        keep(&other, &[9; 32], true).unwrap();
        let mode = std::fs::metadata(&other).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // a file that others could read before it was replaced is its owner's alone afterwards.
        let open = home.path().join("tunnel2.join");
        std::fs::write(&open, [1; 160]).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        keep(&open, &[2; 192], true).unwrap();
        let mode = std::fs::metadata(&open).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read(&open).unwrap(), [2; 192]);
    }

    #[test]
    fn the_join_file_and_the_link_key_are_their_owners_alone() {
        let home = keyed();
        let homes = Homes {
            people: 2,
            persons: vec![(2, home.path().to_path_buf())],
            key4: None,
            programs: [None; 2],
        };
        let (file, kept) = (
            home.path().join("tunnel2.join"),
            home.path().join("tunnel2.link"),
        );
        //A join file from before the link had a key, which every user of the machine could read.
        std::fs::write(&file, [1; 160]).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        join(&homes, home.path()).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&kept), 0o600);
        let written = std::fs::read(&file).unwrap();
        assert_eq!(written.len(), 192);
        // The file ends with the link key, which is kept sealed, and a second run writes the same file again.
        assert!(sealed::is_sealed(&std::fs::read(&kept).unwrap()));
        assert_eq!(written[160..], link_of(&kept).unwrap());
        join(&homes, home.path()).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), written);
        assert_eq!(mode(&file), 0o600);
    }

    #[test]
    fn the_link_key_is_the_32_bytes_kept_beside_the_tunnels_identity() {
        let home = tempfile::tempdir().unwrap();
        let saved = home.path().join("tunnel2.identity");
        // Without the file a two-machine command stops with what the system says of a file that is not there.
        let error = link_key(&saved).err().unwrap().to_string();
        assert!(error.contains("No such file or directory"), "{error}");
        // A plain link file made before is listed at the first opening of its folder, and only 32 bytes are a key.
        let listed = |bytes: &[u8]| {
            let home = tempfile::tempdir().unwrap();
            keep(&home.path().join("tunnel2.link"), bytes, true).unwrap();
            let mut again = || -> Result<Zeroizing<Vec<u8>>, sealed::Error> {
                Ok(Zeroizing::new(b"a test passphrase".to_vec()))
            };
            sealed::unlock(home.path(), b"a test passphrase", &mut again).unwrap();
            link_key(&home.path().join("tunnel2.identity"))
        };
        for len in [0, 31, 33, 160] {
            let error = listed(&vec![1; len]).err().unwrap().to_string();
            assert_eq!(error, "invalid data", "{len} bytes");
        }
        assert_eq!(listed(&[9; 32]).unwrap(), [9; 32]);
    }

    #[test]
    fn a_file_kept_again_is_not_written_through_a_link_in_its_place() {
        let home = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("kept.txt");
        std::fs::write(&target, b"a file of the user").unwrap();
        let path = home.path().join("tunnel2.join");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let error = keep(&path, b"new", true).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(libc::ELOOP)
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"a file of the user");
    }

    #[test]
    fn the_program_of_a_person_is_kept_beside_the_tunnels_identity() {
        let saved = Path::new("/keys/tunnel2.identity");
        assert_eq!(program_file(saved, 1), Path::new("/keys/tunnel2.program1"));
        assert_eq!(program_file(saved, 2), Path::new("/keys/tunnel2.program2"));
        let alone = Path::new("/keys/tunnel1.identity");
        assert_eq!(program_file(alone, 1), Path::new("/keys/tunnel1.program1"));
    }

    #[test]
    fn the_usage_line_names_every_flag_of_the_tunnel_commands() {
        assert_eq!(
            TUNNEL_USAGE,
            "usage: vt tunnel <create [--with <file>] [--key4 winternitz] [--recovery winternitz] | join | fund <lamports> | moment <lamports> | finish <lamports> | manual <lamports> [--person1 <scheme>] [--person2 <scheme>] | recover [--person1 <scheme>] [--person2 <scheme>]> --people <1 | 2> [--as 1 [--connect <host:port>] | --as 2 [--listen <port>] --to <address>]"
        );
    }

    #[test]
    fn only_the_first_8_characters_of_the_new_key_4_confirm_it() {
        let address = Address::new_from_array([7; 32]);
        let text = address.to_string();
        let start = &text[..8];
        assert!(confirmed(&address, start));
        assert!(confirmed(&address, &format!("{start}\n")));
        assert!(confirmed(&address, &format!("{start}\r\n")));
        let other = match start.to_lowercase() == start {
            true => start.to_uppercase(),
            false => start.to_lowercase(),
        };
        assert_ne!(other, start);
        for wrong in [
            "",
            "\n",
            &text[..7],
            &text[..9],
            &text[1..9],
            other.as_str(),
            &format!(" {start}"),
            &format!("{start} "),
            text.as_str(),
        ] {
            assert!(!confirmed(&address, wrong), "{wrong:?} was taken");
        }
    }

    #[test]
    fn a_winternitz_key_that_refused_another_message_is_told_by_its_record_and_not_as_a_miss() {
        let home = keyed();
        let slot = Slot::new(home.path(), 2, 0);
        slot.first(party::WINTERNITZ).unwrap();
        let key = slot.key(0).unwrap();
        slot.note(0, key.signed, &[1; 32], None).unwrap();
        let mut sign = key.sign;
        sign(&[7; 32]).unwrap();
        let refusal = sign(&[8; 32]).unwrap_err();
        drop(sign);
        let winternitz = [(slot, 0, true)];
        for (nonce, line) in [
            (Some([1; 32]), party::WINTERNITZ_WAITS),
            (Some([2; 32]), party::WINTERNITZ_SPENT),
            (None, party::WINTERNITZ_SPENT),
        ] {
            let told = still(&refusal, &winternitz, nonce).unwrap();
            assert!(
                matches!(told, Still::Refused(said) if said == line),
                "{nonce:?}"
            );
        }
    }

    #[test]
    fn nothing_moves_once_a_winternitz_key_has_signed_and_the_accounts_move_before() {
        let home = keyed();
        let slot = Slot::new(home.path(), 2, 0);
        slot.first(party::WINTERNITZ).unwrap();
        let failed: Error = "the transaction did not land".into();
        let winternitz = [(slot.clone(), 0, false)];
        assert!(matches!(
            still(&failed, &winternitz, Some([1; 32])).unwrap(),
            Still::Moves
        ));
        // Once the key has signed, its one signature would die with a move.
        let mut sign = slot.key(0).unwrap().sign;
        sign(&[7; 32]).unwrap();
        drop(sign);
        assert!(matches!(
            still(&failed, &winternitz, Some([1; 32])).unwrap(),
            Still::Miss
        ));
        assert!(matches!(
            still(&failed, &[], Some([1; 32])).unwrap(),
            Still::Moves
        ));
    }

    #[test]
    fn a_spent_winternitz_key_stops_the_command_before_any_account_is_shown() {
        let home = keyed();
        let slot = Slot::new(home.path(), 2, 0);
        slot.first(party::WINTERNITZ).unwrap();
        // a key that has not signed goes on, whatever its record says.
        assert!(unspent(&[(slot.clone(), 0, false)], &[1; 32]).is_ok());
        assert!(unspent(&[], &[1; 32]).is_ok());
        let key = slot.key(0).unwrap();
        slot.note(0, key.signed, &[1; 32], None).unwrap();
        let mut sign = key.sign;
        sign(&[7; 32]).unwrap();
        drop(sign);
        let signed = [(slot.clone(), 0, true)];
        // the record holds the tunnel's nonce now, so the same transaction goes out again...
        assert!(unspent(&signed, &[1; 32]).is_ok());
        let refused = unspent(&signed, &[2; 32]).err().unwrap().to_string();
        assert_eq!(refused, party::WINTERNITZ_SPENT);
        std::fs::remove_file(home.path().join("account2-0-0.nonce")).unwrap();
        let refused = unspent(&signed, &[1; 32]).err().unwrap().to_string();
        assert_eq!(refused, party::WINTERNITZ_SPENT);
    }

    #[test]
    fn a_key_that_signs_only_so_many_times_never_gets_an_expiry() {
        assert_eq!(valid_until(true, 5), u64::MAX);
        assert_eq!(valid_until(true, 0), u64::MAX);
        assert_eq!(valid_until(false, 5), 5 + DEFAULT_VALID_SLOTS);
    }

    #[test]
    fn the_record_of_the_tunnels_nonce_is_written_beside_a_winternitz_key_before_it_signs() {
        let home = keyed();
        let slot = Slot::new(home.path(), 2, 0);
        slot.first(party::WINTERNITZ).unwrap();
        let key4 = Address::new_from_array([5; 32]);
        let given = noted(&[(slot.clone(), 0, false)], [3; 32], Some(&key4)).unwrap();
        assert_eq!(given, [3; 32]);
        let kept = slot.noted(0).unwrap().unwrap();
        assert_eq!(kept.nonce, [3; 32]);
        assert_eq!(kept.key4, Some(key4));
        // a key that has signed keeps the record of the one transaction it signed.
        assert_eq!(
            noted(&[(slot.clone(), 0, true)], [4; 32], None).unwrap(),
            [4; 32]
        );
        assert_eq!(slot.noted(0).unwrap().unwrap().nonce, [3; 32]);
    }

    #[test]
    fn an_xmss_account_never_signs_beside_a_winternitz_key() {
        assert_eq!(
            beside(vec!["mldsa44", "xmss"], true)
                .err()
                .unwrap()
                .to_string(),
            party::WINTERNITZ_XMSS
        );
        assert_eq!(beside(vec!["xmss"], false).unwrap(), ["xmss"]);
        assert_eq!(
            beside(vec!["mldsa44", "mayo2"], true).unwrap(),
            ["mldsa44", "mayo2"]
        );
        assert_eq!(
            allowed_part(7u8, true, true).err().unwrap().to_string(),
            party::WINTERNITZ_XMSS
        );
        assert_eq!(allowed_part(7u8, true, false).unwrap(), 7);
        assert_eq!(allowed_part(7u8, false, true).unwrap(), 7);
    }

    #[test]
    fn a_command_waits_for_the_recovery_account_too() {
        let home = tempfile::tempdir().unwrap();
        let recovery_home = tempfile::tempdir().unwrap();
        let accounts: Vec<Address> = (1..=5).map(|n| Address::new_from_array([n; 32])).collect();
        let key4 = Address::new_from_array([9; 32]);
        let tunnel =
            Tunnel::new(0, [[1; 32], [0; 32]], &key4, 16, 3, 32, 8, 20, 1, &accounts).unwrap();
        let address = Account::new(tunnel.clone()).address();
        let key = Identity::parse(&address, tunnel.identity_bytes()).unwrap();
        let homes = Homes {
            people: 1,
            persons: vec![(1, home.path().to_path_buf())],
            key4: None,
            programs: [None; 2],
        };
        let named = waited(&homes, &key, Some(recovery_home.path().to_path_buf()));
        let found: Vec<[u8; 32]> = named.iter().map(|(_, account)| *account).collect();
        let expected: Vec<[u8; 32]> = accounts.iter().map(|account| account.to_bytes()).collect();
        assert_eq!(found, expected);
        assert_eq!(named[4].0.home(), recovery_home.path());
        assert_eq!(waited(&homes, &key, None).len(), 4);
    }
}
