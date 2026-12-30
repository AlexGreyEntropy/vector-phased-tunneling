// Refusals on Edgenet itself, of the tunnel, of the program key verifier and of the demo program, run only when asked: cargo test --release -p vector-tunneling-client --test live_tunnel -- --ignored --test-threads 1.
// Each test shows the keys of the accounts that sign, has Edgenet simulate transactions that must be refused, and then moves every shown account of a person with keys to its next key.
// The refused transactions never land. The transactions that show and move the keys do land, and the payer pays for them.
// The tunnel's tests read the next chain value without counting it as used, so the real chains stay in step, and the first two need the same folders as vt tunnel with two people.


use std::{path::PathBuf, str::FromStr, time::Duration};



use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use solana_address::{address, Address};
use solana_instruction::Instruction;
use solana_quicknet::Proof;
use solana_rpc_client::nonblocking::rpc_client::RpcClient;
use solana_rpc_client_api::request::RpcRequest;
use vector_signer::{
    create_withdraw_instruction, fetch_vector_account, Account, Options, VectorAccount,
    DEFAULT_VALID_SLOTS,
};
use vector_tunneling_client::{
    ask, chain, drand, keys, moment, ops, party, prepare,
    sealed::{self, FolderKey},
    store::{per_transaction, Held, Slot},
    v2,
};
use vector_tunneling_sdk::{program::approve, Identity, Path as Way, Tunnel, TunnelError, Update};



const PEOPLE: u8 = 2;


// the demo program on Edgenet, and the lamports its account pays in the transactions Edgenet simulates.
const DEMO: Address = address!("HVMUEVvZLqu1qrSvFLdjsaBuSUoJH4B7CwgnL99iSw3A");
const PAYS: u64 = 1_000;


// The node and the payer of what lands, which is all a test without a folder of keys needs.
struct Ledger {
    rpc: RpcClient,
    payer: SigningKey,
    payer_address: Address,
}



struct Live {
    ledger: Ledger,
    homes: [PathBuf; 2],
    key4: PathBuf,
    recovery: PathBuf,
    tunnel: Tunnel,
    address: Address,
}


// One account that signs: the slot that keeps its keys, its address and the number of the key it holds now.
#[derive(Clone)]
struct Signer {
    slot: Slot,
    address: Address,
    n: u32,
}


fn folder(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("set {name}")))
}


impl std::ops::Deref for Live {
    type Target = Ledger;

    fn deref(&self) -> &Ledger {
        &self.ledger
    }
}


fn ledger() -> Ledger {
    let pair: Vec<u8> =
        serde_json::from_str(&std::fs::read_to_string(folder("VT_PAYER")).unwrap()).unwrap();
    let payer = SigningKey::from_keypair_bytes(&pair.try_into().unwrap()).unwrap();
    Ledger {
        rpc: RpcClient::new(
            std::env::var("VT_RPC").unwrap_or_else(|_| "https://edgenet.solana.com".into()),
        ),
        payer_address: Address::new_from_array(payer.verifying_key().to_bytes()),
        payer,
    }
}


/// the key folders opened as vt opens them with no terminal: with the passphrase in the file VT_PASSPHRASE_FILE names.
fn unlocked(folders: &[PathBuf]) {
    let canonical: Vec<PathBuf> = folders
        .iter()
        .map(|folder| std::fs::canonicalize(folder).unwrap())
        .collect();
    let passphrase = ask::from_file(&folder("VT_PASSPHRASE_FILE"), &canonical).unwrap();
    for folder in &canonical {
        sealed::unlock(folder, &passphrase, &mut || Ok(passphrase.clone())).unwrap();
    }
}



fn live() -> Live {
    let ledger = ledger();
    let homes = [folder("VT_HOME"), folder("VT_COSIGNER_HOME")];
    unlocked(&[
        homes[0].clone(),
        homes[1].clone(),
        folder("VT_KEY4_HOME"),
        folder("VT_RECOVERY_HOME"),
    ]);
    let tunnel = Tunnel::from_identity(std::fs::read(homes[0].join("tunnel2.identity")).unwrap());
    Live {
        ledger,
        key4: folder("VT_KEY4_HOME"),
        recovery: folder("VT_RECOVERY_HOME"),
        address: Account::new(tunnel.clone()).address(),
        tunnel,
        homes,
    }
}


impl Ledger {
    async fn data(&self, address: &Address) -> Option<Vec<u8>> {
        let reply: Value = self
            .rpc
            .send(
                RpcRequest::GetAccountInfo,
                json!([address.to_string(), { "encoding": "base64", "commitment": "finalized" }]),
            )
            .await
            .unwrap();
        let data = reply["value"]["data"][0].as_str()?;
        Some(STANDARD.decode(data).unwrap()).filter(|data| !data.is_empty())
    }

    async fn compiled(&self, instructions: &[Instruction]) -> Vec<u8> {
        let latest: Value = self
            .rpc
            .send(
                RpcRequest::GetLatestBlockhash,
                json!([{ "commitment": "finalized" }]),
            )
            .await
            .unwrap();
        let blockhash = Address::from_str(latest["value"]["blockhash"].as_str().unwrap())
            .unwrap()
            .to_bytes();
        v2::compile(
            &self.payer,
            instructions,
            v2::COMPUTE_LIMIT,
            v2::LOADED_DATA_LIMIT,
            blockhash,
        )
        .unwrap()
    }

    // Sends one transaction and waits until it is finalized.
    async fn land(&self, instructions: &[Instruction]) {
        let tx = self.compiled(instructions).await;
        let signature: String = self
            .rpc
            .send(
                RpcRequest::SendTransaction,
                json!([STANDARD.encode(&tx), { "encoding": "base64", "preflightCommitment": "confirmed" }]),
            )
            .await
            .unwrap();
        for _ in 0..120 {
            let statuses: Value = self
                .rpc
                .send(
                    RpcRequest::GetSignatureStatuses,
                    json!([[signature], { "searchTransactionHistory": true }]),
                )
                .await
                .unwrap();
            let status = &statuses["value"][0];
            assert!(status["err"].is_null(), "{signature} failed");
            if status["confirmationStatus"] == "finalized" {
                println!("landed {signature} ({} bytes)", tx.len());
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("{signature} was not finalized in 60 seconds");
    }

    async fn expiry(&self, one_time: bool) -> u64 {
        match one_time {
            true => u64::MAX,
            false => self.rpc.get_slot().await.unwrap() + DEFAULT_VALID_SLOTS,
        }
    }

    // has Edgenet simulate the transaction of `instructions`: what it would fail with, or null if Edgenet would take it.
    async fn simulated(&self, instructions: &[Instruction]) -> Value {
        let tx = self.compiled(instructions).await;
        let reply: Value = self
            .rpc
            .send(
                RpcRequest::SimulateTransaction,
                json!([STANDARD.encode(&tx), { "encoding": "base64" }]),
            )
            .await
            .unwrap();
        println!("simulated: {}", reply["value"]["err"]);
        reply["value"]["err"].clone()
    }
}


impl Live {
    // the identity of the tunnel as the ledger holds it now.
    async fn identity(&self) -> Vec<u8> {
        let data = self.data(&self.address).await.expect("no tunnel account");
        data[VectorAccount::HEADER_LEN..].to_vec()
    }

    // Each person's value just before the chain end the tunnel stores, read and not counted.
    fn peek(&self, ends: &[[u8; 32]; 2]) -> [[u8; 32]; 2] {
        let mut values = [[0; 32]; 2];
        for (n, home) in self.homes.iter().enumerate() {
            let path = home.join("chain2");
            let bytes = sealed::opened(&path, std::fs::read(&path).unwrap(), Some(36)).unwrap();
            values[n] = chain::before(&bytes[..32].try_into().unwrap(), &ends[n])
                .unwrap()
                .1;
        }
        values
    }

    // The newest round after `after` that opens the tunnel and passes `pick`.
    async fn opening(&self, after: u64, pick: impl Fn(&[u8; 32]) -> bool) -> drand::Beacon {
        let identity = self.tunnel.identity_bytes().to_vec();
        let key = Identity::parse(&self.address, &identity).unwrap();
        let http = reqwest::Client::new();
        for _ in 0..1200 {
            let beacon = drand::fetch(&http, "latest").await.unwrap();
            let randomness = Proof::new(beacon.round, &beacon.signature).randomness();
            if beacon.round > after && key.opens(&self.address, &randomness) && pick(&randomness) {
                return beacon;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("no round opened the tunnel in 10 minutes");
    }

    /// The account the tunnel names as `named`, shown on the ledger with the key it holds now unless that key is already whole there.
    async fn show(&self, slot: Slot, named: &[u8; 32]) -> Signer {
        let address = Address::new_from_array(*named);
        let data = self.data(&address).await;
        let (n, key, held) = slot.current(data.as_deref()).unwrap();
        let whole = held == Held::Shown && data.is_some_and(|data| data[..32] != [0; 32]);
        if !whole {
            let all = key.show(&self.payer_address, &address).unwrap();
            for together in all.chunks(per_transaction(key.scheme)) {
                self.land(together).await;
            }
        }
        println!("{address} shows its key {n} ({})", key.scheme);
        Signer { slot, address, n }
    }

    // Moves a shown account to its next key by its own signature, so the key that was shown signs for nothing more.
    async fn hide(&self, signer: &Signer) {
        let key = signer.slot.key(signer.n).unwrap();
        let next = signer.slot.next(signer.n).unwrap();
        let moves = next.moves(&signer.address, &self.payer_address).unwrap();
        let nonce = fetch_vector_account(&self.rpc, &signer.address)
            .await
            .unwrap()
            .nonce;
        let options = Options {
            before: &[],
            after: &[],
            valid_until: self.expiry(key.one_time).await,
        };
        let approval = key.approval(&signer.address, nonce).unwrap();
        let signed = vec![(approval, key.sign)];
        let instructions =
            prepare::execute(signed, &self.payer_address, &[moves], &options).unwrap();
        self.land(&instructions).await;
        println!("{} moved to its next key", signer.address);
    }

    //Builds the transaction `signers` and the tunnel sign and returns the code the program refuses it with, or nothing if Edgenet would take it.
    // Each signer whose place in `moving` says so moves to its next key in it, and the tunnel withdraws when `withdraws`.
    async fn refused(
        &self,
        signers: &[&Signer],
        moving: &[bool],
        way: Way,
        update: Update,
        proof: Vec<u8>,
        withdraws: bool,
    ) -> Option<u32> {
        let mut run = vec![];
        if withdraws {
            run.push(create_withdraw_instruction(
                &self.address,
                &self.payer_address,
                1_000,
            ));
        }
        let mut all: Vec<(prepare::Approval, prepare::Sign)> = vec![];
        let mut one_time = false;
        for (signer, moves) in signers.iter().zip(moving) {
            let key = signer.slot.key(signer.n).unwrap();
            if *moves {
                let next = signer.slot.next(signer.n).unwrap();
                run.push(next.moves(&signer.address, &self.payer_address).unwrap());
            }
            let nonce = fetch_vector_account(&self.rpc, &signer.address)
                .await
                .unwrap()
                .nonce;
            one_time |= key.one_time;
            all.push((key.approval(&signer.address, nonce).unwrap(), key.sign));
        }
        let tunnel = Account::from_address(self.address, self.tunnel.on(way));
        let nonce = fetch_vector_account(&self.rpc, &self.address)
            .await
            .unwrap()
            .nonce;
        let tunnel_sign: prepare::Sign = Box::new(move |_: &[u8]| Ok(proof.clone()));
        all.push((
            prepare::approval(&tunnel, nonce, update).unwrap(),
            tunnel_sign,
        ));
        let options = Options {
            before: &[],
            after: &[],
            valid_until: self.expiry(one_time).await,
        };
        let instructions = prepare::execute(all, &self.payer_address, &run, &options).unwrap();
        self.simulated(&instructions).await["InstructionError"][1]["Custom"]
            .as_u64()
            .map(|code| code as u32)
    }
}



fn code(error: TunnelError) -> Option<u32> {
    Some(error as u32)
}



#[tokio::test]
#[ignore]
async fn live_the_moment_path_refuses_the_other_order_a_signer_that_stays_and_a_closed_window() {
    let live = live();
    let identity = live.identity().await;
    let key = Identity::parse(&live.address, &identity).unwrap();
    let values = live.peek(&key.chains);
    let address = live.address;

    // a round whose drawn account of the person it puts first holds no MAYO-2 key now, so it is shown well inside the window.
    let mut quick = [[true; 4]; 2];
    for (p, person) in quick.iter_mut().enumerate() {
        for (place, account) in key.person(p as u8 + 1).iter().enumerate() {
            let data = live.data(&Address::new_from_array(*account)).await;
            let slot = Slot::new(&live.homes[p], PEOPLE, place as u32);
            person[place] = slot.current(data.as_deref()).unwrap().1.scheme != "mayo2";
        }
    }
    let (_, action) = moment::action(&address, 1_000, &live.payer_address);
    let plan = |r: &[u8; 32], round: u64| {
        let first = moment::first(&address, &key, r);
        let value = values[usize::from(first) - 1];
        moment::first_step(&address, &key, r, round, value, action).unwrap()
    };
    let beacon = live
        .opening(key.after, |r| {
            let (first, pick, _) = plan(r, 0);
            quick[usize::from(first) - 1][pick]
        })
        .await;
    let proof = Proof::new(beacon.round, &beacon.signature);
    let randomness = proof.randomness();
    let (first, pick, update) = plan(&randomness, beacon.round);
    let (_, _, earlier) = plan(&randomness, beacon.round - 1);
    println!(
        "round {} draws account {pick} of person {first}, who steps first",
        beacon.round
    );

    // the drawn account of the person who steps first, and an account of the other person, shown side by side.
    let n = usize::from(first) - 1;
    let place = quick[1 - n].iter().position(|quick| *quick).unwrap_or(0);
    let shown = |p: usize, place: usize| {
        let slot = Slot::new(&live.homes[p], PEOPLE, place as u32);
        live.show(slot, &key.person(p as u8 + 1)[place])
    };
    let (leads, follows) = tokio::join!(shown(n, pick), shown(1 - n, place));
    let proof = proof.as_bytes().to_vec();
    let way = Way::Moment;
    let other = live
        .refused(&[&follows], &[true], way, update, proof.clone(), false)
        .await;
    let stays = live
        .refused(&[&leads], &[false], way, update, proof.clone(), false)
        .await;
    let not_the_round = live
        .refused(
            &[&leads],
            &[true],
            Way::Moment,
            earlier,
            proof.clone(),
            false,
        )
        .await;
    let right = live
        .refused(&[&leads], &[true], way, update, proof.clone(), false)
        .await;

    // Once the window of 3 rounds has passed, the same step that Edgenet would have taken is refused.
    tokio::time::sleep(Duration::from_secs(20)).await;
    let late = live
        .refused(&[&leads], &[true], way, update, proof, false)
        .await;
    live.hide(&leads).await;
    live.hide(&follows).await;

    assert_eq!(other, code(TunnelError::WrongOrder));
    assert_eq!(stays, code(TunnelError::NotMoved));
    assert_eq!(not_the_round, code(TunnelError::AfterNotRound));
    assert_eq!(
        right, None,
        "the right step would have landed in its window"
    );
    assert_eq!(late, code(TunnelError::Closed));
}


#[tokio::test]
#[ignore]
async fn live_without_a_round_the_tunnel_refuses_a_missing_key_a_signer_that_stays_and_a_recovery_that_acts(
) {
    let live = live();
    let identity = live.identity().await;
    let key = Identity::parse(&live.address, &identity).unwrap();
    let first = live
        .show(Slot::new(&live.homes[0], PEOPLE, 0), &key.person(1)[0])
        .await;
    let second = live
        .show(Slot::new(&live.homes[1], PEOPLE, 0), &key.person(2)[0])
        .await;
    let key4 = Slot::holding(&live.key4, PEOPLE, key.key4).unwrap();
    let key4 = live
        .show(key4.expect("no key 4 in VT_KEY4_HOME"), key.key4)
        .await;
    let recovery = live
        .show(Slot::new(&live.recovery, PEOPLE, 0), key.recovery())
        .await;
    let new = Address::new_from_array(keys::random().unwrap());
    let names_new = Update::Recovery { key4: new };

    let no_key4 = live
        .refused(
            &[&first, &second],
            &[true, true],
            Way::Manual,
            Update::Manual,
            vec![],
            true,
        )
        .await;
    let key4_stays = live
        .refused(
            &[&first, &second, &key4],
            &[true, true, false],
            Way::Manual,
            Update::Manual,
            vec![],
            true,
        )
        .await;
    let manual = live
        .refused(
            &[&first, &second, &key4],
            &[true, true, true],
            Way::Manual,
            Update::Manual,
            vec![],
            true,
        )
        .await;
    let no_recovery = live
        .refused(
            &[&first, &second],
            &[true, true],
            Way::Recovery,
            names_new,
            vec![],
            false,
        )
        .await;
    let acts = live
        .refused(
            &[&first, &second, &recovery],
            &[true, true, true],
            Way::Recovery,
            names_new,
            vec![],
            true,
        )
        .await;
    let names_named = Update::Recovery {
        key4: first.address,
    };
    let named_twice = live
        .refused(
            &[&first, &second, &recovery],
            &[true, true, true],
            Way::Recovery,
            names_named,
            vec![],
            false,
        )
        .await;
    let recovers = live
        .refused(
            &[&first, &second, &recovery],
            &[true, true, true],
            Way::Recovery,
            names_new,
            vec![],
            false,
        )
        .await;
    for signer in [&first, &second, &key4, &recovery] {
        live.hide(signer).await;
    }

    assert_eq!(no_key4, code(TunnelError::Key4Missing));
    assert_eq!(key4_stays, code(TunnelError::NotMoved));
    assert_eq!(
        manual, None,
        "the right manual transaction would have landed"
    );
    assert_eq!(no_recovery, code(TunnelError::RecoveryMissing));
    assert_eq!(acts, code(TunnelError::RecoveryActs));
    assert_eq!(named_twice, code(TunnelError::BadKey));
    assert_eq!(recovers, None, "the right recovery would have landed");
}


#[tokio::test]
#[ignore]
async fn live_the_account_of_a_program_cannot_be_moved_to_the_key_of_someone_else() {
    let ledger = ledger();
    let payer = ledger.payer_address;
    // Two accounts of the demo program: the first is the one that is moved, the second pays and stays where it is.
    let (own, purse) = (party::program(&DEMO, 0), party::program(&DEMO, 1));
    let (at, pays_from) = (own.address, purse.address);

    // Shows each account's key unless it is whole on the ledger, and gives the second the lamports it pays if it lacks them..
    for key in [&own, &purse] {
        let whole = |data: &Vec<u8>| key.holds(data) && data[..32] != [0; 32];
        if !ledger.data(&key.address).await.as_ref().is_some_and(whole) {
            ledger.land(&key.show(&payer, &key.address).unwrap()).await;
        }
    }
    let len = ledger.data(&pays_from).await.unwrap().len();
    let rent = ledger
        .rpc
        .get_minimum_balance_for_rent_exemption(len)
        .await
        .unwrap();
    if ledger.rpc.get_balance(&pays_from).await.unwrap() < rent + PAYS {
        ledger.land(&[ops::fund(&payer, &pays_from, PAYS)]).await;
    }
    println!("{at} and {pays_from} show their keys, the demo program with the bytes 0 and 1");

    // the same transaction five times: the demo's word for both accounts and one withdraw from the second.
    // The first account is moved to its own key, to a stranger's key, to the key of another program and to the demo's key with another byte, and in the last one the second account is moved as well.
    let folder = tempfile::tempdir().unwrap();
    sealed::register(FolderKey::create(folder.path(), b"a passphrase for the stranger").unwrap());
    let stranger = party::party(0, &folder.path().join("stranger"), true).unwrap();
    let another = party::program(&vector_tunneling_sdk::ID, 0);
    let stays = own.moves(&at, &payer).unwrap();
    let cases = [
        vec![stays.clone()],
        vec![stranger.moves(&at, &payer).unwrap()],
        vec![another.moves(&at, &payer).unwrap()],
        vec![purse.moves(&at, &payer).unwrap()],
        vec![stays, purse.moves(&pays_from, &payer).unwrap()],
    ];
    let mut answers = vec![];
    for moved in cases {
        let words = [approve(&DEMO, &at), approve(&DEMO, &pays_from)];
        let options = Options {
            before: &words,
            after: &[],
            valid_until: ledger.expiry(false).await,
        };
        let mut run = vec![create_withdraw_instruction(&pays_from, &payer, PAYS)];
        run.extend(moved);
        let mut signed = vec![];
        for key in [&own, &purse] {
            let nonce = fetch_vector_account(&ledger.rpc, &key.address)
                .await
                .unwrap()
                .nonce;
            let sign: prepare::Sign = Box::new(|_: &[u8]| Ok(vec![]));
            signed.push((key.approval(&key.address, nonce).unwrap(), sign));
        }
        let instructions = prepare::execute(signed, &payer, &run, &options).unwrap();
        answers.push(ledger.simulated(&instructions).await);
    }

    // the demo's two words are instructions 0 and 1, and the first account's own check is instruction 2.
    let refused = json!({ "InstructionError": [2, "MissingRequiredSignature"] });
    assert_eq!(
        answers[0],
        Value::Null,
        "the move to its own key would have landed"
    );
    assert_eq!(answers[1], refused, "a move to a stranger's key");
    assert_eq!(answers[2], refused, "a move to another program's key");
    assert_eq!(
        answers[3], refused,
        "a move to its own program's key with another byte"
    );
    //A transaction that moves the account that pays is refused by the demo program itself, with its own error 1.
    let by_the_demo = json!({ "InstructionError": [0, { "Custom": 1 }] });
    assert_eq!(
        answers[4], by_the_demo,
        "the account that pays is moved too"
    );
}
