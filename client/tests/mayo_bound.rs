// How much compute one MAYO-2 signature check can take at most, measured on the verifier file the tunnel tests load.
// The check costs one constant and a part the signature asks for: compute = C0 + 11*W + 9*E + 55*NZ, where over the 5 vectors of 86 nibbles NZ counts the nibbles that are not zero, W adds up their places counted from 1, and E counts in each vector the places after its last nibble of one fixed value, or all 86 if it has none.
// The first test measures random keys and signatures, finds that fixed value itself, checks that C0 is one number for all of them and that the formula gives the exact compute of made-up signatures at both ends.
// The second test lands the heaviest tunnel transactions and adds the most their MAYO-2 signatures can ask for.
// The formula is measured here, not proven for every signature.


mod common;



use common::{
    ledger,
    world::{rounds, World},
};
use mollusk_svm::result::types::TransactionProgramResult;
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use vector_signer::{create_withdraw_instruction, Account as Vector, Options};
use vector_tunneling_client::{
    keys, moment,
    party::Party,
    prepare,
    store::{per_transaction, Slot},
};
use vector_tunneling_sdk::{Identity, Path as Way, Tunnel, Update};


// a MAYO-2 signature is the last 239 bytes of its Verify: 5 vectors of 86 nibbles in the first 215 bytes, then the salt.
const N: usize = 86;
const K: usize = 5;
const S_BYTES: usize = 215;
const SIG: usize = 239;
const MOST_W: u64 = 5 * (86 * 87 / 2);
const MOST_E: u64 = 430;
const MOST_NZ: u64 = 430;
const MOST_DATA: u64 = 11 * MOST_W + 9 * MOST_E + 55 * MOST_NZ;


const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};



fn nibbles(sig: &[u8]) -> Vec<u8> {
    (0..K * N)
        .map(|i| match i % 2 {
            0 => sig[i / 2] & 15,
            _ => sig[i / 2] >> 4,
        })
        .collect()
}



// W, E and NZ of a signature, with `first` as the fixed value that E counts from.
fn shape(sig: &[u8], first: u8) -> (u64, u64, u64) {
    let s = nibbles(sig);
    let (mut w, mut e, mut nz) = (0, 0, 0);
    for c in 0..K {
        let vector = &s[c * N..(c + 1) * N];
        let mut last = None;
        for (j, nibble) in vector.iter().enumerate() {
            if *nibble != 0 {
                w += j as u64 + 1;
                nz += 1;
            }
            if *nibble == first {
                last = Some(j);
            }
        }
        e += match last {
            Some(j) => (N - 1 - j) as u64,
            None => N as u64,
        };
    }
    (w, e, nz)
}



fn data_part(sig: &[u8]) -> u64 {
    let (w, e, nz) = shape(sig, 9);
    11 * w + 9 * e + 55 * nz
}



// the compute one instruction takes alone, and whether it passed.
fn units(world: &mut World, instruction: &Instruction) -> (u64, bool) {
    for meta in &instruction.accounts {
        if world.account(&meta.pubkey).is_none() {
            world.accounts.push((meta.pubkey, Account::default()));
        }
    }
    world.mollusk.warp_to_slot(world.slot);
    let result = world.mollusk.process_transaction_instructions(
        std::slice::from_ref(instruction),
        &world.accounts,
        Some(&world.payer),
    );
    (
        result.compute_units_consumed,
        result.program_result == TransactionProgramResult::Success,
    )
}



#[test]
fn the_compute_of_a_mayo2_check_is_one_constant_plus_what_its_signature_asks_for() {
    let keys_tried: usize = std::env::var("MAYO_KEYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let messages = 5;
    // for each signature: the compute of its Verify alone, the compute of the whole signed withdraw, and the signature.
    let mut samples: Vec<(u64, u64, Vec<u8>)> = vec![];
    let mut last = None;
    for _ in 0..keys_tried {
        let mut world = ledger();
        let payer = world.payer;
        let seed = keys::random::<{ mayo2::SECRET_KEY_BYTES }>().unwrap();
        let (key, _) = keys::mayo2_from_seed(&seed);
        let account = Vector::new(key);
        world.create(&account, 1_000_000_000).unwrap();
        let at = account.address();
        let receiver = Address::new_unique();
        for n in 0..messages {
            let withdraw = [create_withdraw_instruction(&at, &receiver, 1_000_000 + n)];
            let approval = prepare::approval(&account, world.nonce(&at), ()).unwrap();
            let (_, secret) = keys::mayo2_from_seed(&seed);
            let sign: prepare::Sign =
                Box::new(move |m: &[u8]| Ok(keys::mayo2_sign(&secret, m, &keys::random()?)));
            let signed =
                prepare::execute(vec![(approval, sign)], &payer, &withdraw, &OPTIONS).unwrap();
            assert_eq!(signed[0].program_id, vector_mayo2::ID);
            assert_eq!(signed[0].data.len(), SIG);
            let (alone, passed) = units(&mut world, &signed[0]);
            assert!(passed);
            last = Some(signed[0].clone());
            let whole = world.send(&signed).unwrap();
            samples.push((alone, whole, signed[0].data.clone()));
        }
        // the crafted signatures run against the last key, whose account this world still holds.
        if samples.len() == keys_tried * messages as usize {
            let valid = last.clone().unwrap();
            let c0 = samples.last().unwrap().0 - data_part(&valid.data);
            let mut wrong_salt = valid.clone();
            wrong_salt.data[SIG - 1] ^= 1;
            let (refused, passed) = units(&mut world, &wrong_salt);
            assert!(!passed);
            println!(
                "the same signature with one salt bit changed is refused after {refused} units, the valid one passes after {}: {} more",
                samples.last().unwrap().0,
                refused as i64 - samples.last().unwrap().0 as i64
            );
            let delta = refused as i64 - samples.last().unwrap().0 as i64;
            for (name, byte) in [
                ("every nibble 1", 0x11u8),
                ("every nibble 9", 0x99),
                ("every nibble 0", 0x00),
                ("every nibble 15", 0xff),
                ("nibbles 1 and 0 in turn", 0x01),
                ("nibbles 0 and 1 in turn", 0x10),
            ] {
                let mut made = valid.clone();
                made.data[..S_BYTES].fill(byte);
                let (got, passed) = units(&mut world, &made);
                assert!(!passed);
                let (w, e, nz) = shape(&made.data, 9);
                let said = c0 as i64 + data_part(&made.data) as i64 + delta;
                println!("made-up signature, {name}: W {w} E {e} NZ {nz}: measured {got}, the formula says {said}, difference {}", got as i64 - said);
                assert_eq!(got as i64, said, "{name}");
            }
        }
    }

    // The fixed value is the one for which the rest is the same number for every sample.
    let mut fits = vec![];
    for first in 1..=15u8 {
        let rest: Vec<i64> = samples
            .iter()
            .map(|(alone, _, sig)| {
                let (w, e, nz) = shape(sig, first);
                *alone as i64 - (11 * w + 9 * e + 55 * nz) as i64
            })
            .collect();
        let (low, high) = (*rest.iter().min().unwrap(), *rest.iter().max().unwrap());
        if low == high {
            fits.push((first, low));
        }
    }
    println!(
        "values for which the rest is one number over all {} samples: {fits:?}",
        samples.len()
    );
    assert_eq!(fits.len(), 1);
    let (first, c0) = fits[0];
    assert_eq!(first, 9);

    let alone: Vec<u64> = samples.iter().map(|sample| sample.0).collect();
    let whole: Vec<u64> = samples.iter().map(|sample| sample.1).collect();
    let data: Vec<u64> = samples.iter().map(|sample| data_part(&sample.2)).collect();
    let others: Vec<u64> = samples.iter().map(|sample| sample.1 - sample.0).collect();
    let span = |v: &[u64]| (*v.iter().min().unwrap(), *v.iter().max().unwrap());
    println!("{keys_tried} random keys, {messages} signatures each");
    println!("the Verify alone: {:?}; its part that depends on the signature: {:?}; the constant C0: {c0}", span(&alone), span(&data));
    println!(
        "the most the signature can ask for: 11*{MOST_W} + 9*{MOST_E} + 55*{MOST_NZ} = {MOST_DATA}"
    );
    println!(
        "the most one MAYO-2 Verify takes by this formula, with the constant these keys gave: {}",
        c0 as u64 + MOST_DATA
    );
    println!("the rest of a signed withdraw (Advance and Passthrough): {:?}; the whole signed withdraw measured: {:?}", span(&others), span(&whole));
    println!(
        "the most one signed withdraw takes by this formula: {}",
        c0 as u64 + MOST_DATA + span(&others).1
    );
}


// One account with its key shown: the key, its approval and its move.
struct Own {
    key: Party,
    approval: prepare::Approval,
    moves: Instruction,
}


fn own(world: &mut World, slot: &Slot, at: Address) -> Own {
    let payer = world.payer;
    let data = world.account(&at).map(|account| account.data.clone());
    let (n, key, _) = slot.current(data.as_deref()).unwrap();
    for together in key
        .show(&payer, &at)
        .unwrap()
        .chunks(per_transaction(key.scheme))
    {
        world.send(together).unwrap();
    }
    let moves = slot.next(n).unwrap().moves(&at, &payer).unwrap();
    let approval = key.approval(&at, world.nonce(&at)).unwrap();
    Own {
        key,
        approval,
        moves,
    }
}


/// the worst case of a tunnel transaction: what it took, less what its MAYO-2 signatures asked for, plus the most each of them can ask for.
fn worst(name: &str, units: u64, instructions: &[Instruction]) {
    let mayo: Vec<&Instruction> = instructions
        .iter()
        .filter(|ix| ix.program_id == vector_mayo2::ID)
        .collect();
    let asked: u64 = mayo
        .iter()
        .map(|ix| data_part(&ix.data[ix.data.len() - SIG..]))
        .sum();
    let worst = units - asked + mayo.len() as u64 * MOST_DATA;
    println!("{name}: {} MAYO-2 signers, measured {units}, their signatures asked for {asked}, with the most they can ask for: {worst} of 1400000, room {}", mayo.len(), 1_400_000i64 - worst as i64);
    assert!(worst < 1_400_000);
}



#[test]
fn the_heaviest_tunnel_transactions_stay_under_the_limit_with_the_worst_mayo2_signatures() {
    for _ in 0..3 {
        // Every account of both people, and key 4, starts with a MAYO-2 key.
        let homes = [0; 4].map(|_| common::keyed());
        let mut world = ledger();
        let payer = world.payer;
        let mut accounts = vec![];
        for home in &homes[..2] {
            for place in 0..4 {
                accounts.push(Slot::new(home.path(), 2, place).first(2).unwrap());
            }
        }
        let key4 = Slot::new(homes[2].path(), 2, 0).first(2).unwrap();
        accounts.push(Slot::new(homes[3].path(), 2, 0).first(2).unwrap());
        let seeds = [[1u8; 32], [2u8; 32]];
        let chain = |seed: &[u8; 32], k: usize| {
            (0..k).fold(*seed, |v, _| -> [u8; 32] { Sha256::digest(v).into() })
        };
        let ends = [chain(&seeds[0], 10), chain(&seeds[1], 10)];
        let tunnel = Tunnel::new(0, ends, &key4, 1, 3, 32, 8, 20, 2, &accounts);
        let tunnel = Vector::new(tunnel.unwrap());
        world.create(&tunnel, 1_000_000_000).unwrap();
        let address = tunnel.address();
        let round = rounds().pop().unwrap();
        world.round = round.number;
        let held = world.identity(&address);
        let key = Identity::parse(&address, &held).unwrap();
        let receiver = Address::new_unique();

        // the two steps of a moment that a person signs, while every account of both people still holds its first MAYO-2 key.
        let randomness = round.randomness();
        let (_, action) = moment::action(&address, 1_000_000, &receiver);
        let mut picks = [0; 2];
        for step in 1..=2 {
            let held = world.identity(&address);
            let now = Identity::parse(&address, &held).unwrap();
            let person = match step {
                1 => moment::first(&address, &now, &randomness),
                _ => 3 - moment::first(&address, &key, &randomness),
            };
            let n = usize::from(person) - 1;
            let value = chain(&seeds[n], 9);
            let (pick, update) = match step {
                1 => {
                    let planned = moment::first_step(
                        &address,
                        &now,
                        &randomness,
                        round.number,
                        value,
                        action,
                    );
                    let (_, pick, update) = planned.unwrap();
                    (pick, update)
                }
                _ => {
                    let planned = moment::second_step(&address, &now, &randomness, value);
                    let (_, pick, x, update) = planned.unwrap();
                    world.slot = moment::window(world.slot, x, 32);
                    (pick, update)
                }
            };
            picks[n] = pick;
            let at = Address::new_from_array(key.person(person)[pick]);
            let shown = own(&mut world, &Slot::new(homes[n].path(), 2, pick as u32), at);
            assert_eq!(shown.key.scheme, "mayo2");
            let proof = round.proof();
            let with_proof: prepare::Sign = Box::new(move |_: &[u8]| Ok(proof.clone()));
            let on = Vector::from_address(address, tunnel.key().on(Way::Moment));
            let signers = vec![
                (shown.approval, shown.key.sign),
                (
                    prepare::approval(&on, world.nonce(&address), update).unwrap(),
                    with_proof,
                ),
            ];
            let run = [shown.moves];
            let instructions = prepare::execute(signers, &payer, &run, &OPTIONS).unwrap();
            let units = world.send(&instructions).unwrap();
            let name = format!("step {step} of a moment, one MAYO-2 key and the round's proof");
            worst(&name, units, &instructions);
        }

        // then the manual path: an account of each person that has not signed yet, and key 4, three MAYO-2 signatures.
        let places = picks.map(|pick| (pick + 1) % 4);
        let one = own(
            &mut world,
            &Slot::new(homes[0].path(), 2, places[0] as u32),
            Address::new_from_array(key.person(1)[places[0]]),
        );
        let two = own(
            &mut world,
            &Slot::new(homes[1].path(), 2, places[1] as u32),
            Address::new_from_array(key.person(2)[places[1]]),
        );
        let four = own(&mut world, &Slot::new(homes[2].path(), 2, 0), key4);
        for shown in [&one, &two, &four] {
            assert_eq!(shown.key.scheme, "mayo2");
        }
        let run = vec![
            create_withdraw_instruction(&address, &receiver, 1_000_000),
            one.moves,
            two.moves,
            four.moves,
        ];
        let on = Vector::from_address(address, tunnel.key().on(Way::Manual));
        let no_proof: prepare::Sign = Box::new(|_: &[u8]| Ok(vec![]));
        let signers = vec![
            (one.approval, one.key.sign),
            (two.approval, two.key.sign),
            (four.approval, four.key.sign),
            (
                prepare::approval(&on, world.nonce(&address), Update::Manual).unwrap(),
                no_proof,
            ),
        ];
        let instructions = prepare::execute(signers, &payer, &run, &OPTIONS).unwrap();
        let units = world.send(&instructions).unwrap();
        worst("manual path, three MAYO-2 keys", units, &instructions);
    }
}
