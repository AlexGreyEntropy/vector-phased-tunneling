// keys that stay off the ledger until they must sign, offline against our builds of Vector, the four verifiers and the tunnel as it is deployed.
// An account that was never created is shown in as few transactions as its key allows, signs, and moves to a new key that leaevs only its hash on the ledger.
// Every pair of the four schemes lands a moment in three steps, in which each drawn account is shown only for its step and moves in it, each step wiithin the size and the compute of one V2 transaction.



mod common;



use std::path::Path as Folder;


use common::{
    ledger,
    world::{rounds, World},
};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_xmss as xmss;
use vector_signer::{create_withdraw_instruction, Account as Vector, Key, Options};
use vector_tunneling_client::{keys, moment, prepare, v2};
use vector_tunneling_sdk::{Identity, Path, Tunnel, Update};
use vector_xmss::Leaf;



const SCHEMES: [&str; 4] = ["mldsa44", "falcon512", "mayo2", "xmss"];
const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};
const CHAIN: usize = 10;



// One key of a test, for an account at any address: what shows it there, how it approves there, what moves an account to it and how it signs.
struct TestKey {
    /// The address of an account this key creates..
    first: Address,
    // SHA256(verifier || key): all that an account holds of this key from its move until the key is shown.
    hash: [u8; 32],
    show: Box<dyn Fn(&Address, &Address) -> Vec<Instruction>>,
    approve: Box<dyn Fn(&Address, [u8; 32]) -> prepare::Approval>,
    moves: Box<dyn Fn(&Address, &Address) -> Instruction>,
    sign: prepare::Sign<'static>,
}



fn made<K>(key: K, update: K::Update, sign: prepare::Sign<'static>) -> TestKey
where
    K: Key + Clone + Send + Sync + 'static,
    K::Update: Copy + 'static,
{
    let hash = Sha256::new()
        .chain_update(key.verifier())
        .chain_update(key.identity())
        .finalize()
        .into();
    let (shown, approved, moved) = (key.clone(), key.clone(), key.clone());
    TestKey {
        first: Vector::new(key).address(),
        hash,
        show: Box::new(move |payer, at| {
            Vector::from_address(*at, shown.clone())
                .initialize(payer)
                .unwrap()
        }),
        approve: Box::new(move |at, nonce| {
            prepare::approval(&Vector::from_address(*at, approved.clone()), nonce, update).unwrap()
        }),
        // Vector's Migrate comes first of what its SDK returns, and the account signs it with the key it holds now.
        moves: Box::new(move |account, payer| {
            Vector::from_address(*account, moved.clone())
                .migrate(payer, &moved)
                .unwrap()
                .remove(0)
        }),
        sign,
    }
}



fn key(scheme: &str, n: u8, folder: &Folder) -> TestKey {
    match scheme {
        "mldsa44" => {
            let (key, private) = keys::mldsa44_from_seed(&[n; 32]);
            let sign = Box::new(move |m: &[u8]| keys::mldsa44_sign(&private, m));
            made(key, (), sign)
        }
        "falcon512" => {
            let (public, secret) = keys::falcon512_new();
            let (key, secret) = keys::falcon512_from_bytes(&public, &secret).unwrap();
            let sign = Box::new(move |m: &[u8]| keys::falcon512_sign(&secret, m));
            made(key, (), sign)
        }
        "mayo2" => {
            let (key, secret) = keys::mayo2_from_seed(&[n; mayo2::SECRET_KEY_BYTES]);
            let sign = Box::new(move |m: &[u8]| Ok(keys::mayo2_sign(&secret, m, &keys::random()?)));
            made(key, (), sign)
        }
        _ => {
            let mut signer =
                xmss::SigningKey::create(folder.join(format!("xmss-{n}.key"))).unwrap();
            let key = keys::xmss_key(&signer);
            let leaf = Leaf(signer.next_leaf());
            let sign = Box::new(move |m: &[u8]| keys::xmss_sign(&mut signer, m));
            made(key, leaf, sign)
        }
    }
}


// Whether `instructions` land as one V2 transaction now. Nothing changes on the ledger.
fn fits(world: &mut World, instructions: &[Instruction]) -> bool {
    let size = v2::size(&world.payer, instructions);
    if size.map_or(true, |size| size > v2::MAX_SIZE) {
        return false;
    }
    let before = (world.accounts.clone(), world.slot);
    let landed = world.send(instructions).is_ok();
    (world.accounts, world.slot) = before;
    landed
}



// shows `key` in the account at `at`, each transaction with as many Initialize instructions as land together.
// It returns how many instructions each transaction held and the compute it took.
fn show(world: &mut World, key: &TestKey, at: &Address) -> Vec<(usize, u64)> {
    let mut sent = vec![];
    let mut together: Vec<Instruction> = vec![];
    for initialize in (key.show)(&world.payer, at) {
        let mut longer = together.clone();
        longer.push(initialize.clone());
        if together.is_empty() || fits(world, &longer) {
            together = longer;
        } else {
            sent.push((together.len(), world.send(&together).unwrap()));
            together = vec![initialize];
        }
    }
    sent.push((together.len(), world.send(&together).unwrap()));
    sent
}


#[test]
fn each_scheme_shows_its_key_in_as_few_transactions_as_fit_and_moves_to_another_scheme() {
    let folder = common::keyed();
    // How many Initialize instructions each transaction holds when a key of the scheme is shhown.
    let planned = |scheme: &str| match scheme {
        "mldsa44" => vec![3],
        "mayo2" => vec![2; 6],
        _ => vec![1],
    };
    let held = |sent: &[(usize, u64)]| sent.iter().map(|(held, _)| *held).collect::<Vec<_>>();
    for (n, scheme) in (1..).zip(SCHEMES) {
        let mut world = ledger();
        let payer = world.payer;
        let old = key(scheme, n, folder.path());
        let at = old.first;
        assert!(world.account(&at).is_none());
        let sent = show(&mut world, &old, &at);
        println!("{scheme}: shown in {} transactions {sent:?}", sent.len());
        assert_eq!(held(&sent), planned(scheme));
        assert_ne!(world.nonce(&at), [0; 32]);

        // the account signs its own move to a key of the next scheme, and then holds only the hash of that key...
        let follows = SCHEMES[usize::from(n) % SCHEMES.len()];
        let next = key(follows, 100 + n, folder.path());
        let moves = [(next.moves)(&at, &payer)];
        let approval = (old.approve)(&at, world.nonce(&at));
        let own = prepare::execute(vec![(approval, old.sign)], &payer, &moves, &OPTIONS).unwrap();
        let units = world.send(&own).unwrap();
        println!("{scheme}: moved to {follows} by its own signature, {units} compute units");
        assert_eq!(world.identity(&at), next.hash);
        assert_eq!(world.nonce(&at), [0; 32]);

        // the next key is shown at the same address and signs there.
        let sent = show(&mut world, &next, &at);
        println!(
            "{follows} after {scheme}: shown in {} transactions {sent:?}",
            sent.len()
        );
        assert_eq!(held(&sent), planned(follows));
        assert_ne!(world.nonce(&at), [0; 32]);
        let funded = world.accounts.iter_mut().find(|(held, _)| *held == at);
        funded.unwrap().1.lamports += 10_000;
        let before = world.lamports(&at);
        let approval = (next.approve)(&at, world.nonce(&at));
        let withdraw = [create_withdraw_instruction(&at, &payer, 10_000)];
        let signed =
            prepare::execute(vec![(approval, next.sign)], &payer, &withdraw, &OPTIONS).unwrap();
        world.send(&signed).unwrap();
        assert_eq!(world.lamports(&at), before - 10_000);
    }
}



// a tunnel of two people whose four accounts each are all of one scheme, so the draw always gives that pair of schemes.
// None of the accounts it names is created.
struct Scene {
    world: World,
    people: [Vec<TestKey>; 2],
    tunnel: Vector<Tunnel>,
    values: [[u8; 32]; 2],
}



fn chain(seed: &[u8; 32], k: usize) -> [u8; 32] {
    (0..k).fold(*seed, |value, _| Sha256::digest(value).into())
}


fn scene(schemes: [&str; 2], folder: &Folder) -> Scene {
    let mut world = ledger();
    let seeds = [[1; 32], [2; 32]];
    let people = [0u8, 1].map(|p| {
        (0..4)
            .map(|i| key(schemes[usize::from(p)], 10 + 10 * p + i, folder))
            .collect::<Vec<TestKey>>()
    });
    let mut accounts: Vec<Address> = people.iter().flatten().map(|key| key.first).collect();
    // Key 4 and the recovery account are named and never created here.
    accounts.push(Address::new_unique());
    let key4 = Address::new_unique();
    let ends = [chain(&seeds[0], CHAIN), chain(&seeds[1], CHAIN)];
    let tunnel = Vector::new(Tunnel::new(0, ends, &key4, 1, 3, 32, 8, 20, 2, &accounts).unwrap());
    world.create(&tunnel, 1_000_000_000).unwrap();
    world.round = rounds().pop().unwrap().number;
    Scene {
        world,
        people,
        tunnel,
        values: [chain(&seeds[0], CHAIN - 1), chain(&seeds[1], CHAIN - 1)],
    }
}


#[test]
fn every_pair_of_schemes_lands_a_moment_in_which_both_drawn_accounts_move() {
    let round = rounds().pop().unwrap();
    let (mut largest, mut costliest) = ((0, String::new()), (0, String::new()));
    let mut stood_first = [0; 2];
    for (i, first) in SCHEMES.into_iter().enumerate() {
        for (j, second) in SCHEMES.into_iter().enumerate() {
            let folder = common::keyed();
            let mut scene = scene([first, second], folder.path());
            let payer = scene.world.payer;
            let tunnel = scene.tunnel.address();

            // each step's drawn account is shown only now, signs, and moves to its next key in the same transaction.
            let (withdraw, action) = moment::action(&tunnel, 5_000_000, &payer);
            let randomness = round.randomness();
            let mut moved = vec![];
            for step in 1..=3 {
                let held = scene.world.identity(&tunnel);
                let now = Identity::parse(&tunnel, &held).unwrap();
                let mut signers = vec![];
                let (update, run) = match step {
                    3 => {
                        let x = moment::last_slot(&tunnel, &now, &randomness).unwrap();
                        scene.world.slot = moment::window(scene.world.slot, x, 32);
                        (Update::Last, vec![withdraw.clone()])
                    }
                    _ => {
                        let first = moment::first(&tunnel, &now, &randomness);
                        let (pick, update, p) = match step {
                            1 => {
                                let value = scene.values[usize::from(first) - 1];
                                let number = round.number;
                                let planned = moment::first_step(
                                    &tunnel,
                                    &now,
                                    &randomness,
                                    number,
                                    value,
                                    action,
                                );
                                let (person, pick, update) = planned.unwrap();
                                stood_first[usize::from(person) - 1] += 1;
                                (pick, update, usize::from(person) - 1)
                            }
                            _ => {
                                let second = 3 - stood(&now);
                                let value = scene.values[usize::from(second) - 1];
                                let planned =
                                    moment::second_step(&tunnel, &now, &randomness, value);
                                let (person, pick, x, update) = planned.unwrap();
                                scene.world.slot = moment::window(scene.world.slot, x, 32);
                                (pick, update, usize::from(person) - 1)
                            }
                        };
                        let key = scene.people[p].swap_remove(pick);
                        let at = key.first;
                        assert!(scene.world.account(&at).is_none());
                        show(&mut scene.world, &key, &at);
                        let next = key_of_next(i + j + p, 50 + p as u8, folder.path());
                        let approval = (key.approve)(&at, scene.world.nonce(&at));
                        signers.push((approval, key.sign));
                        moved.push((at, next.hash));
                        (update, vec![(next.moves)(&at, &payer)])
                    }
                };
                let moment = Vector::from_address(tunnel, scene.tunnel.key().on(Path::Moment));
                let proof = round.proof();
                let with_proof: prepare::Sign = Box::new(move |_: &[u8]| Ok(proof.clone()));
                let nonce = scene.world.nonce(&tunnel);
                signers.push((
                    prepare::approval(&moment, nonce, update).unwrap(),
                    with_proof,
                ));
                let instructions = prepare::execute(signers, &payer, &run, &OPTIONS).unwrap();
                let size = v2::size(&payer, &instructions).unwrap();
                let units = scene.world.send(&instructions).unwrap();
                println!("{first} + {second}, step {step}: {size} bytes, {units} compute units");
                assert!(size <= v2::MAX_SIZE);
                let pair = format!("{first} + {second}, step {step}");
                if size > largest.0 {
                    largest = (size, pair.clone());
                }
                if units > costliest.0 {
                    costliest = (units, pair);
                }
            }
            for (address, hash) in moved {
                assert_eq!(scene.world.identity(&address), hash);
                assert_eq!(scene.world.nonce(&address), [0; 32]);
            }
        }
    }
    println!(
        "person 1 stood first in {} pairs and person 2 in {}",
        stood_first[0], stood_first[1]
    );
    assert!(stood_first[0] > 0 && stood_first[1] > 0);
    println!("the largest pair is {} with {} bytes", largest.1, largest.0);
    println!(
        "the costliest pair is {} with {} compute units",
        costliest.1, costliest.0
    );
}


// the person who stepped first in the action the tunnel holds now.
fn stood(key: &Identity) -> u8 {
    vector_tunneling_sdk::Stage::from_byte(key.stage)
        .unwrap()
        .first
}



/// A key of the scheme `turn` steps along the four, so the keys the accounts move to are of every scheme over the pairs.
fn key_of_next(turn: usize, n: u8, folder: &Folder) -> TestKey {
    key(SCHEMES[turn % SCHEMES.len()], n, folder)
}
