// the key store of the client, offline against our builds of Vector, the four verifiers and the tunnel as it is deployed.
// A slot keeps every key one account has had: it shows a key in the transactions its scheme needs, and it moves the account to its next key.
// On the manual path key 4 and one account of each person are shown only to sign, and all three move in the same transaction, twice in a row.
// On the recovery path the recovery account names a new key 4 with them, and the folder of key 4 then finds the account the tunnel names.



mod common;



use common::{ledger, world::World};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_signer::{create_withdraw_instruction, Account as Vector, Options};
use vector_tunneling_client::{
    party::{key_path, party, Party, SCHEMES},
    prepare,
    store::{drawn_scheme, first_holding, per_transaction, Held, Slot},
    v2,
};
use vector_tunneling_sdk::{Identity, Path, Tunnel, TunnelError, Update};



const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};
const FILES: [&str; 4] = ["mldsa44.seed", "falcon512.key", "mayo2.seed", "xmss.key"];
const WITHDRAWN: u64 = 5_000_000;


fn data<'a>(world: &'a World, address: &Address) -> Option<&'a [u8]> {
    world.account(address).map(|account| &account.data[..])
}


fn fund(world: &mut World, address: &Address, lamports: u64) {
    let held = world.accounts.iter_mut().find(|(held, _)| held == address);
    held.expect("no such account").1.lamports += lamports;
}


// shows `key` in the account at `at` the way the client packs its Initialize instructions. It returns how many transactions that took.
fn show(world: &mut World, key: &Party, at: &Address) -> usize {
    let all = key.show(&world.payer, at).unwrap();
    let mut sent = 0;
    for together in all.chunks(per_transaction(key.scheme)) {
        world.send(together).unwrap();
        sent += 1;
    }
    sent
}


#[test]
fn a_random_byte_draws_each_of_the_four_schemes_equally_often() {
    let mut drawn = [0; 4];
    for byte in 0..=u8::MAX {
        drawn[drawn_scheme(byte)] += 1;
    }
    assert_eq!(drawn, [64; 4]);
}



#[test]
fn a_slot_makes_its_first_key_once_and_keeps_its_address() {
    let folder = common::keyed();
    let slot = Slot::new(folder.path(), 2, 3);
    assert_eq!(slot.kept(), 0);
    let address = slot.first(1).unwrap();
    assert_eq!(slot.kept(), 1);
    assert!(folder.path().join("account2-3-0.falcon512.key").exists());
    // Asking again makes nothing new, whatever scheme is named.
    assert_eq!(slot.first(0).unwrap(), address);
    assert_eq!(slot.kept(), 1);
    assert_eq!(slot.address().unwrap(), address);
    assert_eq!(slot.key(0).unwrap().scheme, "falcon512");
    let missing = slot.key(1).err().unwrap().to_string();
    assert_eq!(
        missing,
        format!("no key 1 of this account in {}", folder.path().display())
    );
    //Another slot of the same folder keeps otehr keys.
    assert_eq!(Slot::new(folder.path(), 2, 2).kept(), 0);
    assert_eq!(Slot::new(folder.path(), 1, 3).kept(), 0);
}



#[test]
fn the_next_key_is_made_once_and_is_the_same_when_asked_again() {
    let folder = common::keyed();
    let slot = Slot::new(folder.path(), 1, 0);
    let address = slot.first(0).unwrap();
    let next = slot.next(0).unwrap();
    let (scheme, commitment) = (next.scheme, next.commitment);
    let place = SCHEMES.iter().position(|known| *known == scheme).unwrap();
    assert!(folder
        .path()
        .join(format!("account1-0-1.{}", FILES[place]))
        .exists());
    assert_eq!(slot.kept(), 2);
    // a key file is held by one reader at a time, so the first is let go before the key is asked for again.
    drop(next);
    for _ in 0..8 {
        let again = slot.next(0).unwrap();
        assert_eq!((again.scheme, again.commitment), (scheme, commitment));
    }
    assert_eq!(slot.kept(), 2);
    // the account keeps the address of its first key.
    assert_eq!(slot.address().unwrap(), address);
    let missing = slot.next(5).err().unwrap().to_string();
    assert_eq!(
        missing,
        format!("no key 5 of this account in {}", folder.path().display())
    );
}



#[test]
fn each_scheme_is_shown_in_its_planned_transactions_and_hidden_again_by_its_own_key() {
    let planned = [1, 1, 6, 1];
    for (place, transactions) in planned.into_iter().enumerate() {
        let folder = common::keyed();
        let mut world = ledger();
        let payer = world.payer;
        let slot = Slot::new(folder.path(), 2, place as u32);
        let address = slot.first(place).unwrap();

        // Nothing is on the ledger bfeore the key is shown.
        let (generation, key, held) = slot.current(data(&world, &address)).unwrap();
        assert_eq!(
            (generation, held, key.scheme),
            (0, Held::Never, SCHEMES[place])
        );
        assert_eq!(show(&mut world, &key, &address), transactions);
        assert_ne!(world.nonce(&address), [0; 32]);
        drop(key);

        // The account signs its own move to the next key, and then holds only the hash of that key.
        let (generation, key, held) = slot.current(data(&world, &address)).unwrap();
        assert_eq!((generation, held), (0, Held::Shown));
        let next = slot.next(0).unwrap();
        let commitment = next.commitment;
        let approval = key.approval(&address, world.nonce(&address)).unwrap();
        let moves = [next.moves(&address, &payer).unwrap()];
        let own = prepare::execute(vec![(approval, key.sign)], &payer, &moves, &OPTIONS).unwrap();
        world.send(&own).unwrap();
        drop(next);
        assert_eq!(world.identity(&address), commitment);
        assert_eq!(world.nonce(&address), [0; 32]);

        // The next key is found by its hash, shown at the same address whatever its scheme, and signs there.
        let (generation, next, held) = slot.current(data(&world, &address)).unwrap();
        assert_eq!((generation, held), (1, Held::Hidden));
        assert_eq!(next.commitment, commitment);
        show(&mut world, &next, &address);
        drop(next);
        let (generation, next, held) = slot.current(data(&world, &address)).unwrap();
        assert_eq!((generation, held), (1, Held::Shown));
        fund(&mut world, &address, 10_000);
        let before = world.lamports(&address);
        let approval = next.approval(&address, world.nonce(&address)).unwrap();
        let withdraw = [create_withdraw_instruction(&address, &payer, 10_000)];
        let signed =
            prepare::execute(vec![(approval, next.sign)], &payer, &withdraw, &OPTIONS).unwrap();
        world.send(&signed).unwrap();
        assert_eq!(world.lamports(&address), before - 10_000);
    }
}


#[test]
fn a_next_key_that_never_landed_is_not_taken_for_the_key_the_account_holds() {
    let folder = common::keyed();
    let mut world = ledger();
    let payer = world.payer;
    let slot = Slot::new(folder.path(), 1, 0);
    let address = slot.first(1).unwrap();
    show(&mut world, &slot.key(0).unwrap(), &address);

    // Key 1 is made for a transaction that never lands, so the account still shows key 0.
    let unused = slot.next(0).unwrap().commitment;
    let (n, key, held) = slot.current(data(&world, &address)).unwrap();
    assert_eq!((n, held), (0, Held::Shown));

    // the move then lands with that same key 1, and the account holds its hash.
    let next = slot.next(0).unwrap();
    assert_eq!(next.commitment, unused);
    let approval = key.approval(&address, world.nonce(&address)).unwrap();
    let moves = [next.moves(&address, &payer).unwrap()];
    drop(next);
    let own = prepare::execute(vec![(approval, key.sign)], &payer, &moves, &OPTIONS).unwrap();
    world.send(&own).unwrap();

    // Key 2 is made and never lands either: the account is still key 1's.
    let waiting = slot.next(1).unwrap().commitment;
    assert_eq!(slot.kept(), 3);
    let (n, key, held) = slot.current(data(&world, &address)).unwrap();
    assert_eq!((n, held, key.commitment), (1, Held::Hidden, unused));
    assert_ne!(waiting, unused);
}


#[test]
fn a_key_only_partly_written_is_found_and_completed() {
    let folder = common::keyed();
    let mut world = ledger();
    let slot = Slot::new(folder.path(), 2, 2);
    let address = slot.first(2).unwrap();
    let key = slot.key(0).unwrap();
    let all = key.show(&world.payer, &address).unwrap();
    world.send(&all[..per_transaction(key.scheme)]).unwrap();
    assert_eq!(world.nonce(&address), [0; 32]);
    drop(key);

    // The slot knows the key although the account cannot sign yet, and sendnig every Initialize again completes it.
    let (generation, key, held) = slot.current(data(&world, &address)).unwrap();
    assert_eq!((generation, held), (0, Held::Shown));
    assert_eq!(show(&mut world, &key, &address), 6);
    assert_ne!(world.nonce(&address), [0; 32]);
}



#[test]
fn a_slot_does_not_take_a_key_it_does_not_keep_for_its_own() {
    let (ours, theirs) = (common::keyed(), common::keyed());
    let mut world = ledger();
    let slot = Slot::new(ours.path(), 2, 0);
    let address = slot.first(1).unwrap();
    let other = Slot::new(theirs.path(), 2, 0);
    let foreign = other.first(1).unwrap();
    show(&mut world, &other.key(0).unwrap(), &foreign);
    let refused = slot.current(data(&world, &foreign)).err().unwrap();
    assert_eq!(
        refused.to_string(),
        "the account holds a key that is not kept in this folder"
    );
    let refused = slot.current(Some(&[1, 2, 3])).err().unwrap();
    assert_eq!(
        refused.to_string(),
        format!("{address} is not a vector account")
    );
}


#[test]
fn the_manual_path_takes_the_first_account_that_holds_the_scheme_asked_for() {
    let now = ["mayo2", "xmss", "mayo2", "mldsa44"];
    assert_eq!(first_holding(&now, "mayo2"), Some(0));
    assert_eq!(first_holding(&now, "xmss"), Some(1));
    assert_eq!(first_holding(&now, "mldsa44"), Some(3));
    assert_eq!(first_holding(&now, "falcon512"), None);
}


fn chain(seed: &[u8; 32], k: usize) -> [u8; 32] {
    (0..k).fold(*seed, |value, _| Sha256::digest(value).into())
}


// a tunnel of two people, key 4 and a recovery account, none of them created. `first` gives the scheme of each person's first key by its place, and `key4` that of key 4.
// The folders are person 1's, person 2's, key 4's and the recovery account's.
struct Scene {
    world: World,
    homes: [tempfile::TempDir; 4],
    tunnel: Vector<Tunnel>,
}



fn scene(first: impl Fn(usize) -> usize, key4: usize) -> Scene {
    let homes = [0; 4].map(|_| common::keyed());
    let mut world = ledger();
    let mut accounts = vec![];
    for home in &homes[..2] {
        for place in 0..4 {
            let slot = Slot::new(home.path(), 2, place);
            accounts.push(slot.first(first(place as usize)).unwrap());
        }
    }
    let key4 = Slot::new(homes[2].path(), 2, 0).first(key4).unwrap();
    accounts.push(Slot::new(homes[3].path(), 2, 0).first(0).unwrap());
    let ends = [chain(&[1; 32], 10), chain(&[2; 32], 10)];
    let tunnel = Tunnel::new(0, ends, &key4, 16, 3, 32, 8, 20, 2, &accounts);
    let tunnel = Vector::new(tunnel.unwrap());
    world.create(&tunnel, 1_000_000_000).unwrap();
    Scene {
        world,
        homes,
        tunnel,
    }
}


/// Key 4 as the tunnel account holds it now.
fn stored_key4(scene: &Scene) -> [u8; 32] {
    let address = scene.tunnel.address();
    let identity = scene.world.identity(&address);
    *Identity::parse(&address, &identity).unwrap().key4
}


/// One manual transaction: each of `signing` is shown if it must be, signs and moves to its next key, and the tunnel withdraws.
/// It returns the size and the compute, or what the ledger refused.
fn manual(scene: &mut Scene, signing: &[Slot]) -> Result<(usize, u64), String> {
    let withdraw =
        create_withdraw_instruction(&scene.tunnel.address(), &scene.world.payer, WITHDRAWN);
    transact(scene, signing, Path::Manual, Update::Manual, vec![withdraw])
}



/// One recovery transaction: the signers move like on the manual path, the tunnel names `key4` as its new key 4 and runs nothing else.
fn recover(scene: &mut Scene, signing: &[Slot], key4: &Address) -> Result<(usize, u64), String> {
    let update = Update::Recovery { key4: *key4 };
    transact(scene, signing, Path::Recovery, update, vec![])
}


fn transact(
    scene: &mut Scene,
    signing: &[Slot],
    path: Path,
    update: Update,
    mut run: Vec<Instruction>,
) -> Result<(usize, u64), String> {
    let payer = scene.world.payer;
    let address = scene.tunnel.address();
    let mut signers = vec![];
    let mut moved = vec![];
    for slot in signing {
        let at = slot.address().unwrap();
        let (n, key, _) = slot.current(data(&scene.world, &at)).unwrap();
        show(&mut scene.world, &key, &at);
        let next = slot.next(n).unwrap();
        run.push(next.moves(&at, &payer).unwrap());
        moved.push((at, next.commitment));
        let approval = key.approval(&at, scene.world.nonce(&at)).unwrap();
        signers.push((approval, key.sign));
    }
    let tunnel = Vector::from_address(address, scene.tunnel.key().on(path));
    let nonce = scene.world.nonce(&address);
    let no_proof: prepare::Sign = Box::new(|_: &[u8]| Ok(vec![]));
    signers.push((prepare::approval(&tunnel, nonce, update).unwrap(), no_proof));
    let instructions = prepare::execute(signers, &payer, &run, &OPTIONS).unwrap();
    let size = v2::size(&payer, &instructions).unwrap();
    let units = scene
        .world
        .send(&instructions)
        .map_err(|refused| format!("{refused:?}"))?;
    for (at, commitment) in moved {
        assert_eq!(scene.world.identity(&at), commitment);
        assert_eq!(scene.world.nonce(&at), [0; 32]);
    }
    Ok((size, units))
}



#[test]
fn the_manual_path_shows_and_moves_key_4_and_one_account_of_each_person_twice_in_a_row() {
    // each person keeps one first key of every scheme and key 4 starts as ML-DSA-44.
    let mut scene = scene(|place| place, 0);
    let address = scene.tunnel.address();
    let funded = scene.world.lamports(&address);

    // Person 1 signs with its MAYO-2 account, person 2 with its XMSS account, and key 4 signs with them.
    let signing = [
        Slot::new(scene.homes[0].path(), 2, 2),
        Slot::new(scene.homes[1].path(), 2, 3),
        Slot::new(scene.homes[2].path(), 2, 0),
    ];
    for turn in 0..2 {
        for slot in &signing {
            let at = slot.address().unwrap();
            let (n, _, held) = slot.current(data(&scene.world, &at)).unwrap();
            let expected = match turn {
                0 => Held::Never,
                _ => Held::Hidden,
            };
            assert_eq!((n, held), (turn, expected));
        }
        let (size, units) = manual(&mut scene, &signing).unwrap();
        println!("manual turn {turn}: {size} bytes, {units} compute units");
        assert!(size <= v2::MAX_SIZE);
    }
    assert_eq!(scene.world.lamports(&address), funded - 2 * WITHDRAWN);
}



#[test]
fn the_manual_path_lands_with_three_signers_of_any_one_scheme() {
    for (at, scheme) in SCHEMES.into_iter().enumerate() {
        let mut scene = scene(|_| at, at);
        let signing = [
            Slot::new(scene.homes[0].path(), 2, 0),
            Slot::new(scene.homes[1].path(), 2, 0),
            Slot::new(scene.homes[2].path(), 2, 0),
        ];
        let (size, units) = manual(&mut scene, &signing).unwrap();
        println!("three {scheme}: {size} bytes, {units} compute units");
        assert!(size <= v2::MAX_SIZE);
    }
}



#[test]
fn the_largest_manual_transaction_fits_in_one_v2_transaction() {
    // Three ML-DSA-44 signers carry the largest signatures, and their moves to keys of the three other schemes name the most accounts.
    let mut scene = scene(|_| 0, 0);
    let signing = [
        Slot::new(scene.homes[0].path(), 2, 0),
        Slot::new(scene.homes[1].path(), 2, 0),
        Slot::new(scene.homes[2].path(), 2, 0),
    ];
    for (home, at) in scene.homes[..3].iter().zip(1..) {
        drop(party(at, &key_path(at, home.path(), "account2-0-1."), true).unwrap());
    }
    let (size, units) = manual(&mut scene, &signing).unwrap();
    println!("the largest manual transaction: {size} bytes, {units} compute units");
    assert!(size <= v2::MAX_SIZE);
}


#[test]
fn a_folder_finds_the_account_at_an_address_and_gives_its_first_unused_place() {
    let home = common::keyed();
    // Nothing is kept yet, so the first unused place is place 0, and then place 1...
    let a = Slot::unused(home.path(), 2).first(0).unwrap();
    assert_eq!(Slot::new(home.path(), 2, 0).address().unwrap(), a);
    let b = Slot::unused(home.path(), 2).first(1).unwrap();
    assert_eq!(Slot::new(home.path(), 2, 1).address().unwrap(), b);
    assert_ne!(a, b);
    assert_eq!(Slot::unused(home.path(), 2).kept(), 0);
    for address in [a, b] {
        let found = Slot::holding(home.path(), 2, address.as_array()).unwrap();
        assert_eq!(found.unwrap().address().unwrap(), address);
    }
    assert!(Slot::holding(home.path(), 2, &[9; 32]).unwrap().is_none());
    // The keys of a tunnel of one person are not those of a tunnel of two.
    assert!(Slot::holding(home.path(), 1, a.as_array())
        .unwrap()
        .is_none());
}


#[test]
fn the_recovery_account_and_one_account_of_each_person_name_a_new_key_4_that_then_signs() {
    let mut scene = scene(|place| place, 0);
    let address = scene.tunnel.address();
    let funded = scene.world.lamports(&address);
    let old = Slot::new(scene.homes[2].path(), 2, 0);
    let people = [
        Slot::new(scene.homes[0].path(), 2, 1),
        Slot::new(scene.homes[1].path(), 2, 0),
    ];
    let recovery = Slot::new(scene.homes[3].path(), 2, 0);

    // the new key 4 is a new account at the first unused place of key 4's folder, and it is not created.
    let key4 = Slot::unused(scene.homes[2].path(), 2).first(0).unwrap();
    assert_ne!(key4, old.address().unwrap());
    let signing = [people[0].clone(), people[1].clone(), recovery];
    let (size, units) = recover(&mut scene, &signing, &key4).unwrap();
    println!("the recovery: {size} bytes, {units} compute units");
    assert_eq!(stored_key4(&scene), key4.to_bytes());
    assert_eq!(scene.world.lamports(&address), funded);
    assert!(data(&scene.world, &key4).is_none_or(<[u8]>::is_empty));

    //The folder of key 4 finds the account the tunnel names now, and the manual path lands with it.
    let found = Slot::holding(scene.homes[2].path(), 2, &stored_key4(&scene)).unwrap();
    let signing = [people[0].clone(), people[1].clone(), found.unwrap()];
    manual(&mut scene, &signing).unwrap();
    assert_eq!(scene.world.lamports(&address), funded - WITHDRAWN);

    // the old key 4 signs for the tunnel no more.
    let signing = [people[0].clone(), people[1].clone(), old];
    let refused = manual(&mut scene, &signing).unwrap_err();
    let missing = format!("Custom({})", TunnelError::Key4Missing as u32);
    assert!(refused.contains(&missing), "{refused}");
}
