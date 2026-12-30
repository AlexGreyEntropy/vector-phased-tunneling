// Key 4 and the recovery account with a Winternitz key, offline against our builds of Vector, the five verifiers and the tunnel.
// A Winternitz key signs once and names the next key of its account in the same signature, which the tunnel then moves the account to, so every next key of such an account is a Winternitz key again.
// The library keeps each key in its own file and gives the same signature again for the same message, and none for any other...



mod common;


use common::{
    ledger,
    world::{rounds, World},
};
use mollusk_svm::program::{create_program_account_loader_v3, loader_keys};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_signer::{create_withdraw_instruction, Account as Vector, Options};
use vector_tunneling_client::{
    party::{self, Party},
    peer, prepare,
    store::{drawn_scheme, per_transaction, Held, Slot},
};
use vector_tunneling_sdk::{Identity, Path as Way, Tunnel, Update};



const WITHDRAWN: u64 = 1_000_000;
const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};


fn chain(seed: &[u8; 32], k: usize) -> [u8; 32] {
    (0..k).fold(*seed, |value, _| Sha256::digest(value).into())
}



// The ledger of the client's tests with the Winternitz verifier added, our build of Blueshift's source.
fn with_winternitz() -> World {
    let mut world = ledger();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vendor/blueshift/vector-winternitz/target/deploy/vector_winternitz_program.so"
    );
    let program = std::fs::read(path).expect("build the Winternitz verifier first");
    let id = vector_winternitz::ID;
    world
        .mollusk
        .add_program_with_loader_and_elf(&id, &loader_keys::LOADER_V3, &program);
    world
        .accounts
        .push((id, create_program_account_loader_v3(&id)));
    world
}



struct Scene {
    world: World,
    homes: [tempfile::TempDir; 4],
    tunnel: Vector<Tunnel>,
}



// A tunnel of two people whose key 4 or recovery account starts with a Winternitz key, as `key4` and `recovery` say, and an ML-DSA-44 key otherwise.
// Person 1's keys are in the first folder and person 2's in the second, key 4's in the third and the recovery account's in the fourth.
fn scene(key4: usize, recovery: usize) -> Scene {
    let homes = [0; 4].map(|_| common::keyed());
    let mut world = with_winternitz();
    let mut accounts = vec![];
    for home in &homes[..2] {
        for place in 0..4 {
            accounts.push(Slot::new(home.path(), 2, place).first(0).unwrap());
        }
    }
    let key4 = Slot::new(homes[2].path(), 2, 0).first(key4).unwrap();
    accounts.push(Slot::new(homes[3].path(), 2, 0).first(recovery).unwrap());
    let ends = [chain(&[1; 32], 10), chain(&[2; 32], 10)];
    let key = Tunnel::new(0, ends, &key4, 16, 3, 32, 8, 20, 2, &accounts);
    let tunnel = Vector::new(key.unwrap());
    world.create(&tunnel, 1_000_000_000).unwrap();
    world.round = rounds().pop().unwrap().number;
    Scene {
        world,
        homes,
        tunnel,
    }
}


impl Scene {
    fn data(&self, at: &Address) -> Option<Vec<u8>> {
        self.world.account(at).map(|account| account.data.clone())
    }

    // The key the account of `slot` holds now, shown on the ledger unless it is already wohle there, with the Migrate to its next key.
    fn shown(&mut self, slot: &Slot) -> (Party, Address, Instruction) {
        let at = slot.address().unwrap();
        let data = self.data(&at);
        let (n, key, _) = slot.current(data.as_deref()).unwrap();
        let whole = data.is_some_and(|data| key.holds(&data) && data[..32] != [0; 32]);
        if !whole {
            for together in key
                .show(&self.world.payer, &at)
                .unwrap()
                .chunks(per_transaction(key.scheme))
            {
                self.world.send(together).unwrap();
            }
        }
        let moves = slot.next(n).unwrap().moves(&at, &self.world.payer).unwrap();
        (key, at, moves)
    }

    // One transaction of the tunnel on `way` with `update`: the first account of each person and the account of `last`, every one shown and moved.
    fn transact(
        &mut self,
        last: &Slot,
        way: Way,
        update: Update,
        pays: bool,
    ) -> Result<u64, String> {
        let address = self.tunnel.address();
        let mut run = vec![];
        if pays {
            run.push(create_withdraw_instruction(
                &address,
                &self.world.payer,
                WITHDRAWN,
            ));
        }
        let mut signers: Vec<(prepare::Approval, prepare::Sign)> = vec![];
        let persons = [0, 1].map(|n| Slot::new(self.homes[n].path(), 2, 0));
        for slot in persons.iter().chain([last]) {
            let (key, at, moves) = self.shown(slot);
            run.push(moves);
            let approval = key.approval(&at, self.world.nonce(&at)).unwrap();
            signers.push((approval, key.sign));
        }
        let tunnel = Vector::from_address(address, self.tunnel.key().on(way));
        let approval = prepare::approval(&tunnel, self.world.nonce(&address), update).unwrap();
        signers.push((approval, Box::new(|_: &[u8]| Ok(vec![]))));
        let instructions = prepare::execute(signers, &self.world.payer, &run, &OPTIONS).unwrap();
        self.world
            .send(&instructions)
            .map_err(|refused| format!("{refused:?}"))
    }
}



#[test]
fn key_4_with_a_winternitz_key_signs_the_manual_path_twice_and_moves_to_a_winternitz_key_each_time()
{
    let mut s = scene(party::WINTERNITZ, 0);
    let address = s.tunnel.address();
    let key4 = Slot::new(s.homes[2].path(), 2, 0);
    let at = key4.address().unwrap();
    let before = s.world.lamports(&address);
    for (landed, n) in [(1, 1), (2, 2)] {
        s.transact(&key4, Way::Manual, Update::Manual, true)
            .unwrap();
        assert_eq!(s.world.lamports(&address), before - landed * WITHDRAWN);
        // Key 4 now holds only the hash of its next key, which is a Winternitz key again.
        let next = key4.key(n).unwrap();
        assert_eq!(next.scheme, party::KINDS[party::WINTERNITZ]);
        assert_eq!(s.world.identity(&at), next.commitment);
    }
}



#[test]
fn a_recovery_account_with_a_winternitz_key_names_a_new_key_4() {
    let mut s = scene(0, party::WINTERNITZ);
    let address = s.tunnel.address();
    let recovery = Slot::new(s.homes[3].path(), 2, 0);
    let new = Slot::unused(s.homes[2].path(), 2).first(0).unwrap();
    s.transact(
        &recovery,
        Way::Recovery,
        Update::Recovery { key4: new },
        false,
    )
    .unwrap();
    let held = s.world.identity(&address);
    let key = Identity::parse(&address, &held).unwrap();
    assert_eq!(*key.key4, new.to_bytes());
    let next = recovery.key(1).unwrap();
    assert_eq!(next.scheme, party::KINDS[party::WINTERNITZ]);
    assert_eq!(
        s.world.identity(&recovery.address().unwrap()),
        next.commitment
    );
}



#[test]
fn a_winternitz_key_gives_the_same_signature_again_for_the_same_message_and_signs_no_other() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    assert!(!slot.signed(0).unwrap());
    let mut sign = slot.key(0).unwrap().sign;
    let first = sign(&[7; 32]).unwrap();
    assert_eq!(sign(&[7; 32]).unwrap(), first);
    drop(sign);
    assert!(slot.signed(0).unwrap());
    // the record is in the key's file, so a later command gets the same signature again and nothing for another message.
    let mut again = slot.key(0).unwrap().sign;
    assert_eq!(again(&[7; 32]).unwrap(), first);
    let refused = again(&[8; 32]).unwrap_err().to_string();
    assert_eq!(refused, "every leaf is spent");
}


#[test]
fn a_winternitz_key_is_never_drawn_and_an_account_that_holds_one_keeps_winternitz() {
    for byte in 0..=255 {
        assert_ne!(drawn_scheme(byte), party::WINTERNITZ);
    }
    assert_eq!(party::named("winternitz"), None);
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    for n in 0..3 {
        assert_eq!(
            slot.next(n).unwrap().scheme,
            party::KINDS[party::WINTERNITZ]
        );
    }
    // Its file has the name of the kind.
    assert!(home.path().join("account2-0-0.winternitz.key").exists());
}



#[test]
fn the_other_machine_builds_the_same_approval_for_a_shown_winternitz_account() {
    let home = common::keyed();
    let mut world = with_winternitz();
    let payer = world.payer;
    let slot = Slot::new(home.path(), 2, 0);
    let at = slot.first(party::WINTERNITZ).unwrap();
    let key = slot.key(0).unwrap();
    for together in key
        .show(&payer, &at)
        .unwrap()
        .chunks(per_transaction(key.scheme))
    {
        world.send(together).unwrap();
    }
    let data = world.account(&at).unwrap().data.clone();
    let nonce = world.nonce(&at);
    let own = key.approval(&at, nonce).unwrap();
    let writes = own.writes().to_vec();
    //The other machine reads the key from the ledger, takes it as one that signs once and builds the same digest.
    let other = peer::shown(&at, &data, &writes).unwrap();
    assert!(other.one_time);
    let mine = prepare::prepare(&[own], &payer, &[], &OPTIONS).unwrap();
    let theirs = prepare::prepare(&[other.approval], &payer, &[], &OPTIONS).unwrap();
    assert_eq!(mine.digest, theirs.digest);
}



#[test]
fn the_lines_vt_prints_for_a_winternitz_key_are_as_agreed() {
    assert_eq!(
        party::WINTERNITZ_MISS,
        "the transaction did not land: a Winternitz key signs only once, so run the same command again to send the same signed transaction"
    );
    assert_eq!(
        party::WINTERNITZ_SPENT,
        "the signed transaction can no longer land, since the tunnel or the account has moved on. This Winternitz key is spent and signs nothing more."
    );
    assert_eq!(
        party::WINTERNITZ_ONCE,
        "a Winternitz key signs once: a transaction of the tunnel that lands before its signed one kills that signature, and a spent recovery account cannot be replaced"
    );
    assert_eq!(
        party::WINTERNITZ_PERSONS,
        "only key 4 and the recovery account can hold a Winternitz key"
    );
    assert_eq!(
        party::WINTERNITZ_WAITS,
        "this Winternitz key has signed a transaction that has not landed yet: run the same command again to send it"
    );
    assert_eq!(
        party::KIND_UNKNOWN,
        "the kind of the old key 4 is not known on this machine, so the new key 4 is an ML-DSA-44 key"
    );
}



#[test]
fn a_record_holds_the_tunnel_nonce_and_stays_that_of_the_one_transaction_a_winternitz_key_signed() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    assert!(!slot.has_records());
    // the record is written while the key is held, which keeps its file locekd, so it is not opened again.
    let key = slot.key(0).unwrap();
    assert!(!key.signed);
    slot.note(0, key.signed, &[1; 32], None).unwrap();
    assert!(slot.has_records());
    assert!(home.path().join("account2-0-0.nonce").exists());
    assert_eq!(slot.noted(0).unwrap().unwrap().nonce, [1; 32]);
    // before the key signs, the record follows the transaction it is about to sign.
    slot.note(0, key.signed, &[2; 32], None).unwrap();
    assert_eq!(slot.noted(0).unwrap().unwrap().nonce, [2; 32]);
    let mut sign = key.sign;
    sign(&[7; 32]).unwrap();
    drop(sign);
    let key = slot.key(0).unwrap();
    assert!(key.signed);
    slot.note(0, key.signed, &[3; 32], None).unwrap();
    assert_eq!(slot.noted(0).unwrap().unwrap().nonce, [2; 32]);
}


#[test]
fn a_record_beside_a_key_of_the_four_schemes_is_written_each_time() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 1);
    slot.first(0).unwrap();
    let key = slot.key(0).unwrap();
    assert!(!key.signed);
    slot.note(0, key.signed, &[1; 32], None).unwrap();
    slot.note(0, key.signed, &[2; 32], None).unwrap();
    let noted = slot.noted(0).unwrap().unwrap();
    assert_eq!(noted.nonce, [2; 32]);
    assert_eq!(noted.key4, None);
}


#[test]
fn a_record_is_not_written_through_a_link_in_its_place() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 1);
    slot.first(0).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("kept.txt");
    std::fs::write(&target, b"a file of the user").unwrap();
    std::os::unix::fs::symlink(&target, home.path().join("account2-1-0.nonce")).unwrap();
    let error = slot.note(0, false, &[1; 32], None).unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error),
        Some(libc::ELOOP)
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"a file of the user");
}



#[test]
fn a_recovery_record_keeps_the_new_key_4_after_the_nonce() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    let key4 = Address::new_unique();
    slot.note(0, false, &[5; 32], Some(&key4)).unwrap();
    let noted = slot.noted(0).unwrap().unwrap();
    assert_eq!(noted.nonce, [5; 32]);
    assert_eq!(noted.key4, Some(key4));
    let file = home.path().join("account2-0-0.nonce");
    assert_eq!(std::fs::read(&file).unwrap().len(), 64);
    //a file of another length is no record.
    std::fs::write(&file, [5; 40]).unwrap();
    assert!(slot.noted(0).unwrap().is_none());
}



#[test]
fn a_record_goes_before_the_key_signs_a_move_of_its_own_account_unless_it_has_signed() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    let key = slot.key(0).unwrap();
    slot.forget(0, key.signed).unwrap();
    slot.note(0, key.signed, &[1; 32], None).unwrap();
    slot.forget(0, key.signed).unwrap();
    assert!(slot.noted(0).unwrap().is_none());
    // Once the key has signed, its record stays that of the transaction it signed...
    slot.note(0, key.signed, &[2; 32], None).unwrap();
    let mut sign = key.sign;
    sign(&[7; 32]).unwrap();
    drop(sign);
    let key = slot.key(0).unwrap();
    slot.forget(0, key.signed).unwrap();
    assert_eq!(slot.noted(0).unwrap().unwrap().nonce, [2; 32]);
}



#[test]
fn an_account_waits_while_it_shows_its_key_and_its_record_holds_the_tunnel_nonce() {
    let (a, b) = ([1; 32], [2; 32]);
    let home = common::keyed();
    // a Winternitz key waits only once it has signed.
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    assert!(!slot.waits(0, true, &a).unwrap());
    slot.note(0, false, &a, None).unwrap();
    assert!(!slot.waits(0, true, &a).unwrap());
    let mut sign = slot.key(0).unwrap().sign;
    sign(&[7; 32]).unwrap();
    drop(sign);
    assert!(slot.waits(0, true, &a).unwrap());
    assert!(!slot.waits(0, true, &b).unwrap());
    assert!(!slot.waits(0, false, &a).unwrap());
    //Person 2's own key waits whlie it shows that key and its record holds the tunnel's nonce.
    let person = Slot::new(home.path(), 2, 1);
    person.first(0).unwrap();
    assert!(!person.waits(0, true, &a).unwrap());
    person.note(0, false, &a, None).unwrap();
    assert!(person.waits(0, true, &a).unwrap());
    assert!(!person.waits(0, true, &b).unwrap());
    assert!(!person.waits(0, false, &a).unwrap());
}



#[test]
fn a_refusal_of_another_message_is_told_apart_by_the_tunnel_nonce() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    let mut sign = slot.key(0).unwrap().sign;
    sign(&[7; 32]).unwrap();
    assert!(party::refused(&sign(&[8; 32]).unwrap_err()));
    assert!(!party::refused(&sign(&[8; 31]).unwrap_err()));
    let (a, b) = ([1; 32], [2; 32]);
    assert_eq!(party::refusal(Some(a), &a), party::WINTERNITZ_WAITS);
    assert_eq!(party::refusal(Some(a), &b), party::WINTERNITZ_SPENT);
    assert_eq!(party::refusal(None, &a), party::WINTERNITZ_SPENT);
}



#[test]
fn an_account_tells_whether_its_keys_are_winternitz_keys() {
    let home = common::keyed();
    let winternitz = Slot::new(home.path(), 2, 0);
    winternitz.first(party::WINTERNITZ).unwrap();
    assert!(winternitz.is_winternitz());
    let other = Slot::new(home.path(), 2, 1);
    other.first(0).unwrap();
    assert!(!other.is_winternitz());
    assert!(!Slot::new(home.path(), 2, 2).is_winternitz());
}


#[test]
fn a_shown_winternitz_account_is_read_as_the_key_on_the_ledger_and_not_as_a_later_key_kept_beside_it(
) {
    let mut s = scene(party::WINTERNITZ, 0);
    let key4 = Slot::new(s.homes[2].path(), 2, 0);
    let (key, at, _) = s.shown(&key4);
    drop(key);
    assert_eq!(key4.kept(), 3);
    let data = s.data(&at).unwrap();
    let (n, _, held) = key4.current(Some(&data)).unwrap();
    assert_eq!((n, held), (0, Held::Shown));
}


#[test]
fn an_xmss_account_is_refused_beside_a_winternitz_key_and_every_other_pair_is_taken() {
    assert_eq!(
        party::beside_winternitz(true, true),
        Err(party::WINTERNITZ_XMSS)
    );
    assert_eq!(party::beside_winternitz(true, false), Ok(()));
    assert_eq!(party::beside_winternitz(false, true), Ok(()));
    assert_eq!(party::beside_winternitz(false, false), Ok(()));
    assert_eq!(
        party::WINTERNITZ_XMSS,
        "an XMSS account cannot sign beside a Winternitz key, since its leaf changes the signed message on every try: name another scheme"
    );
}



#[test]
fn a_record_stands_beside_its_own_key_and_one_beside_a_later_key_counts() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    drop(slot.next(0).unwrap());
    assert!(!slot.has_records());
    slot.note(1, false, &[4; 32], None).unwrap();
    assert!(home.path().join("account2-0-1.nonce").exists());
    assert!(!home.path().join("account2-0-0.nonce").exists());
    assert_eq!(slot.noted(1).unwrap().unwrap().nonce, [4; 32]);
    assert!(slot.noted(0).unwrap().is_none());
    assert!(slot.has_records());
}



#[test]
fn a_winternitz_key_signs_once_so_a_transaction_it_signs_gets_no_expiry() {
    let home = common::keyed();
    let winternitz = Slot::new(home.path(), 2, 0);
    winternitz.first(party::WINTERNITZ).unwrap();
    assert!(winternitz.key(0).unwrap().one_time);
    let mldsa44 = Slot::new(home.path(), 2, 1);
    mldsa44.first(0).unwrap();
    assert!(!mldsa44.key(0).unwrap().one_time);
}


#[test]
fn a_winternitz_signature_writes_the_hash_of_the_next_key_of_its_account() {
    let home = common::keyed();
    let slot = Slot::new(home.path(), 2, 0);
    slot.first(party::WINTERNITZ).unwrap();
    let key = slot.key(0).unwrap();
    // Opening key 0 made key 1, the next key its signature names.
    let path = home.path().join("account2-0-1.winternitz.key");
    let next = party::winternitz_public(&path, false).unwrap();
    assert_ne!(next, [0; vector_winternitz::PUBLIC_KEY_LEN]);
    let expected = vector_signer::Key::identity(&vector_winternitz::Winternitz::new(next));
    let approval = key.approval(&key.address, [1; 32]).unwrap();
    assert_eq!(approval.writes(), expected.as_slice());
}
