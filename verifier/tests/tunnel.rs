// the rules of the tunnel apart from the steps of a moment, offline: who must sign on the manual and recovery paths, which accounts must move to a new key, what a tunnel must be to be created, and what each refusal is.
// The people's accounts are ML-DSA-44 here, and the program checks any scheme's account the same way, by its Verify in the transaction.



mod common;


use common::{rounds, World};
use fips204::ml_dsa_44;
use mollusk_svm::result::types::TransactionProgramResult::{self, Failure};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use vector_mldsa44::MlDsa44;
use vector_signer::{create_withdraw_instruction, Account as Vector, Key, Options, SignError};
use vector_tunneling_client::{keys, prepare, v2};
use vector_tunneling_sdk::{
    stands_first, Identity, Path, Stage, Tunnel, TunnelError, Update, ACTION_AT, PROOF_LEN,
    STAGE_AT,
};



const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};
const IN_TUNNEL: u64 = 1_000_000_000;
const WITHDRAWN: u64 = 5_000_000;
const CHAIN: usize = 10;
const SPAN: u32 = 32;
const LATE: u32 = 8;
const LIFE: u32 = 20;


//The first seed of the keys the signers move to when a test does not name them.
const NEXT: u8 = 150;


// the value `k` steps along a person's chain from its seed.
fn chain(seed: &[u8; 32], k: usize) -> [u8; 32] {
    (0..k).fold(*seed, |value, _| Sha256::digest(value).into())
}


struct Account {
    vector: Vector<MlDsa44>,
    private: ml_dsa_44::PrivateKey,
}



fn account(seed: u8) -> Account {
    let (key, private) = keys::mldsa44_from_seed(&[seed; 32]);
    Account {
        vector: Vector::new(key),
        private,
    }
}


struct Scene {
    world: World,
    persons: Vec<Vec<Account>>,
    key4: Account,
    recovery: Account,
    tunnel: Vector<Tunnel>,
}



// a tunnel of `people` with 1 SOL, every account it names shown, and the clock at the newest real round.
fn scene(people: u8, odds: u64, window: u32, after: u64) -> Scene {
    let mut scene = hidden_scene(people, odds, window, after);
    for person in &scene.persons {
        for account in person {
            scene.world.create(&account.vector, 0).unwrap();
        }
    }
    scene.world.create(&scene.key4.vector, 0).unwrap();
    scene.world.create(&scene.recovery.vector, 0).unwrap();
    scene
}



// The same tunnel with none of the accounts it names created, so none of their keys is on the ledger.
fn hidden_scene(people: u8, odds: u64, window: u32, after: u64) -> Scene {
    let mut world = World::new();
    let persons: Vec<Vec<Account>> = (0..people)
        .map(|n| (0..4).map(|i| account(10 + 10 * n + i)).collect())
        .collect();
    let key4 = account(99);
    let recovery = account(98);
    let seeds = [[1; 32], [2; 32]];
    let ends = [
        chain(&seeds[0], CHAIN),
        if people == 2 {
            chain(&seeds[1], CHAIN)
        } else {
            [0; 32]
        },
    ];
    let mut addresses: Vec<Address> = persons
        .iter()
        .flatten()
        .map(|a| a.vector.address())
        .collect();
    addresses.push(recovery.vector.address());
    let key = Tunnel::new(
        after,
        ends,
        &key4.vector.address(),
        odds,
        window,
        SPAN,
        LATE,
        LIFE,
        people,
        &addresses,
    );
    let tunnel = Vector::new(key.unwrap());
    world.create(&tunnel, IN_TUNNEL).unwrap();
    world.round = rounds().pop().unwrap().number;
    Scene {
        world,
        persons,
        key4,
        recovery,
        tunnel,
    }
}


impl Scene {
    fn approve(&self, account: &Account) -> prepare::Approval {
        prepare::approval(
            &account.vector,
            self.world.nonce(&account.vector.address()),
            (),
        )
        .unwrap()
    }

    fn withdraw(&self) -> Instruction {
        create_withdraw_instruction(&self.tunnel.address(), &Address::new_unique(), WITHDRAWN)
    }

    /// Vector's Migrate that moves `account` to the key of `next`.
    fn moving(&self, account: &Account, next: &Account) -> Instruction {
        let mut moves = account
            .vector
            .migrate(&self.world.payer, next.vector.key())
            .unwrap();
        moves.remove(0)
    }

    /// A Migrate for each signer, each to a key of its own: what every transaction with the tunnel must carry.
    fn moves(&self, signers: &[&Account]) -> Vec<Instruction> {
        (signers.iter().zip(NEXT..))
            .map(|(signer, seed)| self.moving(signer, &account(seed)))
            .collect()
    }

    // what the Passthrough runs unless a test says otherwise: a withdraw from the tunnel, then the move of every signer.
    fn usual(&self, signers: &[&Account]) -> Vec<Instruction> {
        [vec![self.withdraw()], self.moves(signers)].concat()
    }

    fn on(&self, path: Path) -> Vector<Tunnel> {
        Vector::from_address(self.tunnel.address(), self.tunnel.key().on(path))
    }

    // the transaction `signers` and `tunnel` sign, the tunnel with `update` and `signature`, whose Passthrough runs `run`.
    fn transaction<K>(
        &self,
        signers: &[&Account],
        tunnel: &Vector<K>,
        update: K::Update,
        signature: Vec<u8>,
        run: &[Instruction],
    ) -> Vec<Instruction>
    where
        K: Key + Clone + Send + Sync + 'static,
    {
        let mut approvals: Vec<prepare::Approval> =
            signers.iter().map(|a| self.approve(a)).collect();
        let nonce = self.world.nonce(&tunnel.address());
        approvals.push(prepare::approval(tunnel, nonce, update).unwrap());
        let prepared = prepare::prepare(&approvals, &self.world.payer, run, &OPTIONS).unwrap();
        let mut signatures: Vec<Vec<u8>> = signers
            .iter()
            .zip(&prepared.messages)
            .map(|(a, message)| keys::mldsa44_sign(&a.private, message).unwrap())
            .collect();
        signatures.push(signature);
        prepared.finish(&signatures).unwrap()
    }

    fn manual(&self, signers: &[&Account]) -> Vec<Instruction> {
        self.manual_with(signers, &self.usual(signers))
    }

    // the manual transaction whose Passthrough runs `run`.
    fn manual_with(&self, signers: &[&Account], run: &[Instruction]) -> Vec<Instruction> {
        self.transaction(signers, &self.on(Path::Manual), Update::Manual, vec![], run)
    }

    // the recovery transaction: it names `key4` as the new key 4, and its Passthrough only moves the signers.
    fn recover(&self, signers: &[&Account], key4: &Address) -> Vec<Instruction> {
        self.recover_with(signers, key4, &self.moves(signers))
    }

    fn recover_with(
        &self,
        signers: &[&Account],
        key4: &Address,
        run: &[Instruction],
    ) -> Vec<Instruction> {
        let update = Update::Recovery { key4: *key4 };
        self.transaction(signers, &self.on(Path::Recovery), update, vec![], run)
    }

    /// a transaction where the tunnel's Verify writes `updates` as they are, with `proof` or with no signature.
    fn written(
        &self,
        signers: &[&Account],
        updates: Vec<(u16, Vec<u8>)>,
        proof: Option<Vec<u8>>,
        run: &[Instruction],
    ) -> Vec<Instruction> {
        let writes = Writes {
            tunnel: self.tunnel.key().clone(),
            updates,
            proof: proof.is_some(),
        };
        let tunnel = Vector::from_address(self.tunnel.address(), writes);
        self.transaction(signers, &tunnel, (), proof.unwrap_or_default(), run)
    }

    fn state(&self) -> (u64, [[u8; 32]; 2]) {
        let identity = self.world.identity(&self.tunnel.address());
        let key = Identity::parse(&self.tunnel.address(), &identity).unwrap();
        (key.after, key.chains)
    }

    //Key 4 as the tunnel account holds it now.
    fn stored_key4(&self) -> [u8; 32] {
        let identity = self.world.identity(&self.tunnel.address());
        *Identity::parse(&self.tunnel.address(), &identity)
            .unwrap()
            .key4
    }
}



// a tunnel key that writes whatever updates a test gives it, with a proof or with no signature: what each path must refuse.
#[derive(Clone)]
struct Writes {
    tunnel: Tunnel,
    updates: Vec<(u16, Vec<u8>)>,
    proof: bool,
}



impl Key for Writes {
    type Update = ();
    fn verifier(&self) -> Address {
        self.tunnel.verifier()
    }
    fn identity(&self) -> Vec<u8> {
        self.tunnel.identity()
    }
    fn state_len(&self) -> u16 {
        self.tunnel.state_len()
    }
    fn update(&self, _: &()) -> Result<Vec<u8>, SignError> {
        Ok(vec![])
    }
    fn updates(&self, _: &(), _: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, SignError> {
        Ok(self.updates.clone())
    }
    fn signature_len(&self) -> usize {
        match self.proof {
            true => PROOF_LEN,
            false => 0,
        }
    }
    fn verify_accounts(&self) -> Vec<AccountMeta> {
        self.tunnel.verify_accounts()
    }
}



fn code(result: Result<u64, TransactionProgramResult>) -> Option<u32> {
    match result {
        Err(Failure(_, ProgramError::Custom(code))) => Some(code),
        _ => None,
    }
}


fn refused(result: Result<u64, TransactionProgramResult>, error: TunnelError) {
    assert_eq!(code(result), Some(error as u32), "expected {error:?}");
}



#[test]
fn without_a_round_key_4_and_one_account_of_each_person_land_and_the_state_stays() {
    let mut scene = scene(2, 1, 3, 0);
    let state = scene.state();
    let key4 = scene.stored_key4();
    let ixs = scene.manual(&[&scene.persons[0][2], &scene.persons[1][3], &scene.key4]);
    let before = scene.world.lamports(&scene.tunnel.address());
    let units = scene.world.send(&ixs).unwrap();
    println!("the manual path lands in {units} compute units");
    assert_eq!(
        scene.world.lamports(&scene.tunnel.address()),
        before - WITHDRAWN
    );
    assert_eq!(scene.state(), state);
    assert_eq!(scene.stored_key4(), key4);
}


#[test]
fn without_a_round_and_without_key_4_it_is_refused() {
    let mut scene = scene(2, 1, 3, 0);
    let ixs = scene.manual(&[&scene.persons[0][2], &scene.persons[1][3]]);
    refused(scene.world.send(&ixs), TunnelError::Key4Missing);
}


#[test]
fn without_a_round_and_without_a_person_it_is_refused() {
    let mut scene = scene(2, 1, 3, 0);
    let ixs = scene.manual(&[&scene.persons[0][2], &scene.key4]);
    refused(scene.world.send(&ixs), TunnelError::SignerMissing);
}


//Without a round nothing says who stands first, so the manual and the recovery path land in either order.
#[test]
fn without_a_round_the_people_sign_in_either_order() {
    for swapped in [false, true] {
        let mut scene = scene(2, 1, 3, 0);
        let ixs = {
            let (a, b) = (&scene.persons[0][2], &scene.persons[1][3]);
            match swapped {
                false => scene.manual(&[a, b, &scene.key4]),
                true => scene.manual(&[b, a, &scene.key4]),
            }
        };
        scene.world.send(&ixs).unwrap();
    }
    for swapped in [false, true] {
        let mut scene = scene(2, 1, 3, 0);
        let new = account(97).vector.address();
        let ixs = {
            let (a, b) = (&scene.persons[0][2], &scene.persons[1][3]);
            match swapped {
                false => scene.recover(&[a, b, &scene.recovery], &new),
                true => scene.recover(&[b, a, &scene.recovery], &new),
            }
        };
        scene.world.send(&ixs).unwrap();
        assert_eq!(scene.stored_key4(), new.to_bytes());
    }
}



/// the number each refusal has on the ledger, as the README and the live proofs name it.
#[test]
fn the_refusals_keep_their_numbers() {
    assert_eq!(TunnelError::BadKey as u32, 0x100);
    assert_eq!(TunnelError::AfterNotRound as u32, 0x10d);
    assert_eq!(TunnelError::NotMoved as u32, 0x10e);
    assert_eq!(TunnelError::RecoveryMissing as u32, 0x10f);
    assert_eq!(TunnelError::RecoveryActs as u32, 0x110);
    assert_eq!(TunnelError::WrongOrder as u32, 0x111);
}


#[test]
fn a_tunnel_that_could_never_sign_is_never_created() {
    let mut world = World::new();
    let accounts: Vec<Address> = (0..9).map(|_| Address::new_unique()).collect();
    let twice: Vec<Address> = (0..9).map(|i| accounts[i.min(7)]).collect();
    let key4 = Address::new_unique();
    // Odds of 0, a second person without a chain end, one account named twice, key 4 that is also a person's account,
    // a span of 0, as many late slots as the span, and a life of 0.
    let usual = (SPAN, LATE, LIFE);
    for (odds, chains, key4, accounts, (span, late, life)) in [
        (0, [[1; 32], [2; 32]], key4, &accounts, usual),
        (1, [[1; 32], [0; 32]], key4, &accounts, usual),
        (1, [[1; 32], [2; 32]], key4, &twice, usual),
        (1, [[1; 32], [2; 32]], accounts[3], &accounts, usual),
        (1, [[1; 32], [2; 32]], key4, &accounts, (0, 0, LIFE)),
        (1, [[1; 32], [2; 32]], key4, &accounts, (SPAN, SPAN, LIFE)),
        (1, [[1; 32], [2; 32]], key4, &accounts, (SPAN, LATE, 0)),
    ] {
        let key = Tunnel::new(0, chains, &key4, odds, 3, span, late, life, 2, accounts);
        let tunnel = Vector::new(key.unwrap());
        assert_eq!(
            code(world.create(&tunnel, 0).map(|_| 0)),
            Some(TunnelError::BadKey as u32)
        );
    }
    //A tunnel made with a step under way, or with an action already stored, and then the same tunnel as it should be.
    let good = Tunnel::new(
        0,
        [[1; 32], [2; 32]],
        &key4,
        1,
        3,
        SPAN,
        LATE,
        LIFE,
        2,
        &accounts,
    );
    let good = good.unwrap();
    let ready = Stage {
        step: 2,
        first: 1,
        depths: [1, 1],
    };
    for (at, byte) in [(STAGE_AT, ready.to_byte()), (ACTION_AT, 7)] {
        let mut identity = good.identity_bytes().to_vec();
        identity[usize::from(at)] = byte;
        let tunnel = Vector::new(Tunnel::from_identity(identity));
        assert_eq!(
            code(world.create(&tunnel, 0).map(|_| 0)),
            Some(TunnelError::BadKey as u32)
        );
    }
    world.create(&Vector::new(good), 0).unwrap();
}



//The bit itself, worked out apart from this code with another SHA-256, so the rule cannot change unseen.
#[test]
fn who_stands_first_is_one_bit_of_a_fixed_hash() {
    let expected = [1, 1, 2, 2, 1, 2];
    for (i, first) in (0u8..).zip(expected) {
        let tunnel = Address::new_from_array([i; 32]);
        let values = [[0x20 + i; 32], [0x30 + i; 32]];
        assert_eq!(stands_first(&tunnel, &[0x10 + i; 32], &values), first);
    }
}



// The largest case: three ML-DSA-44 signers on the manual path, each moved to a new key in the same transaction.
#[test]
fn the_manual_path_moves_all_three_signers_to_new_keys() {
    let mut scene = scene(2, 1, 3, 0);
    let signers = [&scene.persons[0][2], &scene.persons[1][3], &scene.key4];
    let ixs = scene.manual(&signers);
    let size = v2::size(&scene.world.payer, &ixs).unwrap();
    let units = scene.world.send(&ixs).unwrap();
    println!("the manual path with three key moves: {size} bytes, {units} compute units");
    assert!(size <= v2::MAX_SIZE);
    for old in signers {
        assert_eq!(scene.world.nonce(&old.vector.address()), [0; 32]);
    }
}


#[test]
fn on_the_manual_path_every_signer_must_move_too() {
    // Person 1's account, person 2's account and key 4 in turn are left without their move.
    for left in 0..3 {
        let mut scene = scene(2, 1, 3, 0);
        let signers = [&scene.persons[0][2], &scene.persons[1][3], &scene.key4];
        let mut run = scene.usual(&signers);
        run.remove(1 + left);
        let ixs = scene.manual_with(&signers, &run);
        refused(scene.world.send(&ixs), TunnelError::NotMoved);
    }
}


// the recovery path: the recovery account and one account of each person name a new key 4, and nothing else happens.
#[test]
fn the_recovery_account_and_the_people_name_a_new_key_4() {
    let mut scene = scene(2, 1, 3, 0);
    let state = scene.state();
    let new = account(97);
    let signers = [&scene.persons[0][2], &scene.persons[1][3], &scene.recovery];
    let ixs = scene.recover(&signers, &new.vector.address());
    let size = v2::size(&scene.world.payer, &ixs).unwrap();
    let before = scene.world.lamports(&scene.tunnel.address());
    let units = scene.world.send(&ixs).unwrap();
    println!("the recovery path with three key moves: {size} bytes, {units} compute units");
    assert!(size <= v2::MAX_SIZE);
    assert_eq!(scene.stored_key4(), new.vector.address().to_bytes());
    assert_eq!(scene.state(), state);
    assert_eq!(scene.world.lamports(&scene.tunnel.address()), before);
    for old in signers {
        assert_eq!(scene.world.nonce(&old.vector.address()), [0; 32]);
    }

    // The old key 4 no longer lands the manual path, and the new one does once it is shown.
    let people = [&scene.persons[0][0], &scene.persons[1][0]];
    let ixs = scene.manual(&[people[0], people[1], &scene.key4]);
    refused(scene.world.send(&ixs), TunnelError::Key4Missing);
    scene.world.create(&new.vector, 0).unwrap();
    let ixs = scene.manual(&[people[0], people[1], &new]);
    scene.world.send(&ixs).unwrap();
}


#[test]
fn one_person_recovers_with_the_recovery_account_and_one_account() {
    let mut scene = scene(1, 1, 3, 0);
    let new = account(97).vector.address();
    let ixs = scene.recover(&[&scene.persons[0][1], &scene.recovery], &new);
    scene.world.send(&ixs).unwrap();
    assert_eq!(scene.stored_key4(), new.to_bytes());
}



#[test]
fn recovery_without_the_recovery_account_is_refused() {
    let mut scene = scene(2, 1, 3, 0);
    let new = account(97).vector.address();
    // Key 4 itself cannot name the next key 4.
    let ixs = scene.recover(
        &[&scene.persons[0][2], &scene.persons[1][3], &scene.key4],
        &new,
    );
    refused(scene.world.send(&ixs), TunnelError::RecoveryMissing);
}



#[test]
fn recovery_without_a_person_is_refused() {
    let mut scene = scene(2, 1, 3, 0);
    let new = account(97).vector.address();
    let ixs = scene.recover(&[&scene.persons[0][2], &scene.recovery], &new);
    refused(scene.world.send(&ixs), TunnelError::SignerMissing);
}



#[test]
fn recovery_cannot_act_for_the_tunnel() {
    let mut scene = scene(2, 1, 3, 0);
    let new = account(97).vector.address();
    let signers = [&scene.persons[0][2], &scene.persons[1][3], &scene.recovery];
    // The same transaction with a withdraw from the tunnel in its Passthrough.
    let ixs = scene.recover_with(&signers, &new, &scene.usual(&signers));
    refused(scene.world.send(&ixs), TunnelError::RecoveryActs);
}



#[test]
fn recovery_cannot_write_after_or_a_chain_end() {
    let new = account(97).vector.address().to_bytes().to_vec();
    // A later `after`, then another chain end for person 2, each written beside the new key 4.
    for (offset, bytes) in [(0, 9u64.to_le_bytes().to_vec()), (40, vec![5; 32])] {
        let mut scene = scene(2, 1, 3, 0);
        let signers = [&scene.persons[0][2], &scene.persons[1][3], &scene.recovery];
        let ixs = scene.written(
            &signers,
            vec![(offset, bytes), (72, new.clone())],
            None,
            &scene.moves(&signers),
        );
        refused(scene.world.send(&ixs), TunnelError::StateChanged);
    }
}



#[test]
fn recovery_cannot_name_an_account_the_tunnel_already_names() {
    // A person's account, the recovery account and the tunnel itself.
    for named in 0..3 {
        let mut scene = scene(2, 1, 3, 0);
        let new = [
            scene.persons[1][0].vector.address(),
            scene.recovery.vector.address(),
            scene.tunnel.address(),
        ][named];
        let signers = [&scene.persons[0][2], &scene.persons[1][3], &scene.recovery];
        let ixs = scene.recover(&signers, &new);
        refused(scene.world.send(&ixs), TunnelError::BadKey);
    }
}


#[test]
fn on_the_recovery_path_every_signer_must_move_too() {
    for left in 0..3 {
        let mut scene = scene(2, 1, 3, 0);
        let new = account(97).vector.address();
        let signers = [&scene.persons[0][2], &scene.persons[1][3], &scene.recovery];
        let mut run = scene.moves(&signers);
        run.remove(left);
        let ixs = scene.recover_with(&signers, &new, &run);
        refused(scene.world.send(&ixs), TunnelError::NotMoved);
    }
}
