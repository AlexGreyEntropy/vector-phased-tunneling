// Two post-quantum signers in one transaction, offline aaginst our builds of Vector and the four verifiers.
// The client's copy of Blueshift's prepare must give exactly what Blueshift's own gives when the transaction fits in 4,096 bytes.
// Over that size Blueshift's refuses and the copy builds it, and every pair of the four keys lands a withdraw that both of them sign.


mod common;


use common::{create_and_fund, nonce, WITHDRAWN};
use mollusk_svm::{result::types::TransactionProgramResult, Mollusk};
use solana_account::Account;
use solana_address::Address;
use solana_xmss as xmss;
use vector_signer::{create_withdraw_instruction, Account as Vector, Options};
use vector_testing::{load_vector, outer_signer, process_transaction};
use vector_tunneling_client::{keys, prepare, v2};
use vector_xmss::Leaf;


const SCHEMES: [&str; 4] = ["mldsa44", "falcon512", "mayo2", "xmss"];


fn program(name: &str) -> String {
    format!("../vendor/blueshift/vector-{name}/target/deploy/vector_{name}_program")
}



fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&vector_mldsa44::ID, &program("mldsa44"));
    mollusk.add_program(&vector_falcon512::ID, &program("falcon512"));
    mollusk.add_program(&vector_mayo2::ID, &program("mayo2"));
    mollusk.add_program(&vector_xmss::ID, &program("xmss"));
    load_vector(&mut mollusk);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    mollusk
}



// One signer of a test: its account on the ledger, how it approves at a nonce, and how it signs.
struct Party {
    address: Address,
    account: Account,
    approve: Box<dyn Fn([u8; 32]) -> prepare::Approval>,
    blueshift: Box<dyn Fn([u8; 32]) -> vector_signer::Approval>,
    sign: prepare::Sign<'static>,
}



fn party(mollusk: &Mollusk, scheme: &str, n: u8, folder: &std::path::Path) -> Party {
    fn make<K>(
        mollusk: &Mollusk,
        vector: Vector<K>,
        len: usize,
        update: K::Update,
        sign: prepare::Sign<'static>,
    ) -> Party
    where
        K: vector_signer::Key + Clone + Send + Sync + 'static,
        K::Update: Copy + 'static,
    {
        let account = create_and_fund(mollusk, &vector, len);
        let (copy, theirs) = (vector.clone(), vector.clone());
        Party {
            address: vector.address(),
            account,
            approve: Box::new(move |nonce| prepare::approval(&copy, nonce, update).unwrap()),
            blueshift: Box::new(move |nonce| theirs.at(nonce, update)),
            sign,
        }
    }
    match scheme {
        "mldsa44" => {
            let (key, private) = keys::mldsa44_from_seed(&[n; 32]);
            let sign = Box::new(move |m: &[u8]| keys::mldsa44_sign(&private, m));
            make(
                mollusk,
                Vector::new(key),
                vector_mldsa44::IDENTITY_LEN,
                (),
                sign,
            )
        }
        "falcon512" => {
            let (public, secret) = keys::falcon512_new();
            let (key, secret) = keys::falcon512_from_bytes(&public, &secret).unwrap();
            let sign = Box::new(move |m: &[u8]| keys::falcon512_sign(&secret, m));
            make(
                mollusk,
                Vector::new(key),
                vector_falcon512::IDENTITY_LEN,
                (),
                sign,
            )
        }
        "mayo2" => {
            let (key, secret) = keys::mayo2_from_seed(&[n; mayo2::SECRET_KEY_BYTES]);
            let sign = Box::new(move |m: &[u8]| Ok(keys::mayo2_sign(&secret, m, &keys::random()?)));
            make(
                mollusk,
                Vector::new(key),
                vector_mayo2::IDENTITY_LEN,
                (),
                sign,
            )
        }
        _ => {
            let mut signer =
                xmss::SigningKey::create(folder.join(format!("xmss-{n}.key"))).unwrap();
            let vector = Vector::new(keys::xmss_key(&signer));
            let leaf = Leaf(signer.next_leaf());
            let sign = Box::new(move |m: &[u8]| keys::xmss_sign(&mut signer, m));
            make(mollusk, vector, vector_xmss::PUBLIC_KEY_LEN + 4, leaf, sign)
        }
    }
}


const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};


#[test]
fn the_copy_prepares_exactly_what_blueshifts_prepares() {
    let mollusk = mollusk();
    let folder = common::keyed();
    // every key alone, and a pair that stiill fits in 4,096 bytes.
    let cases: [&[&str]; 5] = [
        &["mldsa44"],
        &["falcon512"],
        &["mayo2"],
        &["xmss"],
        &["falcon512", "mayo2"],
    ];
    for (c, case) in cases.iter().enumerate() {
        let mut parties: Vec<Party> = case
            .iter()
            .enumerate()
            .map(|(i, s)| party(&mollusk, s, 10 + (c * 2 + i) as u8, folder.path()))
            .collect();
        let withdraw = [create_withdraw_instruction(
            &parties[0].address,
            &outer_signer(),
            WITHDRAWN,
        )];
        let ours: Vec<_> = parties
            .iter()
            .map(|p| (p.approve)(nonce(&p.account)))
            .collect();
        let theirs: Vec<_> = parties
            .iter()
            .map(|p| (p.blueshift)(nonce(&p.account)))
            .collect();
        let copy = prepare::prepare(&ours, &outer_signer(), &withdraw, &OPTIONS).unwrap();
        let original =
            vector_signer::prepare(&theirs, &outer_signer(), &withdraw, &OPTIONS).unwrap();
        assert_eq!(copy.digest, original.digest, "{case:?}");
        assert_eq!(copy.messages, original.messages, "{case:?}");
        let signatures: Vec<Vec<u8>> = parties
            .iter_mut()
            .zip(&copy.messages)
            .map(|(p, m)| (p.sign)(m).unwrap())
            .collect();
        assert_eq!(
            copy.finish(&signatures).unwrap(),
            original.finish(&signatures).unwrap(),
            "{case:?}"
        );
    }
}


#[test]
fn over_4096_bytes_blueshifts_prepare_refuses_and_the_copy_builds_it() {
    let mollusk = mollusk();
    let folder = common::keyed();
    let parties = [
        party(&mollusk, "mldsa44", 30, folder.path()),
        party(&mollusk, "mldsa44", 31, folder.path()),
    ];
    let withdraw = [create_withdraw_instruction(
        &parties[0].address,
        &outer_signer(),
        WITHDRAWN,
    )];
    let theirs: Vec<_> = parties
        .iter()
        .map(|p| (p.blueshift)(nonce(&p.account)))
        .collect();
    let refused = vector_signer::prepare(&theirs, &outer_signer(), &withdraw, &OPTIONS)
        .err()
        .unwrap();
    assert!(refused.to_string().contains("over the 4096"), "{refused}");
    let ours: Vec<_> = parties
        .iter()
        .map(|p| (p.approve)(nonce(&p.account)))
        .collect();
    assert!(prepare::prepare(&ours, &outer_signer(), &withdraw, &OPTIONS).is_ok());
}


#[test]
fn every_pair_of_the_four_keys_lands_a_withdraw_both_of_them_sign() {
    let mollusk = mollusk();
    let folder = common::keyed();
    let mut n = 40;
    for (i, first) in SCHEMES.iter().enumerate() {
        for second in &SCHEMES[i..] {
            let a = party(&mollusk, first, n, folder.path());
            let b = party(&mollusk, second, n + 1, folder.path());
            n += 2;
            let receiver = Address::new_unique();
            let withdraw = [create_withdraw_instruction(
                &a.address, &receiver, WITHDRAWN,
            )];
            let (nonce_a, nonce_b) = (nonce(&a.account), nonce(&b.account));
            let signers = vec![
                ((a.approve)(nonce_a), a.sign),
                ((b.approve)(nonce_b), b.sign),
            ];
            let ixs = prepare::execute(signers, &outer_signer(), &withdraw, &OPTIONS).unwrap();
            // The size it would have as a V2 transaction on Edgenet, paid by a throwaway key.
            let size = v2::compile(
                &ed25519_dalek::SigningKey::from_bytes(&[1; 32]),
                &ixs,
                1,
                1,
                [0; 32],
            )
            .unwrap()
            .len();
            assert!(size <= v2::MAX_SIZE, "{first}+{second}: {size} bytes");
            let accounts = [
                (a.address, a.account.clone()),
                (b.address, b.account.clone()),
                (receiver, Account::new(1_000_000, 0, &Address::default())),
            ];
            let result = process_transaction(&mollusk, &ixs, &accounts, &[]);
            assert_eq!(
                result.program_result,
                TransactionProgramResult::Success,
                "{first}+{second}"
            );
            let after = |x: &Address| {
                result
                    .resulting_accounts
                    .iter()
                    .find(|(k, _)| k == x)
                    .unwrap()
                    .1
                    .clone()
            };
            assert_eq!(
                after(&a.address).lamports,
                a.account.lamports - WITHDRAWN,
                "{first}+{second}"
            );
            assert_eq!(
                after(&receiver).lamports,
                1_000_000 + WITHDRAWN,
                "{first}+{second}"
            );
            assert_eq!(
                after(&b.address).lamports,
                b.account.lamports,
                "{first}+{second}"
            );
            assert_ne!(
                nonce(&after(&a.address)),
                nonce_a,
                "the first signer's nonce moves"
            );
            assert_ne!(
                nonce(&after(&b.address)),
                nonce_b,
                "the second signer's nonce moves"
            );
        }
    }
}



#[test]
fn a_one_time_key_signs_last_and_is_not_spent_when_another_key_refuses() {
    use std::sync::{Arc, Mutex};
    let mollusk = mollusk();
    let folder = common::keyed();
    let a = party(&mollusk, "mldsa44", 60, folder.path());
    let signer = Arc::new(Mutex::new(
        xmss::SigningKey::create(folder.path().join("last.key")).unwrap(),
    ));
    let vector = Vector::new(keys::xmss_key(&signer.lock().unwrap()));
    let account = create_and_fund(&mollusk, &vector, vector_xmss::PUBLIC_KEY_LEN + 4);
    let withdraw = [create_withdraw_instruction(
        &a.address,
        &outer_signer(),
        WITHDRAWN,
    )];
    // XMSS is listed fisrt, yet the ML-DSA-44 key signs first and refuses.
    let xmss_approval = prepare::approval(&vector, nonce(&account), Leaf(0)).unwrap();
    let held = signer.clone();
    let xmss_sign: prepare::Sign =
        Box::new(move |m: &[u8]| keys::xmss_sign(&mut held.lock().unwrap(), m));
    let refuse: prepare::Sign = Box::new(|_: &[u8]| Err("this key refuses".into()));
    let signers = vec![
        (xmss_approval, xmss_sign),
        ((a.approve)(nonce(&a.account)), refuse),
    ];
    assert!(prepare::execute(signers, &outer_signer(), &withdraw, &OPTIONS).is_err());
    assert_eq!(signer.lock().unwrap().next_leaf(), 0, "no leaf is spent");
}
