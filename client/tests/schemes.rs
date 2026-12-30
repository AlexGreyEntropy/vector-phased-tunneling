// Creates, funds and withdraws from a Vector account of each post-quantum key, offline against our builds of the programs.
// A withdraw signed by the rigght key lands, and one signed by another key of the same scheme is refused and moves nothing.
// For XMSS, a second withdraw ladns at the next leaf, as the key file has recorded the first.



mod common;


use common::{create_and_fund, mollusk, nonce, withdraw, WITHDRAWN};
use solana_address::Address;
use solana_xmss as xmss;
use vector_signer::Account as Vector;
use vector_testing::outer_signer;
use vector_tunneling_client::{keys, ops};
use vector_xmss::Leaf;


const DEPLOY: &str = "../vendor/blueshift";



fn program(name: &str) -> String {
    format!("{DEPLOY}/vector-{name}/target/deploy/vector_{name}_program")
}



#[test]
fn mldsa44_withdraw_lands_and_another_key_is_refused() {
    let mollusk = mollusk(&vector_mldsa44::ID, &program("mldsa44"));
    let (key, private) = keys::mldsa44_from_seed(&[4; 32]);
    let (_, other) = keys::mldsa44_from_seed(&[5; 32]);
    let vector = Vector::new(key);
    let account = create_and_fund(&mollusk, &vector, vector_mldsa44::IDENTITY_LEN);
    let to = Address::new_unique();
    for (private, lands) in [(&other, false), (&private, true)] {
        let sign = |message: &[u8]| keys::mldsa44_sign(private, message);
        let ixs = ops::withdraw(
            &vector,
            (),
            sign,
            nonce(&account),
            &outer_signer(),
            &to,
            WITHDRAWN,
            u64::MAX,
        )
        .unwrap();
        withdraw(&mollusk, &vector.address(), &account, &to, &ixs, lands);
    }
}


#[test]
fn falcon512_withdraw_lands_and_another_key_is_refused() {
    let mollusk = mollusk(&vector_falcon512::ID, &program("falcon512"));
    let (public, secret) = keys::falcon512_new();
    let (key, secret) = keys::falcon512_from_bytes(&public, &secret).unwrap();
    let (other_public, other_secret) = keys::falcon512_new();
    let (_, other) = keys::falcon512_from_bytes(&other_public, &other_secret).unwrap();
    let vector = Vector::new(key);
    let account = create_and_fund(&mollusk, &vector, vector_falcon512::IDENTITY_LEN);
    let to = Address::new_unique();
    for (secret, lands) in [(&other, false), (&secret, true)] {
        let sign = |message: &[u8]| keys::falcon512_sign(secret, message);
        let ixs = ops::withdraw(
            &vector,
            (),
            sign,
            nonce(&account),
            &outer_signer(),
            &to,
            WITHDRAWN,
            u64::MAX,
        )
        .unwrap();
        withdraw(&mollusk, &vector.address(), &account, &to, &ixs, lands);
    }
}



#[test]
fn mayo2_withdraw_lands_and_another_key_is_refused() {
    let mollusk = mollusk(&vector_mayo2::ID, &program("mayo2"));
    let (key, secret) = keys::mayo2_from_seed(&[6; mayo2::SECRET_KEY_BYTES]);
    let (_, other) = keys::mayo2_from_seed(&[7; mayo2::SECRET_KEY_BYTES]);
    let vector = Vector::new(key);
    let account = create_and_fund(&mollusk, &vector, vector_mayo2::IDENTITY_LEN);
    let to = Address::new_unique();
    for (secret, lands) in [(&other, false), (&secret, true)] {
        let sign = |message: &[u8]| Ok(keys::mayo2_sign(secret, message, &keys::random()?));
        let ixs = ops::withdraw(
            &vector,
            (),
            sign,
            nonce(&account),
            &outer_signer(),
            &to,
            WITHDRAWN,
            u64::MAX,
        )
        .unwrap();
        withdraw(&mollusk, &vector.address(), &account, &to, &ixs, lands);
    }
}


#[test]
fn xmss_withdraws_land_at_each_next_leaf_and_another_key_is_refused() {
    let mollusk = mollusk(&vector_xmss::ID, &program("xmss"));
    let folder = common::keyed();
    let mut signer = xmss::SigningKey::create(folder.path().join("xmss.key")).unwrap();
    let mut other = xmss::SigningKey::create(folder.path().join("other.key")).unwrap();
    let vector = Vector::new(keys::xmss_key(&signer));
    let mut account = create_and_fund(&mollusk, &vector, vector_xmss::PUBLIC_KEY_LEN + 4);
    let to = Address::new_unique();

    let leaf = Leaf(other.next_leaf());
    let sign = |message: &[u8]| keys::xmss_sign(&mut other, message);
    let ixs = ops::withdraw(
        &vector,
        leaf,
        sign,
        nonce(&account),
        &outer_signer(),
        &to,
        WITHDRAWN,
        u64::MAX,
    )
    .unwrap();
    withdraw(&mollusk, &vector.address(), &account, &to, &ixs, false);

    // Two withdraws, at leaf 0 then leaf 1: the key file records each leaf before it signs.
    for expected in [0, 1] {
        assert_eq!(signer.next_leaf(), expected);
        let leaf = Leaf(signer.next_leaf());
        let sign = |message: &[u8]| keys::xmss_sign(&mut signer, message);
        let ixs = ops::withdraw(
            &vector,
            leaf,
            sign,
            nonce(&account),
            &outer_signer(),
            &to,
            WITHDRAWN,
            u64::MAX,
        )
        .unwrap();
        account = withdraw(&mollusk, &vector.address(), &account, &to, &ixs, true);
    }
    assert_eq!(signer.next_leaf(), 2);
}



#[test]
fn the_random_source_gives_new_bytes_each_time() {
    let first: [u8; 40] = keys::random().unwrap();
    let second: [u8; 40] = keys::random().unwrap();
    assert_ne!(first, second);
    assert_ne!(first, [0; 40]);
}
