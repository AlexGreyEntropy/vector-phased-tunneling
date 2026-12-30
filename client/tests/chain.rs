// the secret chains and the drand rounds the tunnel commands read.
// The value a person reveals is always the one just before the chain end stored on chain, so a value that never landed can never put the chain out of step, and the counter on disk only shows how far it went.
// A round is used only after its quicknet signature checks out, here as on chain.



use sha2::{Digest, Sha256};
use solana_quicknet::Proof;
use vector_tunneling_client::{
    chain, drand,
    sealed::{self, FolderKey, FOLDER_FILE},
};



// A key folder of the run with its folder key, as vt opens one at the start of a command.
fn keyed() -> tempfile::TempDir {
    let folder = tempfile::tempdir().unwrap();
    sealed::register(FolderKey::create(folder.path(), b"a passphrase for the tests").unwrap());
    folder
}



// What the chain file holds once it is opened: the seed, then the counter.
fn content(path: &std::path::Path) -> Vec<u8> {
    sealed::opened(path, std::fs::read(path).unwrap(), Some(36)).unwrap()
}


// The entries of a folder other than its folder file.
fn entries(folder: &std::path::Path) -> usize {
    std::fs::read_dir(folder)
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_name() != FOLDER_FILE)
        .count()
}


#[test]
fn each_value_is_the_hash_of_the_one_before_and_the_end_is_the_last() {
    let seed = [7; 32];
    assert_eq!(chain::value(&seed, 0), seed);
    for k in 1..5 {
        let before: [u8; 32] = Sha256::digest(chain::value(&seed, k - 1)).into();
        assert_eq!(chain::value(&seed, k), before);
    }
    let folder = keyed();
    let file = chain::ChainFile::create(&folder.path().join("chain")).unwrap();
    assert_eq!(file.used(), 0);
    assert_eq!(
        file.end(),
        chain::value(&file_seed(&folder.path().join("chain")), chain::CHAIN_LEN)
    );
}



fn file_seed(path: &std::path::Path) -> [u8; 32] {
    content(path)[..32].try_into().unwrap()
}



#[test]
fn the_file_is_owner_only_and_never_replaced() {
    use std::os::unix::fs::PermissionsExt;
    let folder = keyed();
    let path = folder.path().join("chain");
    chain::ChainFile::create(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(chain::ChainFile::create(&path).is_err());
}


#[test]
fn taking_a_value_puts_a_whole_new_file_in_place_and_never_writes_into_the_one_that_is_there() {
    use std::{io::Read, os::unix::fs::PermissionsExt};
    let folder = keyed();
    let path = folder.path().join("chain");
    let mut file = chain::ChainFile::create(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut held = std::fs::File::open(&path).unwrap();
    file.value_before(&file.end()).unwrap();
    // the file that was there is read through the handle taken before: not one byte of it changed.
    let mut still = vec![];
    held.read_to_end(&mut still).unwrap();
    assert_eq!(still, before);
    let after = content(&path);
    assert_eq!(
        after[..32],
        sealed::opened(&path, before, Some(36)).unwrap()[..32]
    );
    assert_eq!(after[32..], 1u32.to_le_bytes());
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(entries(folder.path()), 1);
}



#[test]
fn the_new_file_is_named_after_the_process_that_writes_it() {
    let folder = keyed();
    let path = folder.path().join("chain");
    let mut file = chain::ChainFile::create(&path).unwrap();
    // A folder stands where the chain file was, so the new file cannot take its place and stays where it was written.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(file.value_before(&file.end()).is_err());
    let own = format!("chain.next{}", std::process::id());
    assert!(folder.path().join(own).is_file());
    assert_eq!(entries(folder.path()), 2);
}


#[test]
fn a_link_planted_where_the_new_chain_file_is_written_is_refused_and_not_followed() {
    let folder = keyed();
    let path = folder.path().join("chain");
    let mut file = chain::ChainFile::create(&path).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("kept.txt");
    std::fs::write(&target, b"a file of the user").unwrap();
    let next = folder
        .path()
        .join(format!("chain.next{}", std::process::id()));
    std::os::unix::fs::symlink(&target, &next).unwrap();
    let error = file.value_before(&file.end()).unwrap_err().to_string();
    assert_eq!(
        error,
        format!("{} is there already, nothing was written", next.display())
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"a file of the user");
}



#[test]
fn the_value_given_is_the_one_just_before_the_stored_end_whatever_the_counter_says() {
    let folder = keyed();
    let path = folder.path().join("chain");
    let mut file = chain::ChainFile::create(&path).unwrap();
    let seed = file_seed(&path);
    assert_eq!(
        file.value_before(&file.end()).unwrap(),
        chain::value(&seed, chain::CHAIN_LEN - 1)
    );
    // The chain on chain stands 3 steps further, as after values that landed: the counter follows it.
    let end = chain::value(&seed, chain::CHAIN_LEN - 3);
    assert_eq!(
        chain::ChainFile::open(&path)
            .unwrap()
            .value_before(&end)
            .unwrap(),
        chain::value(&seed, chain::CHAIN_LEN - 4)
    );
    assert_eq!(chain::ChainFile::open(&path).unwrap().used(), 4);
    // asked again for the same end, as after a value that never landed, it gives the same value.
    assert_eq!(
        chain::ChainFile::open(&path)
            .unwrap()
            .value_before(&end)
            .unwrap(),
        chain::value(&seed, chain::CHAIN_LEN - 4)
    );
}


#[test]
fn an_end_that_is_not_on_the_chain_or_has_nothing_before_it_is_refused() {
    let folder = keyed();
    let path = folder.path().join("chain");
    let mut file = chain::ChainFile::create(&path).unwrap();
    assert!(file.value_before(&[9; 32]).is_err());
    let seed = file_seed(&path);
    assert!(file.value_before(&seed).is_err());
}


#[test]
fn a_chain_gives_exactly_chain_len_values_the_last_being_the_seed() {
    let folder = keyed();
    let path = folder.path().join("chain");
    let mut file = chain::ChainFile::create(&path).unwrap();
    let seed = file_seed(&path);
    assert_eq!(file.value_before(&chain::value(&seed, 1)).unwrap(), seed);
    assert_eq!(
        chain::ChainFile::open(&path).unwrap().used(),
        chain::CHAIN_LEN
    );
}



#[test]
fn a_drand_reply_gives_its_round_and_signature() {
    let json = r#"{"round":34958314,"randomness":"00","signature":"a76e63f72d4e43ead4fbdbb4bdb07f700098b28128f0980be5e1228c3e0e8a2c4e622eda15bfd602aa5f2ecde06d3621"}"#;
    let beacon = drand::parse(json).unwrap();
    assert_eq!(beacon.round, 34958314);
    let hex: String = beacon
        .signature
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex, "a76e63f72d4e43ead4fbdbb4bdb07f700098b28128f0980be5e1228c3e0e8a2c4e622eda15bfd602aa5f2ecde06d3621");
    assert!(drand::parse(r#"{"round":1,"signature":"00"}"#).is_err());
    assert!(drand::parse("not json").is_err());
}


#[test]
fn a_round_quicknet_signed_checks_out_in_the_client_and_a_changed_one_does_not() {
    let json = r#"{"round":34958314,"randomness":"00","signature":"a76e63f72d4e43ead4fbdbb4bdb07f700098b28128f0980be5e1228c3e0e8a2c4e622eda15bfd602aa5f2ecde06d3621"}"#;
    let beacon = drand::parse(json).unwrap();
    assert!(drand::checks_out(&beacon));
    let mut changed = beacon;
    changed.signature[5] ^= 1;
    assert!(!drand::checks_out(&changed));
    let mut other_round = drand::parse(json).unwrap();
    other_round.round += 1;
    assert!(!drand::checks_out(&other_round));
    let _ = Proof::new(other_round.round, &other_round.signature);
}
