// the encrypted key files: the folder file made from the passphrase with scrypt, and every key file selaed with AES-256-GCM.
// Each key file gets its own salt and nonce at every write, and its check covers its own name, so a file moved under another name is refused.



use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc};



use sha2::{Digest, Sha256};
use vector_tunneling_client::{
    chain::{ChainFile, CHAIN_LEN},
    party::{self, key_path, party, KINDS, WINTERNITZ},
    sealed::{self, FolderKey, FOLDER_FILE, SEALED_MORE},
};
use zeroize::Zeroizing;



const PASS: &[u8] = b"a passphrase for the tests";


fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}



fn does_not_open(path: &Path) -> String {
    format!(
        "{} does not open with the key of its folder, nothing was read",
        path.display()
    )
}



fn same(passphrase: &'static [u8]) -> impl FnMut() -> Result<Zeroizing<Vec<u8>>, sealed::Error> {
    move || Ok(Zeroizing::new(passphrase.to_vec()))
}



#[test]
fn a_sealed_file_opens_with_its_folder_key_and_starts_with_its_magic_salt_and_nonce() {
    let folder = tempfile::tempdir().unwrap();
    let key = FolderKey::create(folder.path(), PASS).unwrap();
    let path = folder.path().join("account1-0-0.mldsa44.seed");
    let plain = [7u8; 32];
    let bytes = key.seal(&path, &plain).unwrap();
    assert_eq!(bytes.len(), 32 + SEALED_MORE);
    assert_eq!(&bytes[..4], b"VTK1");
    assert!(sealed::is_sealed(&bytes));
    assert_ne!(
        &bytes[32..64],
        &plain[..],
        "the content is not written plain"
    );
    assert_eq!(key.unseal(&path, &bytes).unwrap(), plain);
}


#[test]
fn the_folder_file_holds_the_scrypt_settings_17_8_1_and_only_its_owner_can_read_it() {
    let folder = tempfile::tempdir().unwrap();
    FolderKey::create(folder.path(), PASS).unwrap();
    let path = folder.path().join(FOLDER_FILE);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 83);
    assert_eq!(&bytes[..4], b"VTF1");
    assert_eq!(&bytes[4..7], &[17, 8, 1]);
    assert_eq!(mode(&path), 0o600);
    assert!(
        FolderKey::create(folder.path(), PASS).is_err(),
        "a folder file is never written over"
    );
}



#[test]
fn a_wrong_passphrase_is_refused_by_the_folder_file_before_any_key_is_read() {
    let folder = tempfile::tempdir().unwrap();
    FolderKey::create(folder.path(), PASS).unwrap();
    let error = match FolderKey::open(folder.path(), b"another passphrase") {
        Err(error) => error.to_string(),
        Ok(_) => panic!("a wrong passphrase opened the folder"),
    };
    assert_eq!(
        error,
        format!(
            "the passphrase does not open {}, nothing was read",
            folder.path().display()
        )
    );
    assert!(FolderKey::open(folder.path(), PASS).unwrap().is_some());
}


#[test]
fn a_folder_without_its_folder_file_has_no_key_yet() {
    let folder = tempfile::tempdir().unwrap();
    assert!(FolderKey::open(folder.path(), PASS).unwrap().is_none());
}



#[test]
fn a_folder_file_of_other_settings_another_size_or_another_start_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    FolderKey::create(folder.path(), PASS).unwrap();
    let path = folder.path().join(FOLDER_FILE);
    let good = std::fs::read(&path).unwrap();
    let unknown = format!(
        "{}/folder.salt: unknown settings, nothing was read",
        folder.path().display()
    );
    let mut changes: Vec<Vec<u8>> = vec![];
    for (at, value) in [(4, 16u8), (5, 9), (6, 2), (0, b'X')] {
        let mut bytes = good.clone();
        bytes[at] = value;
        changes.push(bytes);
    }
    changes.push(good[..82].to_vec());
    changes.push([&good[..], &[0]].concat());
    for bytes in changes {
        std::fs::write(&path, &bytes).unwrap();
        let error = match FolderKey::open(folder.path(), PASS) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("a changed folder file opened"),
        };
        assert_eq!(error, unknown);
    }
}



#[test]
fn a_changed_byte_anywhere_in_a_sealed_file_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let key = FolderKey::create(folder.path(), PASS).unwrap();
    let path = folder.path().join("chain2");
    let bytes = key.seal(&path, &[3u8; 36]).unwrap();
    for at in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        let error = key.unseal(&path, &changed).unwrap_err().to_string();
        assert_eq!(error, does_not_open(&path), "byte {at}");
    }
    for cut in [0, 31, 47, bytes.len() - 1] {
        let error = key.unseal(&path, &bytes[..cut]).unwrap_err().to_string();
        assert_eq!(error, does_not_open(&path), "cut at {cut}");
    }
}


#[test]
fn a_sealed_file_read_under_another_name_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let key = FolderKey::create(folder.path(), PASS).unwrap();
    let first = folder.path().join("account2-0-0.mayo2.seed");
    let other = folder.path().join("account2-1-0.mayo2.seed");
    let bytes = key.seal(&first, &[5u8; 24]).unwrap();
    assert_eq!(
        key.unseal(&other, &bytes).unwrap_err().to_string(),
        does_not_open(&other)
    );
}



#[test]
fn every_write_takes_a_fresh_salt_and_a_fresh_nonce() {
    let folder = tempfile::tempdir().unwrap();
    let key = FolderKey::create(folder.path(), PASS).unwrap();
    let path = folder.path().join("tunnel2.link");
    let a = key.seal(&path, &[1u8; 32]).unwrap();
    let b = key.seal(&path, &[1u8; 32]).unwrap();
    assert_ne!(a[4..20], b[4..20], "salt");
    assert_ne!(a[20..32], b[20..32], "nonce");
    assert_ne!(a[32..], b[32..]);
}



#[test]
fn the_key_opened_again_from_the_folder_file_opens_what_was_sealed_before() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("account1-0-0.falcon512.key");
    let bytes = FolderKey::create(folder.path(), PASS)
        .unwrap()
        .seal(&path, b"falcon key bytes")
        .unwrap();
    let again = FolderKey::open(folder.path(), PASS).unwrap().unwrap();
    assert_eq!(again.unseal(&path, &bytes).unwrap(), b"falcon key bytes");
}


#[test]
fn a_new_key_file_is_written_sealed_once_never_over_and_only_its_owner_can_read_it() {
    let folder = tempfile::tempdir().unwrap();
    sealed::register(FolderKey::create(folder.path(), PASS).unwrap());
    let path = folder.path().join("account1-0-0.mldsa44.seed");
    sealed::write_new(&path, &[8u8; 32]).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(sealed::is_sealed(&bytes));
    assert_eq!(bytes.len(), 32 + SEALED_MORE);
    assert_eq!(mode(&path), 0o600);
    assert!(sealed::write_new(&path, &[9u8; 32]).is_err());
    assert_eq!(sealed::opened(&path, bytes, Some(32)).unwrap(), [8u8; 32]);
}


#[test]
fn a_file_written_over_is_sealed_again_and_stays_its_owners_alone() {
    let folder = tempfile::tempdir().unwrap();
    sealed::register(FolderKey::create(folder.path(), PASS).unwrap());
    let path = folder.path().join("tunnel2.link");
    std::fs::write(&path, [0u8; 32]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    sealed::write_over(&path, &[4u8; 32]).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(sealed::is_sealed(&bytes));
    assert_eq!(mode(&path), 0o600);
    assert_eq!(sealed::opened(&path, bytes, Some(32)).unwrap(), [4u8; 32]);
}



#[test]
fn a_plain_key_file_made_before_is_still_read() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("account1-0-0.mldsa44.seed");
    std::fs::write(&path, [9u8; 32]).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(sealed::opened(&path, bytes, Some(32)).unwrap(), [9u8; 32]);
}



#[test]
fn a_new_file_in_a_folder_the_run_did_not_open_is_not_written() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("account1-0-0.mldsa44.seed");
    let error = sealed::write_new(&path, &[8u8; 32])
        .unwrap_err()
        .to_string();
    let canonical = std::fs::canonicalize(folder.path()).unwrap();
    assert_eq!(
        error,
        format!(
            "no passphrase was given for {}, nothing was written",
            canonical.display()
        )
    );
    assert!(!path.exists());
}


#[test]
fn a_folder_with_encrypted_files_but_no_folder_file_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let key = FolderKey::create(folder.path(), PASS).unwrap();
    let path = folder.path().join("chain1");
    std::fs::write(&path, key.seal(&path, &[2u8; 36]).unwrap()).unwrap();
    std::fs::remove_file(folder.path().join(FOLDER_FILE)).unwrap();
    let error = match sealed::unlock(folder.path(), PASS, &mut same(PASS)) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("a new folder file was made beside encrypted files"),
    };
    assert_eq!(
        error,
        format!(
            "{} holds encrypted key files but no folder.salt, nothing was read",
            folder.path().display()
        )
    );
    assert!(!folder.path().join(FOLDER_FILE).exists());
}


#[test]
fn the_first_folder_file_is_made_only_when_the_passphrase_given_again_is_the_same() {
    let folder = tempfile::tempdir().unwrap();
    let error = match sealed::unlock(folder.path(), PASS, &mut same(b"not the same")) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("two different passphrases made a folder file"),
    };
    assert_eq!(error, "the two passphrases differ, nothing was written");
    assert!(!folder.path().join(FOLDER_FILE).exists());
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    assert!(folder.path().join(FOLDER_FILE).exists());
    let mut never = || -> Result<Zeroizing<Vec<u8>>, sealed::Error> {
        panic!("the passphrase is asked again only for a new folder file")
    };
    sealed::unlock(folder.path(), PASS, &mut never).unwrap();
}



// a folder of the run with its key, as vt opens it at the start of a command.
fn keyed_folder() -> (tempfile::TempDir, Arc<FolderKey>) {
    let folder = tempfile::tempdir().unwrap();
    let key = sealed::register(FolderKey::create(folder.path(), PASS).unwrap());
    (folder, key)
}



#[test]
fn a_sealed_winternitz_key_records_its_attempt_before_the_signature_leaves_and_stays_spent_after_a_stop(
) {
    let (folder, key) = keyed_folder();
    let path = folder.path().join("account2-0-0.winternitz.key");
    let mut signer = solana_winternitz::SigningKey::create_sealed(&path, key.clone()).unwrap();
    assert!(sealed::is_sealed(&std::fs::read(&path).unwrap()));
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let signature = signer.sign(&a).unwrap().to_bytes();
    // A stop right after the signature: the signer is gone and only the file is left.
    drop(signer);
    let mut again = solana_winternitz::SigningKey::open_sealed(&path, key.clone()).unwrap();
    assert!(sealed::is_sealed(&std::fs::read(&path).unwrap()));
    assert_eq!(again.next_leaf(), 1, "the attempt is on disk");
    assert_eq!(again.sign(&a).unwrap().to_bytes(), signature);
    assert!(matches!(
        again.sign(&b),
        Err(solana_winternitz::SigningError::Exhausted)
    ));
}


#[test]
fn a_sealed_xmss_key_spends_one_leaf_for_each_message_and_gives_the_same_signature_again() {
    let (folder, key) = keyed_folder();
    let path = folder.path().join("account1-0-0.xmss.key");
    let mut signer = solana_xmss::SigningKey::create_sealed(&path, key.clone()).unwrap();
    let (a, b) = ([3u8; 32], [4u8; 32]);
    let signature = signer.sign(&a).unwrap().to_bytes();
    drop(signer);
    let mut again = solana_xmss::SigningKey::open_sealed(&path, key.clone()).unwrap();
    assert_eq!(again.next_leaf(), 1);
    assert_eq!(again.sign(&a).unwrap().to_bytes(), signature);
    assert_ne!(again.sign(&b).unwrap().to_bytes(), signature);
    drop(again);
    let last = solana_xmss::SigningKey::open_sealed(&path, key.clone()).unwrap();
    assert_eq!(last.next_leaf(), 2);
    assert!(sealed::is_sealed(&std::fs::read(&path).unwrap()));
}


#[test]
fn a_plain_winternitz_key_made_before_is_read_and_written_sealed_at_its_next_use() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("account1-0-0.winternitz.key");
    drop(solana_winternitz::SigningKey::create(&path).unwrap());
    let plain = std::fs::read(&path).unwrap();
    assert!(!sealed::is_sealed(&plain));
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let key = sealed::folder_key(&path).unwrap();
    let mut signer = solana_winternitz::SigningKey::open_sealed(&path, key.clone()).unwrap();
    signer.sign(&[5u8; 32]).unwrap();
    drop(signer);
    assert!(sealed::is_sealed(&std::fs::read(&path).unwrap()));
    let again = solana_winternitz::SigningKey::open_sealed(&path, key.clone()).unwrap();
    assert_eq!(again.next_leaf(), 1);
}


#[test]
fn a_sealed_winternitz_key_does_not_open_with_another_folders_key() {
    let (folder, key) = keyed_folder();
    let path = folder.path().join("account1-0-0.winternitz.key");
    drop(solana_winternitz::SigningKey::create_sealed(&path, key).unwrap());
    let other = tempfile::tempdir().unwrap();
    let wrong = Arc::new(FolderKey::create(other.path(), PASS).unwrap());
    let error = match solana_winternitz::SigningKey::open_sealed(&path, wrong) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("another folder's key opened the file"),
    };
    assert_eq!(error, does_not_open(&path));
}


#[test]
fn a_sealed_chain_file_keeps_its_counter_before_the_value_is_given() {
    let (folder, _key) = keyed_folder();
    let path = folder.path().join("chain2");
    let mut file = ChainFile::create(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(sealed::is_sealed(&bytes));
    assert_eq!(bytes.len(), 36 + SEALED_MORE);
    let end = file.end();
    let value = file.value_before(&end).unwrap();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(value)), end);
    let again = ChainFile::open(&path).unwrap();
    assert_eq!(again.used(), 1);
    assert!(sealed::is_sealed(&std::fs::read(&path).unwrap()));
}



#[test]
fn a_plain_chain_file_made_before_is_read_and_written_sealed_at_its_next_value() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("chain1");
    let seed = [6u8; 32];
    std::fs::write(&path, [&seed[..], &0u32.to_le_bytes()].concat()).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let mut file = ChainFile::open(&path).unwrap();
    assert_eq!(
        file.end(),
        vector_tunneling_client::chain::value(&seed, CHAIN_LEN)
    );
    file.value_before(&file.end()).unwrap();
    assert!(sealed::is_sealed(&std::fs::read(&path).unwrap()));
    assert_eq!(ChainFile::open(&path).unwrap().used(), 1);
}


#[test]
fn every_key_kind_is_written_sealed_and_opens_again_to_the_same_account() {
    let (folder, _key) = keyed_folder();
    for (at, kind) in KINDS.iter().enumerate() {
        let path = key_path(at, folder.path(), "account1-0-0.");
        let address = match at {
            WINTERNITZ => {
                party::winternitz_public(&path, true).unwrap();
                party::winternitz(&path, [0; vector_winternitz::PUBLIC_KEY_LEN], false)
                    .unwrap()
                    .address
            }
            _ => party(at, &path, true).unwrap().address,
        };
        assert!(sealed::is_sealed(&std::fs::read(&path).unwrap()), "{kind}");
        let again = match at {
            WINTERNITZ => {
                party::winternitz(&path, [0; vector_winternitz::PUBLIC_KEY_LEN], false)
                    .unwrap()
                    .address
            }
            _ => party(at, &path, false).unwrap().address,
        };
        assert_eq!(again, address, "{kind}");
    }
}



#[test]
fn a_plain_seed_made_before_still_opens_to_the_same_account() {
    let folder = tempfile::tempdir().unwrap();
    let path = key_path(0, folder.path(), "account1-0-0.");
    std::fs::write(&path, [7u8; 32]).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let first = party(0, &path, false).unwrap().address;
    assert_eq!(party(0, &path, false).unwrap().address, first);
    assert!(!sealed::is_sealed(&std::fs::read(&path).unwrap()));
}



#[test]
fn a_sealed_file_is_aes_256_gcm_under_hkdf_sha256_of_the_folder_key_and_its_own_salt() {
    use aes_gcm::{
        aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
        Aes256Gcm,
    };
    let folder = tempfile::tempdir().unwrap();
    let key = FolderKey::create(folder.path(), PASS).unwrap();
    let folder_file = std::fs::read(folder.path().join(FOLDER_FILE)).unwrap();
    // the folder key, made here from the passphrase and the folder's salt with scrypt 17, 8, 1.
    let mut folder_key = [0u8; 32];
    let settings = scrypt::Params::new(17, 8, 1, 32).unwrap();
    scrypt::scrypt(PASS, &folder_file[7..23], &settings, &mut folder_key).unwrap();
    let mut check = [0u8; 32];
    let check_tag = Aes256Gcm::new_from_slice(&folder_key)
        .unwrap()
        .encrypt_in_place_detached(
            GenericArray::from_slice(&folder_file[23..35]),
            &folder_file[..35],
            &mut check,
        )
        .unwrap();
    assert_eq!(folder_file[35..67], check);
    assert_eq!(folder_file[67..83], check_tag[..]);
    let path = folder.path().join("account1-0-0.mayo2.seed");
    let plain = [9u8; 24];
    let bytes = key.seal(&path, &plain).unwrap();
    let mut file_key = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(Some(&bytes[4..20]), &folder_key)
        .expand(b"vector-tunneling key file 1", &mut file_key)
        .unwrap();
    let covered = [&bytes[..32], &b"account1-0-0.mayo2.seed"[..]].concat();
    let mut expected = plain.to_vec();
    let tag = Aes256Gcm::new_from_slice(&file_key)
        .unwrap()
        .encrypt_in_place_detached(
            GenericArray::from_slice(&bytes[20..32]),
            &covered,
            &mut expected,
        )
        .unwrap();
    assert_eq!(bytes[32..56], expected[..]);
    assert_eq!(bytes[56..], tag[..]);
}


#[test]
fn the_aes_round_keys_are_wiped_when_the_cipher_is_dropped() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<aes::Aes256>();
}



// the list of a key folder: the plain key files it held when vt first opened it, each with its SHA-256, kept sealed in folder.keys.
fn listed_folder() -> tempfile::TempDir {
    let folder = tempfile::tempdir().unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    folder
}


fn not_listed(path: &Path) -> String {
    format!(
        "{} is not on the list of {}, nothing was read",
        path.file_name().unwrap().to_string_lossy(),
        path.parent().unwrap().display()
    )
}



/// the SHA-256 of the bytes in lower-case hex, as the list writes it.
fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}



#[test]
fn a_plain_key_file_put_in_a_listed_folder_is_refused_and_nothing_is_read() {
    let folder = listed_folder();
    let path = folder.path().join("account1-0-0.mldsa44.seed");
    std::fs::write(&path, [9u8; 32]).unwrap();
    let error = sealed::opened(&path, std::fs::read(&path).unwrap(), Some(32))
        .unwrap_err()
        .to_string();
    assert_eq!(error, not_listed(&path));
}


#[test]
fn a_plain_next_key_put_where_vt_makes_one_is_refused_and_not_used() {
    let folder = listed_folder();
    let path = key_path(0, folder.path(), "account1-0-1.");
    std::fs::write(&path, [7u8; 32]).unwrap();
    let error = match party(0, &path, true) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("a planted next key was used"),
    };
    assert_eq!(error, not_listed(&path));
    assert_eq!(std::fs::read(&path).unwrap(), [7u8; 32]);
}



#[test]
fn a_plain_winternitz_key_put_in_a_listed_folder_is_refused() {
    let folder = listed_folder();
    let path = folder.path().join("account1-0-0.winternitz.key");
    drop(solana_winternitz::SigningKey::create(&path).unwrap());
    let key = sealed::folder_key(&path).unwrap();
    let error = match solana_winternitz::SigningKey::open_sealed(&path, key) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("a planted Winternitz key was opened"),
    };
    assert_eq!(error, not_listed(&path));
}



#[test]
fn a_listed_plain_key_file_that_changed_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("account1-0-0.mldsa44.seed");
    std::fs::write(&path, [9u8; 32]).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let read = |path: &Path| sealed::opened(path, std::fs::read(path).unwrap(), Some(32));
    assert_eq!(read(&path).unwrap(), [9u8; 32]);
    std::fs::write(&path, [8u8; 32]).unwrap();
    assert_eq!(
        read(&path).unwrap_err().to_string(),
        format!(
            "account1-0-0.mldsa44.seed of {} has changed since it was listed, nothing was read",
            folder.path().display()
        )
    );
}


#[test]
fn the_first_opening_lists_every_plain_key_file_with_its_sha256_and_marks_the_folder_file() {
    let folder = tempfile::tempdir().unwrap();
    FolderKey::create(folder.path(), PASS).unwrap();
    let unmarked = std::fs::read(folder.path().join(FOLDER_FILE)).unwrap();
    let plain: [(&str, Vec<u8>); 4] = [
        ("tunnel2.link", vec![4; 32]),
        ("account2-1-3.falcon512.key", vec![2; 40]),
        ("chain2", vec![3; 36]),
        ("account2-0-0.mldsa44.seed", vec![1; 32]),
    ];
    for (name, bytes) in &plain {
        std::fs::write(folder.path().join(name), bytes).unwrap();
    }
    let encrypted = folder.path().join("account2-2-0.mayo2.seed");
    let key = FolderKey::open(folder.path(), PASS).unwrap().unwrap();
    std::fs::write(&encrypted, key.seal(&encrypted, &[5; 24]).unwrap()).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let list_path = folder.path().join("folder.keys");
    let bytes = std::fs::read(&list_path).unwrap();
    assert!(sealed::is_sealed(&bytes));
    assert_eq!(mode(&list_path), 0o600);
    let mut names = plain.to_vec();
    names.sort();
    let mut expected = String::from("vt key list 1\n");
    for (name, content) in names {
        expected += &format!("{name} {}\n", hex(&content));
    }
    let list = key.unseal(&list_path, &bytes).unwrap();
    assert_eq!(String::from_utf8(list).unwrap(), expected);
    let marked = std::fs::read(folder.path().join(FOLDER_FILE)).unwrap();
    assert_eq!(marked.len(), 83);
    assert_eq!(&marked[..4], b"VTF2");
    assert_eq!(marked[4..23], unmarked[4..23], "the same settings and salt");
    assert!(FolderKey::open(folder.path(), PASS).unwrap().is_some());
}



#[test]
fn the_key_files_of_the_single_account_commands_are_listed_too() {
    let folder = tempfile::tempdir().unwrap();
    let seed = key_path(0, folder.path(), "");
    std::fs::write(&seed, [3u8; 32]).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    assert_eq!(
        sealed::opened(&seed, std::fs::read(&seed).unwrap(), Some(32)).unwrap(),
        [3u8; 32]
    );
}



#[test]
fn lock_files_records_the_join_file_and_the_identity_are_never_listed() {
    let folder = tempfile::tempdir().unwrap();
    for name in [
        "account2-0-0.xmss.key.lock",
        "account2-0-0.xmss.key.tmp",
        "account2-0-0.nonce",
        "chain2.next123",
        "tunnel2.join",
        "tunnel2.identity",
        "policy.json",
    ] {
        std::fs::write(folder.path().join(name), [1u8; 8]).unwrap();
    }
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let key = FolderKey::open(folder.path(), PASS).unwrap().unwrap();
    let list_path = folder.path().join("folder.keys");
    let list = key
        .unseal(&list_path, &std::fs::read(&list_path).unwrap())
        .unwrap();
    assert_eq!(list, b"vt key list 1\n");
}



#[test]
fn a_marked_folder_without_its_list_is_refused() {
    let folder = listed_folder();
    std::fs::remove_file(folder.path().join("folder.keys")).unwrap();
    let error = match sealed::unlock(folder.path(), PASS, &mut same(PASS)) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("a marked folder without its list was opened"),
    };
    assert_eq!(
        error,
        format!(
            "{} has lost its folder.keys, nothing was read",
            folder.path().display()
        )
    );
    assert!(!folder.path().join("folder.keys").exists());
}


#[test]
fn a_folder_stopped_before_its_mark_gets_the_mark_and_keeps_its_list() {
    let folder = tempfile::tempdir().unwrap();
    FolderKey::create(folder.path(), PASS).unwrap();
    let unmarked = std::fs::read(folder.path().join(FOLDER_FILE)).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let list = std::fs::read(folder.path().join("folder.keys")).unwrap();
    std::fs::write(folder.path().join(FOLDER_FILE), &unmarked).unwrap();
    let later = folder.path().join("account1-0-0.mldsa44.seed");
    std::fs::write(&later, [5u8; 32]).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    let marked = std::fs::read(folder.path().join(FOLDER_FILE)).unwrap();
    assert_eq!(&marked[..4], b"VTF2");
    assert_eq!(
        std::fs::read(folder.path().join("folder.keys")).unwrap(),
        list
    );
    let error = sealed::opened(&later, std::fs::read(&later).unwrap(), Some(32))
        .unwrap_err()
        .to_string();
    assert_eq!(error, not_listed(&later));
}



#[test]
fn an_encrypted_key_file_written_after_the_list_is_read_without_being_listed() {
    let folder = listed_folder();
    let list = std::fs::read(folder.path().join("folder.keys")).unwrap();
    let path = folder.path().join("account1-0-0.mldsa44.seed");
    sealed::write_new(&path, &[6u8; 32]).unwrap();
    assert_eq!(
        sealed::opened(&path, std::fs::read(&path).unwrap(), Some(32)).unwrap(),
        [6u8; 32]
    );
    assert_eq!(
        std::fs::read(folder.path().join("folder.keys")).unwrap(),
        list
    );
}



#[test]
fn the_list_does_not_open_under_another_name_or_in_another_folder() {
    let first = listed_folder();
    let second = listed_folder();
    let list = std::fs::read(first.path().join("folder.keys")).unwrap();
    let key = FolderKey::open(first.path(), PASS).unwrap().unwrap();
    let renamed = first.path().join("folder.keys.old");
    assert_eq!(
        key.unseal(&renamed, &list).unwrap_err().to_string(),
        does_not_open(&renamed)
    );
    std::fs::write(second.path().join("folder.keys"), &list).unwrap();
    let error = match sealed::unlock(second.path(), PASS, &mut same(PASS)) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("another folder's list opened"),
    };
    assert_eq!(error, does_not_open(&second.path().join("folder.keys")));
}


#[test]
fn a_plain_key_file_of_a_folder_the_run_did_not_open_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("account1-0-0.mldsa44.seed");
    std::fs::write(&path, [9u8; 32]).unwrap();
    let error = sealed::opened(&path, std::fs::read(&path).unwrap(), Some(32))
        .unwrap_err()
        .to_string();
    let canonical = std::fs::canonicalize(folder.path()).unwrap();
    assert_eq!(
        error,
        format!(
            "no passphrase was given for {}, nothing was read",
            canonical.display()
        )
    );
}



#[test]
fn a_link_left_at_the_place_of_folder_keys_is_replaced_and_nothing_is_written_where_it_points() {
    let folder = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("never.txt");
    let list = folder.path().join("folder.keys");
    std::os::unix::fs::symlink(&target, &list).unwrap();
    sealed::unlock(folder.path(), PASS, &mut same(PASS)).unwrap();
    assert!(!target.exists());
    assert!(!std::fs::symlink_metadata(&list)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(sealed::is_sealed(&std::fs::read(&list).unwrap()));
}



#[test]
fn a_link_planted_where_vt_writes_the_new_list_is_refused_and_not_followed() {
    let folder = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("kept.txt");
    std::fs::write(&target, b"a file of the user").unwrap();
    let next = folder
        .path()
        .join(format!("folder.keys.next{}", std::process::id()));
    std::os::unix::fs::symlink(&target, &next).unwrap();
    let error = match sealed::unlock(folder.path(), PASS, &mut same(PASS)) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("a folder was listed through a planted link"),
    };
    assert_eq!(
        error,
        format!("{} is there already, nothing was written", next.display())
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"a file of the user");
}


#[test]
fn a_key_file_written_again_is_not_written_through_a_link_in_its_place() {
    let folder = listed_folder();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("kept.txt");
    std::fs::write(&target, b"a file of the user").unwrap();
    let path = folder.path().join("tunnel2.link");
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let error = sealed::write_over(&path, &[3u8; 32]).unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error),
        Some(libc::ELOOP)
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"a file of the user");
}
