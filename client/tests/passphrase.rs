// the passphrase from a file, for a run with no terminal: the first line of a file only its owner can read, kept outside every key fodler.


use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};



use vector_tunneling_client::ask;


fn file_with(folder: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let path = folder.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}


fn me() -> u32 {
    // SAFETY: getuid reads the user id of this process and cannot fail.
    unsafe { libc::getuid() }
}


#[test]
fn the_passphrase_is_the_first_line_of_the_file_without_its_end() {
    let place = tempfile::tempdir().unwrap();
    for (bytes, name) in [
        (&b"a long passphrase\n"[..], "lf"),
        (&b"a long passphrase\r\nmore"[..], "crlf"),
        (&b"a long passphrase"[..], "none"),
    ] {
        let path = file_with(place.path(), name, bytes, 0o600);
        let read = ask::from_file(&path, &[]).unwrap();
        assert_eq!(read.as_slice(), b"a long passphrase", "{name}");
    }
}



#[test]
fn a_passphrase_file_others_can_read_or_write_is_refused() {
    let place = tempfile::tempdir().unwrap();
    for mode in [0o640, 0o604, 0o620, 0o602, 0o644] {
        let path = file_with(place.path(), "pass", b"secret words", mode);
        assert_eq!(
            ask::from_file(&path, &[]).unwrap_err().to_string(),
            format!(
                "{} can be read or written by others, nothing was read",
                path.display()
            ),
            "{mode:o}"
        );
    }
}



#[test]
fn a_passphrase_file_of_another_user_is_refused() {
    let place = tempfile::tempdir().unwrap();
    let path = file_with(place.path(), "pass", b"secret words", 0o600);
    assert_eq!(
        ask::checked_file(&path, &[], me() + 1)
            .unwrap_err()
            .to_string(),
        format!(
            "{} belongs to another user, nothing was read",
            path.display()
        )
    );
    assert!(ask::checked_file(&path, &[], me()).is_ok());
}


#[test]
fn a_passphrase_file_inside_a_key_folder_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let folder_path = std::fs::canonicalize(folder.path()).unwrap();
    let inner = folder_path.join("deeper");
    std::fs::create_dir(&inner).unwrap();
    for path in [
        file_with(&folder_path, "pass", b"secret words", 0o600),
        file_with(&inner, "pass", b"secret words", 0o600),
    ] {
        assert_eq!(
            ask::from_file(&path, std::slice::from_ref(&folder_path))
                .unwrap_err()
                .to_string(),
            format!(
                "{} is inside the key folder {}, nothing was read",
                path.display(),
                folder_path.display()
            )
        );
    }
    let outside = tempfile::tempdir().unwrap();
    let path = file_with(outside.path(), "pass", b"secret words", 0o600);
    assert!(ask::from_file(&path, std::slice::from_ref(&folder_path)).is_ok());
}



#[test]
fn an_empty_passphrase_is_refused() {
    let place = tempfile::tempdir().unwrap();
    for (name, bytes) in [
        ("empty", &b""[..]),
        ("line", &b"\nsecond line"[..]),
        ("cr", &b"\r\n"[..]),
    ] {
        let path = file_with(place.path(), name, bytes, 0o600);
        assert_eq!(
            ask::from_file(&path, &[]).unwrap_err().to_string(),
            format!(
                "the passphrase in {} is empty, nothing was read",
                path.display()
            ),
            "{name}"
        );
    }
}



#[test]
fn a_passphrase_file_that_cannot_be_read_is_refused() {
    let place = tempfile::tempdir().unwrap();
    let missing = place.path().join("not there");
    assert_eq!(
        ask::from_file(&missing, &[]).unwrap_err().to_string(),
        format!("{} cannot be read, nothing was read", missing.display())
    );
    let closed = file_with(place.path(), "closed", b"secret words", 0o000);
    let refused = ask::from_file(&closed, &[]).unwrap_err().to_string();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        refused,
        format!("{} cannot be read, nothing was read", closed.display())
    );
}
