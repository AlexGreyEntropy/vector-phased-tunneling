// the policy of a key folder whose key signs a withdrawal: version 1, the largest amount in lamports and the receivers.
// vt refuses an amount above it or a receiver not on the list, signs no withdrawal without a valid poliicy, and refuses a policy others can write.


use std::{os::unix::fs::PermissionsExt, path::Path};



use solana_address::Address;
use vector_tunneling_client::policy;


fn write(folder: &Path, text: &str, mode: u32) {
    let path = folder.join("policy.json");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
}



fn listed() -> (Address, Address) {
    (
        Address::new_from_array([3; 32]),
        Address::new_from_array([4; 32]),
    )
}


fn policy_of(max: &str, receivers: &[Address]) -> String {
    let list: Vec<String> = receivers.iter().map(|r| format!("\"{r}\"")).collect();
    format!(
        "{{\"version\": 1, \"maxLamports\": {max}, \"recipients\": [{}]}}",
        list.join(", ")
    )
}


fn invalid(folder: &Path) -> String {
    format!(
        "{}/policy.json: no valid version 1 policy, nothing was sent",
        folder.display()
    )
}



#[test]
fn a_withdrawal_to_a_listed_receiver_up_to_the_largest_amount_passes() {
    let folder = tempfile::tempdir().unwrap();
    let (a, b) = listed();
    write(folder.path(), &policy_of("2000000", &[a, b]), 0o600);
    policy::check(folder.path(), 2_000_000, &a).unwrap();
    policy::check(folder.path(), 1, &b).unwrap();
}



#[test]
fn an_amount_above_the_largest_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let (a, _) = listed();
    write(folder.path(), &policy_of("2000000", &[a]), 0o600);
    assert_eq!(
        policy::check(folder.path(), 2_000_001, &a).unwrap_err(),
        format!(
            "2000001 lamports is more than the 2000000 that {}/policy.json allows, nothing was sent",
            folder.path().display()
        )
    );
}


#[test]
fn a_receiver_not_on_the_list_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let (a, b) = listed();
    write(folder.path(), &policy_of("2000000", &[a]), 0o600);
    assert_eq!(
        policy::check(folder.path(), 1, &b).unwrap_err(),
        format!(
            "{b} is not a receiver {}/policy.json lists, nothing was sent",
            folder.path().display()
        )
    );
}



#[test]
fn a_folder_without_a_valid_version_1_policy_signs_no_withdrawal() {
    let folder = tempfile::tempdir().unwrap();
    let (a, _) = listed();
    assert_eq!(
        policy::check(folder.path(), 1, &a).unwrap_err(),
        invalid(folder.path()),
        "no file"
    );
    let entry = format!("\"{a}\"");
    for text in [
        String::from("not json"),
        String::from("[]"),
        format!("{{\"version\": 2, \"maxLamports\": 5, \"recipients\": [{entry}]}}"),
        format!("{{\"version\": \"1\", \"maxLamports\": 5, \"recipients\": [{entry}]}}"),
        format!("{{\"maxLamports\": 5, \"recipients\": [{entry}]}}"),
        format!("{{\"version\": 1, \"recipients\": [{entry}]}}"),
        format!("{{\"version\": 1, \"maxLamports\": -5, \"recipients\": [{entry}]}}"),
        format!("{{\"version\": 1, \"maxLamports\": 5.5, \"recipients\": [{entry}]}}"),
        format!("{{\"version\": 1, \"maxLamports\": \"5\", \"recipients\": [{entry}]}}"),
        format!(
            "{{\"version\": 1, \"maxLamports\": 18446744073709551616, \"recipients\": [{entry}]}}"
        ),
        String::from("{\"version\": 1, \"maxLamports\": 5}"),
        format!("{{\"version\": 1, \"maxLamports\": 5, \"recipients\": {entry}}}"),
        format!(
            "{{\"version\": 1, \"maxLamports\": 5, \"recipients\": [{entry}, \"not an address\"]}}"
        ),
        format!("{{\"version\": 1, \"maxLamports\": 5, \"recipients\": [{entry}, 7]}}"),
    ] {
        write(folder.path(), &text, 0o600);
        assert_eq!(
            policy::check(folder.path(), 1, &a).unwrap_err(),
            invalid(folder.path()),
            "{text}"
        );
    }
}


#[test]
fn a_policy_no_one_can_read_signs_no_withdrawal() {
    let folder = tempfile::tempdir().unwrap();
    let (a, _) = listed();
    write(folder.path(), &policy_of("5", &[a]), 0o000);
    let refused = policy::check(folder.path(), 1, &a).unwrap_err();
    std::fs::set_permissions(
        folder.path().join("policy.json"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(refused, invalid(folder.path()));
}



#[test]
fn a_policy_others_can_write_is_refused_and_one_others_can_only_read_is_used() {
    let folder = tempfile::tempdir().unwrap();
    let (a, _) = listed();
    for mode in [0o620, 0o602, 0o666, 0o622] {
        write(folder.path(), &policy_of("5", &[a]), mode);
        assert_eq!(
            policy::check(folder.path(), 1, &a).unwrap_err(),
            format!(
                "{}/policy.json can be written by others, nothing was sent",
                folder.path().display()
            ),
            "{mode:o}"
        );
    }
    for mode in [0o600, 0o644, 0o400] {
        write(folder.path(), &policy_of("5", &[a]), mode);
        policy::check(folder.path(), 1, &a).unwrap();
    }
}
