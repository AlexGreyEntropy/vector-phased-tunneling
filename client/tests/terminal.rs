// the vt command as a person runs it: at a terminal the passphrase is never shown, Ctrl-D or a control key stops it, and a question throws away what was typed before it.
// Each terminal run goes through `script`, which gives vt a terminal of its own and copies what vt shows on it.



use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};


use ed25519_dalek::SigningKey;
use solana_address::Address;
use vector_tunneling_client::sealed::{FolderKey, FOLDER_FILE};


const PASS: &str = "a passphrase for the terminal tests";
const CLOSED_PORT: &str = "http://127.0.0.1:9";



// A place for one run: a folder of keys, a payer file and the payer's address..
struct Place {
    _dir: tempfile::TempDir,
    root: PathBuf,
    keys: PathBuf,
    payer_file: PathBuf,
    payer: Address,
}


fn place() -> Place {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let keys = root.join("keys");
    std::fs::create_dir(&keys).unwrap();
    let payer_key = SigningKey::from_bytes(&[11; 32]);
    let payer_file = root.join("payer.json");
    let pair: Vec<u8> = payer_key.to_keypair_bytes().to_vec();
    std::fs::write(&payer_file, serde_json::to_string(&pair).unwrap()).unwrap();
    let payer = Address::new_from_array(payer_key.verifying_key().to_bytes());
    Place {
        _dir: dir,
        root,
        keys,
        payer_file,
        payer,
    }
}


fn owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}



fn policy(folder: &Path, receiver: &Address, largest: u64) {
    let path = folder.join("policy.json");
    std::fs::write(
        &path,
        format!("{{\"version\": 1, \"maxLamports\": {largest}, \"recipients\": [\"{receiver}\"]}}"),
    )
    .unwrap();
    owner_only(&path);
}


// One run of vt inside `script`, with what it has shown so far.
struct Run {
    child: Child,
    seen: mpsc::Receiver<u8>,
    shown: Vec<u8>,
}


fn at_terminal(args: &str, env: &[(&str, &Path)]) -> Run {
    let vt = env!("CARGO_BIN_EXE_vt");
    let mut command = Command::new("script");
    command
        .args(["-qec", &format!("{vt} {args}"), "/dev/null"])
        .env_remove("VT_PASSPHRASE_FILE")
        .env("VT_RPC", CLOSED_PORT)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = command.spawn().unwrap();
    let mut out = child.stdout.take().unwrap();
    let (send, seen) = mpsc::channel();
    std::thread::spawn(move || {
        let mut one = [0u8; 1];
        while let Ok(1) = out.read(&mut one) {
            if send.send(one[0]).is_err() {
                break;
            }
        }
    });
    Run {
        child,
        seen,
        shown: vec![],
    }
}



impl Run {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.shown).to_string()
    }

    fn wait_for(&mut self, wanted: &str) {
        let until = Instant::now() + Duration::from_secs(60);
        while !self.text().contains(wanted) {
            assert!(
                Instant::now() < until,
                "vt never showed {wanted:?}, it showed {:?}",
                self.text()
            );
            if let Ok(byte) = self.seen.recv_timeout(Duration::from_millis(100)) {
                self.shown.push(byte);
            }
        }
    }

    fn type_in(&mut self, bytes: &[u8]) {
        let input = self.child.stdin.as_mut().unwrap();
        input.write_all(bytes).unwrap();
        input.flush().unwrap();
    }

    // Waits for vt to end and gives all it showed.
    fn end(mut self) -> String {
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            while let Ok(byte) = self.seen.try_recv() {
                self.shown.push(byte);
            }
            if self.child.try_wait().unwrap().is_some() {
                break;
            }
            assert!(Instant::now() < until, "vt did not end: {:?}", self.text());
            std::thread::sleep(Duration::from_millis(50));
        }
        while let Ok(byte) = self.seen.recv_timeout(Duration::from_millis(300)) {
            self.shown.push(byte);
        }
        self.text()
    }
}


#[test]
fn a_passphrase_typed_at_a_terminal_is_never_shown_and_a_new_folder_asks_it_twice() {
    let at = place();
    let mut run = at_terminal(
        "address --scheme mldsa44",
        &[("VT_HOME", &at.keys), ("VT_PAYER", &at.payer_file)],
    );
    run.wait_for("passphrase for the key folders (not shown): ");
    run.type_in(format!("{PASS}\r").as_bytes());
    run.wait_for("the same passphrase again (not shown): ");
    run.type_in(format!("{PASS}\r").as_bytes());
    let shown = run.end();
    assert!(!shown.contains(PASS), "the passphrase was shown: {shown:?}");
    assert!(shown.contains("no key at"), "{shown:?}");
    assert!(at.keys.join(FOLDER_FILE).exists());
}


#[test]
fn ctrl_d_at_the_passphrase_cancels_and_nothing_is_read() {
    let at = place();
    let mut run = at_terminal(
        "address --scheme mldsa44",
        &[("VT_HOME", &at.keys), ("VT_PAYER", &at.payer_file)],
    );
    run.wait_for("passphrase for the key folders (not shown): ");
    run.type_in(b"abc\x04");
    let shown = run.end();
    assert!(shown.contains("cancelled, nothing was read"), "{shown:?}");
    assert!(!at.keys.join(FOLDER_FILE).exists());
}


#[test]
fn a_control_key_in_the_passphrase_is_refused() {
    let at = place();
    let mut run = at_terminal(
        "address --scheme mldsa44",
        &[("VT_HOME", &at.keys), ("VT_PAYER", &at.payer_file)],
    );
    run.wait_for("passphrase for the key folders (not shown): ");
    run.type_in(b"ab\x01");
    let shown = run.end();
    assert!(
        shown.contains("the passphrase holds a non-printable key, nothing was read"),
        "{shown:?}"
    );
    assert!(!shown.contains("ab\x01"));
}



// The finish of key 4 asks for the receiver's first 8 characters after its policy chcek and before anything is sent.
fn finish_run(at: &Place) -> Run {
    FolderKey::create(&at.keys, PASS.as_bytes()).unwrap();
    policy(&at.keys, &at.payer, 5_000);
    let home = at.root.join("home");
    std::fs::create_dir(&home).unwrap();
    at_terminal(
        "tunnel finish 1000 --people 2",
        &[
            ("VT_HOME", &home),
            ("VT_KEY4_HOME", &at.keys),
            ("VT_PAYER", &at.payer_file),
        ],
    )
}


#[test]
fn a_question_throws_away_what_was_typed_before_it() {
    let at = place();
    let mut run = finish_run(&at);
    run.wait_for("passphrase for the key folders (not shown): ");
    // the second line is typed while vt still opens the folder, before the question is on the screen.
    run.type_in(format!("{PASS}\rtyped before the question\r").as_bytes());
    run.wait_for("type its first 8 characters to go on:");
    let start = at.payer.to_string()[..8].to_string();
    run.type_in(format!("{start}\r").as_bytes());
    let shown = run.end();
    assert!(
        shown.contains(&format!("the tunnel pays 1000 lamports to {}", at.payer)),
        "{shown:?}"
    );
    assert!(!shown.contains("not confirmed"), "{shown:?}");
    assert!(
        shown.contains("tunnel2.identity") || shown.contains("No such file"),
        "{shown:?}"
    );
}


#[test]
fn a_wrong_answer_to_the_question_sends_nothing() {
    let at = place();
    let mut run = finish_run(&at);
    run.wait_for("passphrase for the key folders (not shown): ");
    run.type_in(format!("{PASS}\r").as_bytes());
    run.wait_for("type its first 8 characters to go on:");
    run.type_in(b"WRONGXYZ\r");
    let shown = run.end();
    assert!(
        shown.contains("not confirmed, nothing was sent"),
        "{shown:?}"
    );
}


// A run with no terminal, its passphrase in a file only its owner can read.
fn without_terminal(args: &[&str], env: &[(&str, &Path)]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_vt"))
        .args(args)
        .env_remove("VT_PASSPHRASE_FILE")
        .env("VT_RPC", CLOSED_PORT)
        .envs(env.iter().map(|(name, value)| (*name, *value)))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}


fn pass_file(at: &Place) -> PathBuf {
    let path = at.root.join("pass");
    std::fs::write(&path, format!("{PASS}\n")).unwrap();
    owner_only(&path);
    path
}



#[test]
fn with_no_terminal_and_no_passphrase_file_nothing_is_read() {
    let at = place();
    let shown = without_terminal(
        &["address", "--scheme", "mldsa44"],
        &[("VT_HOME", &at.keys), ("VT_PAYER", &at.payer_file)],
    );
    assert!(
        shown.contains("there is no terminal: set VT_PASSPHRASE_FILE to a file that holds the passphrase, nothing was read"),
        "{shown:?}"
    );
    assert!(!at.keys.join(FOLDER_FILE).exists());
}


#[test]
fn a_moment_without_a_policy_in_a_persons_folder_sends_nothing() {
    let at = place();
    let pass = pass_file(&at);
    let shown = without_terminal(
        &["tunnel", "moment", "1000", "--people", "1"],
        &[
            ("VT_HOME", &at.keys),
            ("VT_KEY4_HOME", &at.keys),
            ("VT_PAYER", &at.payer_file),
            ("VT_PASSPHRASE_FILE", &pass),
        ],
    );
    assert!(
        shown.contains(&format!(
            "{}/policy.json: no valid version 1 policy, nothing was sent",
            at.keys.display()
        )),
        "{shown:?}"
    );
}



#[test]
fn a_plain_withdraw_above_the_policy_sends_nothing() {
    let at = place();
    let pass = pass_file(&at);
    policy(&at.keys, &at.payer, 500);
    let shown = without_terminal(
        &["withdraw", "1000", "--scheme", "mldsa44"],
        &[
            ("VT_HOME", &at.keys),
            ("VT_PAYER", &at.payer_file),
            ("VT_PASSPHRASE_FILE", &pass),
        ],
    );
    assert!(
        shown.contains(&format!(
            "1000 lamports is more than the 500 that {}/policy.json allows, nothing was sent",
            at.keys.display()
        )),
        "{shown:?}"
    );
}



#[test]
fn a_plain_key_file_made_before_is_said_to_be_not_encrypted() {
    let at = place();
    let pass = pass_file(&at);
    let seed = at.keys.join("mldsa44.seed");
    std::fs::write(&seed, [7u8; 32]).unwrap();
    owner_only(&seed);
    let shown = without_terminal(
        &["address", "--scheme", "mldsa44"],
        &[
            ("VT_HOME", &at.keys),
            ("VT_PAYER", &at.payer_file),
            ("VT_PASSPHRASE_FILE", &pass),
        ],
    );
    assert!(
        shown.contains(&format!("{} is not encrypted", seed.display())),
        "{shown:?}"
    );
    assert!(!shown.contains("error"), "{shown:?}");
}



#[test]
fn a_finish_without_key_4s_policy_sends_nothing() {
    let at = place();
    let pass = pass_file(&at);
    let home = at.root.join("home");
    std::fs::create_dir(&home).unwrap();
    let shown = without_terminal(
        &["tunnel", "finish", "1000", "--people", "2"],
        &[
            ("VT_HOME", &home),
            ("VT_KEY4_HOME", &at.keys),
            ("VT_PAYER", &at.payer_file),
            ("VT_PASSPHRASE_FILE", &pass),
        ],
    );
    assert!(
        shown.contains(&format!(
            "{}/policy.json: no valid version 1 policy, nothing was sent",
            at.keys.display()
        )),
        "{shown:?}"
    );
}


// a run with no terminal that answers the question on its standard input.
fn answered(args: &[&str], env: &[(&str, &Path)], answer: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vt"))
        .args(args)
        .env_remove("VT_PASSPHRASE_FILE")
        .env("VT_RPC", CLOSED_PORT)
        .envs(env.iter().map(|(name, value)| (*name, *value)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(answer.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}


#[test]
fn a_manual_checks_the_policy_of_every_folder_on_this_machine_then_asks_for_the_receiver() {
    let at = place();
    let pass = pass_file(&at);
    let key4 = at.root.join("key4");
    std::fs::create_dir(&key4).unwrap();
    policy(&at.keys, &at.payer, 5_000);
    let env = [
        ("VT_HOME", at.keys.as_path()),
        ("VT_KEY4_HOME", key4.as_path()),
        ("VT_PAYER", at.payer_file.as_path()),
        ("VT_PASSPHRASE_FILE", pass.as_path()),
    ];
    let args = [
        "tunnel",
        "manual",
        "1000",
        "--people",
        "1",
        "--person1",
        "mldsa44",
    ];
    std::fs::remove_file(at.keys.join("policy.json")).unwrap();
    let shown = answered(&args, &env, "");
    assert!(
        shown.contains(&format!(
            "{}/policy.json: no valid version 1 policy, nothing was sent",
            at.keys.display()
        )),
        "the person's folder first: {shown:?}"
    );
    policy(&at.keys, &at.payer, 5_000);
    let shown = answered(&args, &env, "");
    assert!(
        shown.contains(&format!(
            "{}/policy.json: no valid version 1 policy, nothing was sent",
            key4.display()
        )),
        "{shown:?}"
    );
    policy(&key4, &at.payer, 5_000);
    let shown = answered(&args, &env, "WRONGXYZ\n");
    assert!(
        shown.contains(&format!("the tunnel pays 1000 lamports to {}", at.payer)),
        "{shown:?}"
    );
    assert!(
        shown.contains("not confirmed, nothing was sent"),
        "{shown:?}"
    );
}



#[test]
fn a_command_vt_does_not_know_is_refused_before_any_passphrase() {
    let at = place();
    let shown = without_terminal(
        &["tunnel", "unknown", "--people", "1"],
        &[
            ("VT_HOME", &at.keys),
            ("VT_KEY4_HOME", &at.keys),
            ("VT_PAYER", &at.payer_file),
        ],
    );
    assert!(shown.contains("usage: vt tunnel"), "{shown:?}");
    assert!(!shown.contains("VT_PASSPHRASE_FILE"), "{shown:?}");
    assert!(!at.keys.join(FOLDER_FILE).exists());
}



#[test]
fn person_2s_side_of_a_manual_checks_its_own_policy_for_its_own_receiver() {
    let at = place();
    let pass = pass_file(&at);
    let receiver = at.payer.to_string();
    let args = [
        "tunnel",
        "manual",
        "1000",
        "--people",
        "2",
        "--person2",
        "mldsa44",
        "--as",
        "2",
        "--listen",
        "9",
        "--to",
        receiver.as_str(),
    ];
    let env = [
        ("VT_HOME", at.keys.as_path()),
        ("VT_PAYER", at.payer_file.as_path()),
        ("VT_PASSPHRASE_FILE", pass.as_path()),
    ];
    let shown = without_terminal(&args, &env);
    assert!(
        shown.contains(&format!(
            "{}/policy.json: no valid version 1 policy, nothing was sent",
            at.keys.display()
        )),
        "{shown:?}"
    );
    let other = Address::new_from_array([12; 32]);
    policy(&at.keys, &other, 5_000);
    let shown = without_terminal(&args, &env);
    assert!(
        shown.contains(&format!(
            "{receiver} is not a receiver {}/policy.json lists, nothing was sent",
            at.keys.display()
        )),
        "{shown:?}"
    );
}
