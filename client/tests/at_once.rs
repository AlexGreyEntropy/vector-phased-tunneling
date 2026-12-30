// what two processes that run the client's code at once do to one key folder, and what a kill leaves of the chain file.
// The children are this same test file started again with a role in the environment, so two real processes work on the same files.
// A chain file must be whole at every read and after every kill, and an account that moved to a key kept here must be found whichever of two files of one number holds it.


mod common;


use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};


use common::{keyed, keyed_with_key, ledger, world::World, PASS};
use sha2::{Digest, Sha256};
use solana_address::Address;
use vector_signer::Options;
use vector_tunneling_client::{
    chain,
    party::{key_path, party, Party, SCHEMES},
    prepare,
    sealed::{self, FolderKey, SEALED_MORE},
    store::{per_transaction, Slot},
};


const ROLE: &str = "VT_AT_ONCE_ROLE";
const DIR: &str = "VT_AT_ONCE_DIR";
const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};


// each test of this file takes this lock first, so they run one at a time and a child process one test starts never holds a key file lock another test needs.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());



fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}



fn child(role: &str, dir: &Path) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "the_child",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(ROLE, role)
        .env(DIR, dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}


/// Waits until `children` children have opened the folder, which takes them about as long as scrypt, and takes their marks away.
fn ready(dir: &Path, children: usize) {
    let waiting = Instant::now();
    loop {
        let marks: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("ready-"))
            })
            .collect();
        if marks.len() >= children {
            for mark in marks {
                std::fs::remove_file(mark).unwrap();
            }
            return;
        }
        assert!(
            waiting.elapsed() < Duration::from_secs(60),
            "the children never got ready"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}


fn said(child: Child) -> String {
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.find("SAID ").map(|at| line[at + 5..].to_string()))
        .collect::<Vec<_>>()
        .join(" | ")
}


/// The seed of the chain file at `path`, read through the key of its folder.
fn seed_of(path: &Path) -> [u8; 32] {
    whole(path)[..32].try_into().unwrap()
}


// what the chain file at `path` holds once it is opened. It opens only when it is whole.
fn whole(path: &Path) -> Vec<u8> {
    sealed::opened(path, std::fs::read(path).unwrap(), Some(36)).unwrap()
}



fn leftovers(dir: &Path) -> Vec<(String, u64, u32)> {
    let mut found = vec![];
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("chain2.next") {
            let meta = entry.metadata().unwrap();
            found.push((name, meta.len(), meta.permissions().mode() & 0o777));
        }
    }
    found
}


// One of the two processes. It does nothing when the suite runs it without a role.
#[test]
#[ignore]
fn the_child() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let dir = PathBuf::from(std::env::var(DIR).unwrap());
    // a child is a run of its own, so it opens the folder with the passphrase as vt does, and then says it is ready.
    sealed::register(FolderKey::open(&dir, PASS).unwrap().unwrap());
    std::fs::write(dir.join(format!("ready-{}", std::process::id())), b"").unwrap();
    // Every child waits for the file `go`, so that two of them start their work together. It gives up after a minute.
    let waiting = Instant::now();
    while !dir.join("go").exists() {
        assert!(waiting.elapsed() < Duration::from_secs(60));
        std::hint::spin_loop();
    }
    match role.as_str() {
        "chain-forever" | "chain-300" => {
            let path = dir.join("chain2");
            let mut file = chain::ChainFile::open(&path).unwrap();
            let seed = seed_of(&path);
            let ends: Vec<[u8; 32]> = (0..8)
                .map(|i| chain::value(&seed, chain::CHAIN_LEN - i))
                .collect();
            let mut n = 0u64;
            loop {
                let end = &ends[(n % 8) as usize];
                let value = file.value_before(end).unwrap();
                let hashed: [u8; 32] = Sha256::digest(value).into();
                assert_eq!(hashed, *end);
                n += 1;
                if role == "chain-300" && n == 300 {
                    break;
                }
            }
            println!("SAID took {n}");
        }
        "next" => {
            let slot = Slot::new(&dir, 2, 0);
            match slot.next(0) {
                Ok(key) => println!("SAID made {}", key.scheme),
                Err(error) => println!("SAID error {error}"),
            }
        }
        other => panic!("no role {other}"),
    }
}



#[test]
fn two_processes_take_chain_values_at_once_and_the_file_is_whole_at_every_read() {
    let _one = one_at_a_time();
    let folder = keyed();
    let path = folder.path().join("chain2");
    chain::ChainFile::create(&path).unwrap();
    let seed = seed_of(&path);
    let (a, b) = (
        child("chain-300", folder.path()),
        child("chain-300", folder.path()),
    );
    ready(folder.path(), 2);
    std::fs::write(folder.path().join("go"), b"").unwrap();
    let (mut reads, mut a, mut b) = (0u64, a, b);
    loop {
        // a reader beside the two writers: every read gives a whole chain file with the same seed.
        let bytes = whole(&path);
        assert_eq!(bytes.len(), 36, "read {reads}");
        assert_eq!(bytes[..32], seed, "read {reads}");
        chain::ChainFile::open(&path).unwrap();
        reads += 1;
        if a.try_wait().unwrap().is_some() && b.try_wait().unwrap().is_some() {
            break;
        }
    }
    let (said_a, said_b) = (said(a), said(b));
    println!("two at once: child 1 {said_a}, child 2 {said_b}, reads beside them {reads}");
    assert_eq!((said_a.as_str(), said_b.as_str()), ("took 300", "took 300"));
    assert_eq!(seed_of(&path), seed);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(leftovers(folder.path()).is_empty());
}


#[test]
fn a_process_killed_while_it_takes_values_leaves_a_whole_chain_file() {
    let _one = one_at_a_time();
    let (folder, key) = keyed_with_key();
    let path = folder.path().join("chain2");
    chain::ChainFile::create(&path).unwrap();
    let seed = seed_of(&path);
    std::fs::write(folder.path().join("go"), b"").unwrap();
    let kills = 300;
    let (mut with_leftover, mut sizes) = (0, std::collections::BTreeMap::new());
    for round in 0..kills {
        let mut running = child("chain-forever", folder.path());
        ready(folder.path(), 1);
        //The kill comes after a time that differs from round to round, 2 to 12 milliseconds after the child is ready.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        std::thread::sleep(Duration::from_micros(2_000 + u64::from(nanos % 10_000)));
        running.kill().unwrap();
        running.wait().unwrap();
        let bytes = whole(&path);
        assert_eq!(bytes.len(), 36, "round {round}");
        assert_eq!(bytes[..32], seed, "round {round}");
        chain::ChainFile::open(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // what a kill leaves beside the chain file is empty or holds the chain's seed, sealed for the chain file's own name.
        let left = leftovers(folder.path());
        with_leftover += usize::from(!left.is_empty());
        for (name, len, mode) in left {
            *sizes.entry((len, mode)).or_insert(0) += 1;
            match len {
                0 => {}
                sealed_len if sealed_len == (36 + SEALED_MORE) as u64 => {
                    let bytes = std::fs::read(folder.path().join(&name)).unwrap();
                    assert_eq!(key.unseal(&path, &bytes).unwrap()[..32], seed);
                }
                other => panic!("a leftover of {other} bytes"),
            }
            std::fs::remove_file(folder.path().join(name)).unwrap();
        }
    }
    println!("{kills} kills, {with_leftover} left a chain2.next file, by (bytes, mode): {sizes:?}");
}


#[test]
fn two_processes_make_the_next_key_of_one_account_at_once() {
    let _one = one_at_a_time();
    let rounds = 60;
    let mut outcomes = std::collections::BTreeMap::new();
    let mut two_files = 0;
    let mut errors = std::collections::BTreeMap::new();
    for _ in 0..rounds {
        let folder = keyed();
        let slot = Slot::new(folder.path(), 2, 0);
        slot.first(0).unwrap();
        let (a, b) = (child("next", folder.path()), child("next", folder.path()));
        ready(folder.path(), 2);
        std::fs::write(folder.path().join("go"), b"").unwrap();
        let (said_a, said_b) = (said(a), said(b));
        let files = std::fs::read_dir(folder.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with("account2-0-1.") && !name.ends_with(".lock"))
            .count();
        let kind = |said: &str| match said.split(' ').next().unwrap_or("") {
            "made" => "made",
            "error" => "error",
            _ => "nothing",
        };
        let mut pair = [kind(&said_a), kind(&said_b)];
        pair.sort();
        for said in [&said_a, &said_b] {
            if kind(said) == "error" {
                *errors.entry(said.to_string()).or_insert(0) += 1;
            }
        }
        let both_made_differ = pair == ["made", "made"] && said_a != said_b;
        two_files += usize::from(files > 1);
        *outcomes.entry((pair, both_made_differ, files)).or_insert(0) += 1;
        if both_made_differ {
            // By its number alone the slot gives the key whose scheme stands first in the list of schemes.
            let given = slot.key(1).unwrap().scheme;
            let made: Vec<&str> = [&said_a, &said_b]
                .iter()
                .map(|said| said.split(' ').nth(1).unwrap())
                .collect();
            let first = SCHEMES.iter().find(|known| made.contains(known)).unwrap();
            assert_eq!(given, *first);
            assert_eq!(slot.kept(), 2);
        }
    }
    let errors: Vec<(String, i32)> = errors
        .into_iter()
        .map(|(said, n): (String, i32)| (said.replace(folder_mask().as_str(), "<folder>"), n))
        .collect();
    println!("what the process that stopped said, with how often: {errors:?}");
    println!("{rounds} rounds, {two_files} left two key files of one number, by (what the two said, different schemes, files): {outcomes:?}");
}


fn data<'a>(world: &'a World, address: &Address) -> Option<&'a [u8]> {
    world.account(address).map(|account| &account.data[..])
}


fn show(world: &mut World, key: &Party, at: &Address) {
    for together in key
        .show(&world.payer, at)
        .unwrap()
        .chunks(per_transaction(key.scheme))
    {
        world.send(together).unwrap();
    }
}



// Two files for key number 1, of two schemes. The account is moved to one of them on the ledger, then the slot is asked for the key the account holds.
fn moved_to(later: bool) -> Result<(u32, &'static str), String> {
    let folder = keyed();
    let mut world = ledger();
    let payer = world.payer;
    let slot = Slot::new(folder.path(), 2, 0);
    let address = slot.first(0).unwrap();
    let (_, key, _) = slot.current(data(&world, &address)).unwrap();
    show(&mut world, &key, &address);
    let name = "account2-0-1.";
    let earlier = party(0, &key_path(0, folder.path(), name), true).unwrap();
    let second = party(3, &key_path(3, folder.path(), name), true).unwrap();
    let to = if later { &second } else { &earlier };
    let approval = key.approval(&address, world.nonce(&address)).unwrap();
    let moves = [to.moves(&address, &payer).unwrap()];
    let own = prepare::execute(vec![(approval, key.sign)], &payer, &moves, &OPTIONS).unwrap();
    world.send(&own).unwrap();
    assert_eq!(world.identity(&address), to.commitment);
    drop((earlier, second));
    slot.current(data(&world, &address))
        .map(|(generation, key, _)| (generation, key.scheme))
        .map_err(|error| error.to_string())
}



#[test]
fn with_two_key_files_of_one_number_the_slot_finds_the_key_the_account_holds() {
    let _one = one_at_a_time();
    assert_eq!(moved_to(false), Ok((1, SCHEMES[0])));
    assert_eq!(moved_to(true), Ok((1, SCHEMES[3])));
}


///The folder that holds the temporary folders, left out of what is printed.
fn folder_mask() -> String {
    std::env::temp_dir().display().to_string()
}
