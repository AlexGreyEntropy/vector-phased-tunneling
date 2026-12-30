// Two people on two machines, tried offline: each side holds only its own key folder and its own chain, and what passes between them goes over a real connection on this machine.
//Every transaction runs against our builds of Vector, the four verifiers and the tunnel as it is deployed.
// Each side builds the whole transaction itself from the ledger and from what the other side sent, and signs only the digest it worked out itself.
// What the other side sends wrong is refused with the sentence the command prints, before anything is signed.


mod common;



use std::{
    io::{Read, Write},
    net::TcpStream,
    path::Path,
    time::{Duration, Instant},
};


use common::{
    ledger,
    world::{rounds, World},
};
use sha2::{Digest, Sha256};
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, Instruction};
use solana_quicknet::{GENESIS, PERIOD};
use vector_signer::{
    create_withdraw_instruction, Account as Vector, Options, VectorAccount, ID as VECTOR,
};
use vector_tunneling_client::{
    party::Party,
    peer::{self, Door, Joined, Link, Message, Moved, Ready, Role, Start},
    prepare,
    store::{per_transaction, Slot},
};
use vector_tunneling_sdk::{Identity, Path as Way, Tunnel, Update};


const SYSTEM: Address = address!("11111111111111111111111111111111");
const LAMPORTS: u64 = 5_000_000;
const CHAIN: usize = 10;
const SEEDS: [[u8; 32]; 2] = [[1; 32], [2; 32]];
const WAIT: Duration = Duration::from_secs(5);


const SILENT: &str = "the other person did not answer in 1 seconds";
const NO_MOVE: &str =
    "the other person's move is not a move of its drawn account, nothing was signed";


fn chain(seed: &[u8; 32], k: usize) -> [u8; 32] {
    (0..k).fold(*seed, |value, _| Sha256::digest(value).into())
}



// the key of the link in these tests, and the fresh bytes the plain side says.
const KEY: [u8; 32] = [0x4b; 32];
const SAID: [u8; 32] = [0x11; 32];



// HMAC-SHA256 as RFC 2104 writes it, worked out here apart from the library the link uses.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let inner = Sha256::new()
        .chain_update(block.map(|byte| byte ^ 0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(block.map(|byte| byte ^ 0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}


fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}



// a connection on this machine as the two sides open it: person 2 listens and person 1 connects, each with its own copy of the link key.
// Each side says its fresh bytes first and waits for the other's, so the two are opened side by side.
fn linked(first: [u8; 32], second: [u8; 32]) -> (Link, Link) {
    let door = Door::open(0).unwrap();
    let to = format!("127.0.0.1:{}", door.port());
    let one = std::thread::spawn(move || Link::connect(&to, WAIT, &first).unwrap());
    let two = door.let_in(WAIT, &second).unwrap();
    (one.join().unwrap(), two)
}



fn link() -> (Link, Link) {
    linked(KEY, KEY)
}


// The other end of a link as plain bytes. It says fresh bytes as person 1's side does, and a test then sends whatever it likes.
struct Plain {
    stream: TcpStream,
    fresh: [u8; 64],
    sent: u64,
}


impl Plain {
    // The check a side puts after a message: the fresh bytes of both sides, who sends, the number of the message, then the message.
    fn check(&self, side: u8, number: u64, frame: &[u8]) -> [u8; 32] {
        let covered = [&self.fresh[..], &[side], &number.to_le_bytes(), frame].concat();
        hmac(&KEY, &covered)
    }

    /// sends a message as person 1's side would, with its check after it.
    fn send(&mut self, frame: &[u8]) {
        let check = self.check(1, self.sent, frame);
        self.sent += 1;
        self.stream.write_all(&[frame, &check].concat()).unwrap();
    }
}


/// A link that listens, whose other end is plain.
fn raw() -> (Plain, Link) {
    let door = Door::open(0).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", door.port())).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream
        .write_all(&[&[4][..], &32u32.to_le_bytes(), &SAID].concat())
        .unwrap();
    let link = door.let_in(WAIT, &KEY).unwrap();
    let mut theirs = [0; 37];
    stream.read_exact(&mut theirs).unwrap();
    assert_eq!(theirs[..5], [4, 32, 0, 0, 0]);
    let mut fresh = [0; 64];
    fresh[..32].copy_from_slice(&SAID);
    fresh[32..].copy_from_slice(&theirs[5..]);
    let plain = Plain {
        stream,
        fresh,
        sent: 0,
    };
    (plain, link)
}


// the time of the ledger's clock when quicknet is at `round`.
fn clock_at(round: u64) -> i64 {
    GENESIS + (PERIOD * (round - 1)) as i64
}



//A Migrate as Vector's SDK builds it, to a made-up next key.
fn migrate(account: &Address, payer: &Address) -> Instruction {
    Instruction {
        program_id: VECTOR,
        accounts: vec![
            AccountMeta::new(*account, true),
            AccountMeta::new_readonly(vector_mldsa44::ID, false),
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
        data: [&[7][..], &0u16.to_le_bytes(), &[9; 32]].concat(),
    }
}


fn start(way: Way, payer: Address, to: Address) -> Start {
    Start {
        way,
        payer,
        lamports: LAMPORTS,
        to,
    }
}


#[test]
fn the_time_each_answer_gets_is_120_seconds() {
    assert_eq!(peer::ANSWER, Duration::from_secs(120));
}


#[test]
fn the_sentences_of_the_listening_side_are_as_agreed() {
    assert_eq!(
        peer::waiting(7000),
        "waiting for the other person on port 7000"
    );
    assert_eq!(peer::CONNECTED, "the other person is connected");
    assert_eq!(
        peer::wrote(Path::new("/keys/tunnel2.join")),
        "wrote /keys/tunnel2.join, give it to person 1"
    );
}



#[test]
fn every_message_crosses_as_it_was_sent() {
    let (mut one, mut two) = link();
    let (account, payer) = (Address::new_unique(), Address::new_unique());
    let two_moves = vec![
        Moved {
            moves: migrate(&account, &payer),
            writes: vec![],
        },
        Moved {
            moves: migrate(&payer, &account),
            writes: 6u32.to_le_bytes().to_vec(),
        },
    ];
    let messages = [
        Message::Start(start(Way::Manual, account, payer)),
        Message::Start(Start {
            way: Way::Recovery,
            payer,
            lamports: u64::MAX,
            to: payer,
        }),
        Message::Ready(Ready {
            accounts: vec![],
            valid_until: 0,
        }),
        Message::Ready(Ready {
            accounts: two_moves,
            valid_until: u64::MAX,
        }),
        Message::Signature(vec![]),
        Message::Signature(vec![0x39; 2420]),
    ];
    for message in &messages {
        one.send(message).unwrap();
        assert_eq!(&two.receive(WAIT).unwrap(), message);
        two.send(message).unwrap();
        assert_eq!(&one.receive(WAIT).unwrap(), message);
    }
}


#[test]
fn a_message_is_its_kind_its_length_and_its_fields_in_order() {
    let (mut plain, mut link) = raw();
    let (payer, to) = (
        Address::new_from_array([4; 32]),
        Address::new_from_array([5; 32]),
    );
    // A Start: the path, the payer, the lamports and where they go.
    let mut body = vec![1];
    body.extend([4; 32]);
    body.extend(LAMPORTS.to_le_bytes());
    body.extend([5; 32]);
    assert_eq!(body.len(), 73);
    let frame = [&[0][..], &73u32.to_le_bytes(), &body].concat();
    plain.send(&frame);
    assert_eq!(
        link.receive(WAIT).unwrap(),
        Message::Start(start(Way::Manual, payer, to))
    );
    // a signature is kind 3.
    plain.send(&[&[3][..], &2u32.to_le_bytes(), &[6, 7]].concat());
    assert_eq!(link.receive(WAIT).unwrap(), Message::Signature(vec![6, 7]));
}


#[test]
fn a_message_that_cannot_be_read_is_refused() {
    let whole = start(Way::Manual, Address::new_unique(), Address::new_unique());
    let (mut one, mut two) = link();
    one.send(&Message::Start(whole)).unwrap();
    assert!(two.receive(WAIT).is_ok());

    let mut wrong: Vec<Vec<u8>> = vec![
        // no such kind.
        [&[4][..], &0u32.to_le_bytes()].concat(),
        //longer than anything that crosses.
        [&[3][..], &8_193u32.to_le_bytes()].concat(),
        // a Start one byte short, and one of a path that does not exist.
        [&[0][..], &72u32.to_le_bytes(), &[1][..], &[0; 71]].concat(),
        [&[0][..], &73u32.to_le_bytes(), &[3][..], &[0; 72]].concat(),
    ];
    // A Ready that names one account and holds none, and one with a byte after its last account.
    wrong.push([&[2][..], &9u32.to_le_bytes(), &[0; 8], &[1]].concat());
    wrong.push([&[2][..], &10u32.to_le_bytes(), &[0; 8], &[0, 0]].concat());
    // A Ready with one account of one address: with a flag that does not exist it is refused, with both flags it is read.
    let ready = |flags: u8| {
        let mut body = vec![0; 8];
        body.push(1);
        body.extend([7; 32]);
        body.push(1);
        body.extend([8; 32]);
        body.push(flags);
        body.extend([0; 4]);
        [&[2][..], &(body.len() as u32).to_le_bytes(), &body].concat()
    };
    wrong.push(ready(4));
    // fresh bytes a second time: they are said once, before every other message...
    wrong.push([&[4][..], &32u32.to_le_bytes(), &[1; 32]].concat());
    for bytes in wrong {
        let (mut plain, mut link) = raw();
        plain.send(&bytes);
        let error = link.receive(WAIT).err().unwrap().to_string();
        assert_eq!(error, "invalid data", "{bytes:?}");
    }
    let (mut plain, mut link) = raw();
    plain.send(&ready(3));
    let Message::Ready(read) = link.receive(WAIT).unwrap() else {
        panic!("no ready");
    };
    let meta = &read.accounts[0].moves.accounts[0];
    assert!(meta.is_signer && meta.is_writable);
}


#[test]
fn a_side_that_stays_silent_is_named_after_the_time_given() {
    let (mut one, _two) = link();
    let started = Instant::now();
    let error = one.receive(Duration::from_secs(1)).err().unwrap();
    assert_eq!(error.to_string(), SILENT);
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert!(started.elapsed() < Duration::from_secs(3));
    // The same wait can be asked for without the error.
    assert!(one.waits(Duration::from_millis(300)).unwrap().is_none());
    assert_eq!(
        peer::silent(Duration::from_secs(9)).to_string(),
        "the other person did not answer in 9 seconds"
    );
    assert_eq!(
        peer::silent(Duration::from_secs(120)).to_string(),
        "the other person did not answer in 120 seconds"
    );

    // half a message is no answer either, and neither is a whole message whose check does not come.
    for sent in [20, 32] {
        let (mut plain, mut link) = raw();
        let part = [&[3][..], &32u32.to_le_bytes(), &[8; 32][..sent]].concat();
        plain.stream.write_all(&part).unwrap();
        let started = Instant::now();
        let error = link.receive(Duration::from_secs(1)).err().unwrap();
        assert_eq!(error.to_string(), SILENT);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    //And nobody at the door is told the same way, as is a side that connects and never says its fresh bytes.
    let door = Door::open(0).unwrap();
    let started = Instant::now();
    let error = door.let_in(Duration::from_secs(1), &KEY).err().unwrap();
    assert_eq!(error.to_string(), SILENT);
    assert!(started.elapsed() < Duration::from_secs(3));
    let _mute = TcpStream::connect(("127.0.0.1", door.port())).unwrap();
    let started = Instant::now();
    let error = door.let_in(Duration::from_secs(1), &KEY).err().unwrap();
    assert_eq!(error.to_string(), SILENT);
    assert!(started.elapsed() < Duration::from_secs(3));
}



#[test]
fn every_message_ends_with_a_check_under_the_link_key() {
    // The HMAC-SHA256 worked out in this file gives what RFC 4231 prints for its second case.
    assert_eq!(
        hex(&hmac(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let (mut plain, mut link) = raw();
    let frame = [&[3][..], &32u32.to_le_bytes(), &[8; 32]].concat();
    // What the listening side sends: the message as it always was, then the 32 bytes of its check, as side 2, numbered from 0.
    for number in 0..3 {
        link.send(&Message::Signature(vec![8; 32])).unwrap();
        let mut sent = vec![0; frame.len() + 32];
        plain.stream.read_exact(&mut sent).unwrap();
        assert_eq!(sent[..frame.len()], frame);
        assert_eq!(sent[frame.len()..], plain.check(2, number, &frame));
    }
    // What it takes: the messages of side 1 with their checks, in their order.
    for _ in 0..3 {
        plain.send(&frame);
        assert_eq!(link.receive(WAIT).unwrap(), Message::Signature(vec![8; 32]));
    }
    // Its fresh bytes are new on every connection.
    let (again, _link) = raw();
    assert_ne!(plain.fresh[32..], again.fresh[32..]);
    assert_ne!(plain.fresh[32..], [0; 32]);
    assert_ne!(again.fresh[32..], [0; 32]);
}


#[test]
fn a_message_without_the_right_check_is_refused_as_invalid_data() {
    let frame = [&[3][..], &32u32.to_le_bytes(), &[8; 32]].concat();
    let with = |frame: &[u8], check: [u8; 32]| [frame, &check].concat();
    type Wrong = fn(&Plain, &[u8]) -> [u8; 32];
    let checks: [(&str, Wrong); 8] = [
        ("a check of zeros", |_, _| [0; 32]),
        ("the check of another key", |plain, frame| {
            let covered = [&plain.fresh[..], &[1], &0u64.to_le_bytes(), frame].concat();
            hmac(&[0x4c; 32], &covered)
        }),
        ("the check of side 2", |plain, frame| {
            plain.check(2, 0, frame)
        }),
        ("the check of message 1", |plain, frame| {
            plain.check(1, 1, frame)
        }),
        ("a check without the fresh bytes", |_, frame| {
            hmac(&KEY, &[&[1][..], &0u64.to_le_bytes(), frame].concat())
        }),
        (
            "a check with the fresh bytes the other way round",
            |plain, frame| {
                let turned = [&plain.fresh[32..], &plain.fresh[..32]].concat();
                hmac(
                    &KEY,
                    &[&turned[..], &[1], &0u64.to_le_bytes(), frame].concat(),
                )
            },
        ),
        (
            "a check with only this side's fresh bytes",
            |plain, frame| {
                hmac(
                    &KEY,
                    &[&plain.fresh[..32], &[1], &0u64.to_le_bytes(), frame].concat(),
                )
            },
        ),
        (
            "a check with only the other side's fresh bytes",
            |plain, frame| {
                hmac(
                    &KEY,
                    &[&plain.fresh[32..], &[1], &0u64.to_le_bytes(), frame].concat(),
                )
            },
        ),
    ];
    for (what, check) in checks {
        let (mut plain, mut link) = raw();
        let bytes = with(&frame, check(&plain, &frame));
        plain.stream.write_all(&bytes).unwrap();
        let error = link.receive(WAIT).err().unwrap().to_string();
        assert_eq!(error, "invalid data", "{what}");
    }
    // One changed bit anywhere, in the kind, the length, the fields or the check, and the message is reefused.
    for (at, bit) in [
        (0, 2),
        (1, 32),
        (5, 1),
        (20, 1),
        (36, 1),
        (37, 1),
        (50, 1),
        (68, 128),
    ] {
        let (mut plain, mut link) = raw();
        let mut bytes = with(&frame, plain.check(1, 0, &frame));
        bytes[at] ^= bit;
        plain.stream.write_all(&bytes).unwrap();
        let error = link.receive(WAIT).err().unwrap().to_string();
        assert_eq!(error, "invalid data", "byte {at}");
    }
    // The right check passes, so each case above was refused for its check alone.
    let (mut plain, mut link) = raw();
    let bytes = with(&frame, plain.check(1, 0, &frame));
    plain.stream.write_all(&bytes).unwrap();
    assert_eq!(link.receive(WAIT).unwrap(), Message::Signature(vec![8; 32]));
}



#[test]
fn a_message_recorded_earlier_does_not_pass_again() {
    let asks = start(Way::Manual, Address::new_unique(), Address::new_unique());
    let (mut one, mut two) = link();
    one.send(&Message::Start(asks)).unwrap();
    assert_eq!(two.receive(WAIT).unwrap(), Message::Start(asks));

    // the same bytes a second time on one connection: their number is used.
    let (mut plain, mut link) = raw();
    let frame = [&[3][..], &32u32.to_le_bytes(), &[8; 32]].concat();
    let recorded = [&frame[..], &plain.check(1, 0, &frame)].concat();
    plain.stream.write_all(&recorded).unwrap();
    assert_eq!(link.receive(WAIT).unwrap(), Message::Signature(vec![8; 32]));
    plain.stream.write_all(&recorded).unwrap();
    let error = link.receive(WAIT).err().unwrap().to_string();
    assert_eq!(error, "invalid data");

    // on a new connection the listening side says new fresh bytes, so what passed before is refused, though the plain side says the same bytes again.
    let (mut again, mut link) = raw();
    assert_eq!(again.fresh[..32], plain.fresh[..32]);
    again.stream.write_all(&recorded).unwrap();
    let error = link.receive(WAIT).err().unwrap().to_string();
    assert_eq!(error, "invalid data");
}


#[test]
fn a_message_sent_back_to_the_side_that_made_it_is_refused() {
    let (mut plain, mut link) = raw();
    link.send(&Message::Signature(vec![8; 32])).unwrap();
    let mut sent = vec![0; 37 + 32];
    plain.stream.read_exact(&mut sent).unwrap();
    plain.stream.write_all(&sent).unwrap();
    let error = link.receive(WAIT).err().unwrap().to_string();
    assert_eq!(error, "invalid data");
}


#[test]
fn two_sides_with_different_link_keys_take_nothing_from_each_other() {
    let (mut one, mut two) = linked(KEY, [0x4c; 32]);
    one.send(&Message::Signature(vec![7; 32])).unwrap();
    let error = two.receive(WAIT).err().unwrap().to_string();
    assert_eq!(error, "invalid data");
    two.send(&Message::Signature(vec![7; 32])).unwrap();
    let error = one.receive(WAIT).err().unwrap().to_string();
    assert_eq!(error, "invalid data");
}



#[test]
fn a_side_whose_first_bytes_are_not_32_fresh_bytes_is_not_let_in() {
    let firsts = [
        // Another kind, 31 bytes with one more after them, and a message as it crossed before there was a check.
        [&[0][..], &32u32.to_le_bytes(), &[1; 32]].concat(),
        [&[4][..], &31u32.to_le_bytes(), &[1; 32]].concat(),
        [&[3][..], &32u32.to_le_bytes(), &[8; 32]].concat(),
    ];
    for first in firsts {
        let door = Door::open(0).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", door.port())).unwrap();
        stream.write_all(&first).unwrap();
        let error = door.let_in(WAIT, &KEY).err().unwrap().to_string();
        assert_eq!(error, "invalid data", "{first:?}");
    }
}


#[test]
fn a_last_valid_slot_is_taken_within_450_slots_or_as_never_with_a_key_that_signs_only_so_often() {
    assert_eq!(peer::MOST_AHEAD, 450);
    let slot = 599_384;
    let refused = |valid_until, one_time| {
        peer::good_until(valid_until, slot, one_time)
            .err()
            .map(|error| error.to_string())
    };
    for good in [0, slot - 1, slot, slot + 300, slot + 449, slot + 450] {
        assert_eq!(refused(good, false), None, "{good}");
    }
    for bad in [slot + 451, slot + 100_000, u64::MAX - 1, u64::MAX] {
        assert_eq!(
            refused(bad, false).as_deref(),
            Some("invalid data"),
            "{bad}"
        );
    }
    // with a key that signs only so many times the transaction must never expire, as Vector asks of such a key.
    assert_eq!(refused(u64::MAX, true), None);
    for bad in [0, slot, slot + 300, slot + 450, slot + 451, u64::MAX - 1] {
        assert_eq!(refused(bad, true).as_deref(), Some("invalid data"), "{bad}");
    }
    // At the last slots there are, the bound does not wrap around, and never is still refused without such a key.
    assert!(peer::good_until(u64::MAX - 1, u64::MAX - 100, false).is_ok());
    assert!(peer::good_until(u64::MAX, u64::MAX - 100, false).is_err());
}



#[test]
fn the_time_of_the_ledgers_clock_is_read_from_its_account() {
    // the clock account: the slot, when the epoch started, the epoch, the epoch of the leader schedule, then the time.
    let mut data = vec![];
    data.extend(599_384u64.to_le_bytes());
    data.extend(1_798_000_000i64.to_le_bytes());
    data.extend(700u64.to_le_bytes());
    data.extend(701u64.to_le_bytes());
    data.extend(1_798_154_687i64.to_le_bytes());
    assert_eq!(data.len(), 40);
    assert_eq!(peer::clock_time(&data), Some(1_798_154_687));
    let longer = [&data[..], &[0]].concat();
    for wrong in [&data[..39], &longer[..], &[][..]] {
        assert_eq!(peer::clock_time(wrong), None);
    }
}


#[test]
fn a_round_is_taken_only_while_the_program_would_still_call_it_open() {
    let round = 35_108_313;
    let at = clock_at(round);
    let refused = |time, window| {
        peer::still_open(round, time, window)
            .err()
            .map(|error| error.to_string())
    };
    let closed = Some("round 35108313 does not open the tunnel");
    // with a window of 3 rounds of 3 seconds the program takes the round until the clock is 4 rounds past it.
    for good in [at - 6, at, at + 1, at + 9, at + 11] {
        assert_eq!(refused(good, 3), None, "{}", good - at);
    }
    for bad in [at + 12, at + 13, at + 600, i64::MAX] {
        assert_eq!(refused(bad, 3).as_deref(), closed, "{}", bad - at);
    }
    assert_eq!(refused(at + 2, 0), None);
    assert_eq!(refused(at + 3, 0).as_deref(), closed);
    assert_eq!(refused(at + 32, 10), None);
    assert_eq!(refused(at + 33, 10).as_deref(), closed);
    // The last round there is has no round past it.
    assert!(peer::still_open(u64::MAX, i64::MAX, u32::MAX).is_ok());
}


#[test]
fn a_side_that_hangs_up_is_an_error_and_never_an_answer() {
    let (mut one, two) = link();
    drop(two);
    let error = one.receive(WAIT).err().unwrap();
    assert_eq!(error.to_string(), "connection aborted");
    let error = one.waits(WAIT).err().unwrap();
    assert_eq!(error.to_string(), "connection aborted");
}


#[test]
fn another_amount_or_receiver_than_this_side_was_told_is_refused() {
    let (payer, to) = (Address::new_unique(), Address::new_unique());
    let asked = start(Way::Manual, payer, to);
    assert!(peer::agreed(LAMPORTS, &to, &asked).is_ok());
    let sentence =
        format!("the other person asks for 5000000 lamports to {to}, nothing was signed");
    for (lamports, receiver) in [
        (LAMPORTS - 1, to),
        (LAMPORTS + 1, to),
        (0, to),
        (LAMPORTS, payer),
        (LAMPORTS, Address::new_unique()),
    ] {
        let error = peer::agreed(lamports, &receiver, &asked).err().unwrap();
        assert_eq!(error.to_string(), sentence);
    }
}


#[test]
fn only_a_migrate_of_a_named_account_paid_by_the_agreed_payer_is_a_move() {
    let (account, payer) = (Address::new_unique(), Address::new_unique());
    let among = [[1; 32], account.to_bytes(), [2; 32]];
    let good = migrate(&account, &payer);
    assert_eq!(peer::moves_one_of(&good, &among, &payer).unwrap(), account);
    assert_eq!(peer::NOT_ITS_MOVE, NO_MOVE);

    let mut wrong = vec![];
    let mut change = |edit: &dyn Fn(&mut Instruction)| {
        let mut changed = good.clone();
        edit(&mut changed);
        wrong.push(changed);
    };
    change(&|ix| ix.program_id = SYSTEM);
    change(&|ix| ix.data[0] = 6);
    change(&|ix| ix.data[0] = 8);
    change(&|ix| ix.data.push(0));
    change(&|ix| ix.data.truncate(34));
    change(&|ix| ix.accounts.truncate(3));
    change(&|ix| ix.accounts.push(AccountMeta::new_readonly(SYSTEM, false)));
    // another account than the ones named, or the named one without its signature or left read-only.
    change(&|ix| ix.accounts[0].pubkey = Address::new_unique());
    change(&|ix| ix.accounts[0].is_signer = false);
    change(&|ix| ix.accounts[0].is_writable = false);
    // the next key's verifier neither signs nor is written to.
    change(&|ix| ix.accounts[1].is_signer = true);
    change(&|ix| ix.accounts[1].is_writable = true);
    //Another payer than the one both sides agreed on.
    change(&|ix| ix.accounts[2].pubkey = Address::new_unique());
    change(&|ix| ix.accounts[2].is_signer = false);
    change(&|ix| ix.accounts[2].is_writable = false);
    change(&|ix| ix.accounts[3].pubkey = Address::new_unique());
    change(&|ix| ix.accounts[3].is_signer = true);
    change(&|ix| ix.accounts[3].is_writable = true);
    assert_eq!(wrong.len(), 18);
    for moves in &wrong {
        let error = peer::moves_one_of(moves, &among, &payer).err().unwrap();
        assert_eq!(error.to_string(), NO_MOVE, "{moves:?}");
    }
    // A move of the payer's own address is no move of a named account.
    let error = peer::moves_one_of(&good, &[[1; 32]], &payer).err().unwrap();
    assert_eq!(error.to_string(), NO_MOVE);
    let error = peer::moves_one_of(&good, &among, &account).err().unwrap();
    assert_eq!(error.to_string(), NO_MOVE);
}



#[test]
fn the_round_puts_one_person_first_and_key_4_or_the_recovery_account_stands_last() {
    let places =
        |first| [Role::Person(1), Role::Person(2), Role::Last].map(|role| peer::place(role, first));
    assert_eq!(places(1), [0, 1, 2]);
    assert_eq!(places(2), [1, 0, 2]);
}



#[test]
fn the_join_file_holds_the_four_accounts_the_chain_end_and_the_link_key_of_person_2() {
    let accounts = [5, 6, 7, 8].map(|byte| Address::new_from_array([byte; 32]));
    let joined = Joined {
        accounts,
        end: [9; 32],
        link: [10; 32],
    };
    let bytes = joined.to_bytes();
    assert_eq!(bytes.len(), 192);
    assert_eq!(&bytes[..32], &[5; 32]);
    assert_eq!(&bytes[96..128], &[8; 32]);
    assert_eq!(&bytes[128..160], &[9; 32]);
    assert_eq!(&bytes[160..], &[10; 32]);
    assert_eq!(Joined::from_bytes(&bytes).unwrap(), joined);
    let longer = [&bytes[..], &[0]].concat();
    // a join file from before the link had a key is 160 bytes, and is refused like every other length.
    for wrong in [&bytes[..160], &bytes[..191], &longer[..], &[][..]] {
        let error = Joined::from_bytes(wrong).err().unwrap();
        assert_eq!(error.to_string(), "invalid data");
    }
}


struct Scene {
    world: World,
    homes: [tempfile::TempDir; 4],
    tunnel: Vector<Tunnel>,
    receiver: Address,
}



// A tunnel of two people whose four accounts each start with one scheme, so the draw gives that pair. None of the accounts it names is created.
// Person 1's keys are in the first folder and person 2's in the second, key 4's in the third and the recovery account's in the fourth.
fn scene(schemes: [usize; 2]) -> Scene {
    let homes = [0; 4].map(|_| common::keyed());
    let mut world = ledger();
    let mut accounts = vec![];
    for (home, scheme) in homes[..2].iter().zip(schemes) {
        for place in 0..4 {
            accounts.push(Slot::new(home.path(), 2, place).first(scheme).unwrap());
        }
    }
    let key4 = Slot::new(homes[2].path(), 2, 0).first(0).unwrap();
    accounts.push(Slot::new(homes[3].path(), 2, 0).first(0).unwrap());
    let ends = [chain(&SEEDS[0], CHAIN), chain(&SEEDS[1], CHAIN)];
    let tunnel = Tunnel::new(0, ends, &key4, 1, 3, 32, 8, 20, 2, &accounts);
    let tunnel = Vector::new(tunnel.unwrap());
    world.create(&tunnel, 1_000_000_000).unwrap();
    world.round = rounds().pop().unwrap().number;
    Scene {
        world,
        homes,
        tunnel,
        receiver: Address::new_unique(),
    }
}



// One account of a side once its key is shown: whose it is, the key that signs, its approval at the nonce it has now and the Migrate to its next key.
struct Own {
    role: Role,
    key: Party,
    approval: prepare::Approval,
    moves: Instruction,
}


impl Own {
    /// What the other side is sent of it.
    fn moved(&self) -> Moved {
        Moved {
            moves: self.moves.clone(),
            writes: self.approval.writes().to_vec(),
        }
    }
}



///Shows the key the account at `at` holds now, whose keys `slot` keeps, and makes the key it moves to.
fn own(world: &mut World, slot: &Slot, at: Address, role: Role, payer: &Address) -> Own {
    let data = world.account(&at).map(|account| account.data.clone());
    let (n, key, _) = slot.current(data.as_deref()).unwrap();
    let shows = key.show(&world.payer, &at).unwrap();
    for together in shows.chunks(per_transaction(key.scheme)) {
        world.send(together).unwrap();
    }
    let moves = slot.next(n).unwrap().moves(&at, payer).unwrap();
    let approval = key.approval(&at, world.nonce(&at)).unwrap();
    Own {
        role,
        key,
        approval,
        moves,
    }
}


type Signer = (Role, prepare::Approval, Instruction);


// The other side's account as this side takes it: its move must be of one of `among`, and its key is read from the ledger.
// With it comes whether that key signs only so many times.
fn theirs(
    world: &World,
    sent: &Moved,
    among: &[[u8; 32]],
    role: Role,
    payer: &Address,
) -> Result<(Signer, bool), String> {
    let at = peer::moves_one_of(&sent.moves, among, payer).map_err(|error| error.to_string())?;
    let data = &world
        .account(&at)
        .ok_or("its account is not on the ledger")?
        .data;
    let other = peer::shown(&at, data, &sent.writes).ok_or("its key is not shown")?;
    Ok(((role, other.approval, sent.moves.clone()), other.one_time))
}


// the last slot person 1's side gives a transaction: never with a key that signs only so many times, else 300 slots from now...
fn lasts(world: &World, one_time: bool) -> u64 {
    match one_time {
        true => u64::MAX,
        false => world.slot + 300,
    }
}


// what both sides build the same way: the signers in the order they stand, the tunnel last, and what the accounts run.
fn build(
    world: &World,
    tunnel: &Vector<Tunnel>,
    way: Way,
    update: Update,
    first: u8,
    mut signers: Vec<Signer>,
    pays: Option<&Address>,
) -> (Vec<prepare::Approval>, Vec<Instruction>, Vec<Role>) {
    signers.sort_by_key(|(role, ..)| peer::place(*role, first));
    let address = tunnel.address();
    let mut run = vec![];
    if let Some(to) = pays {
        run.push(create_withdraw_instruction(&address, to, LAMPORTS));
    }
    let (mut approvals, mut roles) = (vec![], vec![]);
    for (role, approval, moves) in signers {
        roles.push(role);
        approvals.push(approval);
        run.push(moves);
    }
    let on = Vector::from_address(address, tunnel.key().on(way));
    approvals.push(prepare::approval(&on, world.nonce(&address), update).unwrap());
    (approvals, run, roles)
}


// Person 2's last step: it builds the transaction and signs its own part of it.
fn signs(
    world: &World,
    tunnel: &Vector<Tunnel>,
    way: Way,
    update: Update,
    first: u8,
    mut own: Own,
    others: Vec<Signer>,
    asked: &Start,
    valid_until: u64,
) -> ([u8; 32], Vec<u8>) {
    let role = own.role;
    let mut signers = vec![(own.role, own.approval, own.moves)];
    signers.extend(others);
    let pays = (way != Way::Recovery).then_some(&asked.to);
    let (approvals, run, roles) = build(world, tunnel, way, update, first, signers, pays);
    let options = Options {
        before: &[],
        after: &[],
        valid_until,
    };
    let prepared = prepare::prepare(&approvals, &asked.payer, &run, &options).unwrap();
    let place = roles.iter().position(|held| *held == role).unwrap();
    let signature = (own.key.sign)(&prepared.messages[place]).unwrap();
    (prepared.digest, prepared.encode(place, signature).unwrap())
}


#[test]
fn another_persons_account_gives_an_approval_only_while_its_whole_key_is_shown() {
    for (scheme, one_time) in [(0, false), (1, false), (2, false), (3, true)] {
        let folder = common::keyed();
        let mut world = ledger();
        let payer = world.payer;
        let slot = Slot::new(folder.path(), 2, 0);
        let at = slot.first(scheme).unwrap();
        let key = slot.key(0).unwrap();
        let shown_hash = key.commitment;
        assert!(!peer::moved_to(&[], &shown_hash));
        let shows = key.show(&payer, &at).unwrap();
        let mut transactions = shows.chunks(per_transaction(key.scheme)).peekable();
        // while the key is being written the account has no nonce, and nothing can be built on it.
        while let Some(together) = transactions.next() {
            world.send(together).unwrap();
            let data = &world.account(&at).unwrap().data;
            let whole = transactions.peek().is_none();
            assert_eq!(
                peer::shown(&at, data, &[]).is_some(),
                whole,
                "{}",
                key.scheme
            );
        }
        let data = world.account(&at).unwrap().data.clone();
        let other = peer::shown(&at, &data, &[]).unwrap();
        assert_eq!(other.one_time, one_time);

        // a key that is shown is not a move, whatever hash is asked for.
        let next = slot.next(0).unwrap();
        let next_hash = next.commitment;
        assert!(!peer::moved_to(&data, &shown_hash));
        assert!(!peer::moved_to(&data, &next_hash));

        // Once the account has moved it holds a hash, which is no key to build on.
        let moves = [next.moves(&at, &payer).unwrap()];
        drop(next);
        let approval = key.approval(&at, world.nonce(&at)).unwrap();
        let options = Options {
            before: &[],
            after: &[],
            valid_until: u64::MAX,
        };
        let alone = prepare::execute(vec![(approval, key.sign)], &payer, &moves, &options).unwrap();
        world.send(&alone).unwrap();
        let data = &world.account(&at).unwrap().data;
        assert!(peer::shown(&at, data, &[]).is_none());
        //it holds the hash of the key it moved to, and of no other.
        assert!(peer::moved_to(data, &next_hash));
        assert!(!peer::moved_to(data, &shown_hash));
        // the same bytes without the mark of a hash, which is byte 110 of the account, are a key and no move.
        let mut unmarked = data.clone();
        assert_eq!(unmarked[110], 1);
        unmarked[110] = 0;
        assert!(!peer::moved_to(&unmarked, &next_hash));
    }
    // an account of another verifier than the four schemes gives nothing: the tunnel's own, whose key is a moment.
    let scene = scene([0, 0]);
    let address = scene.tunnel.address();
    let data = &scene.world.account(&address).unwrap().data;
    assert_ne!(scene.world.nonce(&address), [0; 32]);
    assert!(peer::shown(&address, data, &[]).is_none());
    // Bytes that are no Vector account give nothing.
    assert!(peer::shown(&Address::new_unique(), &[], &[]).is_none());
    assert!(peer::shown(&Address::new_unique(), &[1; 200], &[]).is_none());
}


// One transaction without a round on two sides: person 1's side holds its own account and the last signer, key 4 or the recovery account.
// `told` is what person 2's own command names: the receiver on the manual path, the new key 4 on the recovery path.
fn without_a_round(
    scene: &mut Scene,
    way: Way,
    update: Update,
    asks: Start,
    told: Address,
    last: (Slot, Address),
) -> Result<u64, String> {
    let (mut one, mut two) = link();
    let Scene {
        world,
        homes,
        tunnel,
        ..
    } = scene;
    let address = tunnel.address();
    let payer = world.payer;
    let held = world.identity(&address);
    let key = Identity::parse(&address, &held).unwrap();
    one.send(&Message::Start(asks)).unwrap();
    let Message::Start(asked) = two.receive(WAIT).unwrap() else {
        panic!("no start");
    };
    let checked = match way {
        Way::Recovery => peer::same_key4(&told, &asked),
        _ => peer::agreed(LAMPORTS, &told, &asked),
    };
    checked.map_err(|error| error.to_string())?;

    // Each side shows the first account of its person, and person 1's side the last signer as well.
    let at = Address::new_from_array(key.person(2)[0]);
    let slot = Slot::new(homes[1].path(), 2, 0);
    let own_two = own(world, &slot, at, Role::Person(2), &asked.payer);
    let ready = Ready {
        accounts: vec![own_two.moved()],
        valid_until: 0,
    };
    two.send(&Message::Ready(ready)).unwrap();
    let once_two = own_two.key.one_time;

    // Person 1's side shows nothing before it has person 2's move and has read person 2's key whole on the ledger.
    let Message::Ready(from_two) = one.receive(WAIT).unwrap() else {
        panic!("no ready");
    };
    let [moved] = &from_two.accounts[..] else {
        panic!("person 2 sends one move");
    };
    let (other, once) = theirs(world, moved, key.person(2), Role::Person(2), &payer)?;
    let at = Address::new_from_array(key.person(1)[0]);
    for unshown in [at, last.1] {
        let held = world.account(&unshown).map(|account| account.data.clone());
        assert!(held.is_none_or(|data| VectorAccount::load(&data).is_err()));
    }
    let slot = Slot::new(homes[0].path(), 2, 0);
    let own_one = own(world, &slot, at, Role::Person(1), &payer);
    let own_last = own(world, &last.0, last.1, Role::Last, &payer);
    let valid_until = lasts(world, own_one.key.one_time || own_last.key.one_time || once);
    let ready = Ready {
        accounts: vec![own_one.moved(), own_last.moved()],
        valid_until,
    };
    one.send(&Message::Ready(ready)).unwrap();

    // Person 2 takes person 1's first move as one of person 1's accounts, and the second only as the last signer the tunnel names.
    let Message::Ready(from_one) = two.receive(WAIT).unwrap() else {
        panic!("no ready");
    };
    let [person, fourth] = &from_one.accounts[..] else {
        panic!("person 1 sends two moves");
    };
    let named = match way {
        Way::Recovery => *key.recovery(),
        _ => *key.key4,
    };
    let (first_one, once_one) =
        theirs(world, person, key.person(1), Role::Person(1), &asked.payer)?;
    let (last_one, once_last) = theirs(world, fourth, &[named], Role::Last, &asked.payer)?;
    let others = vec![first_one, last_one];
    peer::good_until(
        from_one.valid_until,
        world.slot,
        once_two || once_one || once_last,
    )
    .map_err(|error| error.to_string())?;
    let (_, signature) = signs(
        world,
        tunnel,
        way,
        update,
        1,
        own_two,
        others,
        &asked,
        from_one.valid_until,
    );
    two.send(&Message::Signature(signature)).unwrap();

    let pays = (way != Way::Recovery).then_some(&asked.to);
    let mut signs_of = vec![
        (Role::Person(1), Some(own_one.key.sign)),
        (Role::Last, Some(own_last.key.sign)),
    ];
    let signers = vec![
        (own_one.role, own_one.approval, own_one.moves),
        other,
        (own_last.role, own_last.approval, own_last.moves),
    ];
    let (approvals, run, roles) = build(world, tunnel, way, update, 1, signers, pays);
    let options = Options {
        before: &[],
        after: &[],
        valid_until,
    };
    let mut asks = Some(&mut one);
    let mut with_signs: Vec<(prepare::Approval, prepare::Sign)> = vec![];
    for (approval, held) in approvals
        .into_iter()
        .zip(roles.iter().map(Some).chain([None]))
    {
        let own_sign = signs_of
            .iter_mut()
            .find(|(role, _)| Some(role) == held)
            .and_then(|(_, sign)| sign.take());
        let sign: prepare::Sign = match (own_sign, held) {
            (Some(sign), _) => sign,
            (None, Some(_)) => {
                let link = asks.take().unwrap();
                Box::new(move |_: &[u8]| match link.receive(WAIT)? {
                    Message::Signature(signature) => Ok(signature),
                    _ => Err("no signature".into()),
                })
            }
            (None, None) => Box::new(|_: &[u8]| Ok(vec![])),
        };
        with_signs.push((approval, sign));
    }
    let instructions = prepare::execute(with_signs, &payer, &run, &options).unwrap();
    world
        .send(&instructions)
        .map_err(|error| format!("{error:?}"))
}



#[test]
fn two_sides_land_the_manual_path_with_key_4_on_person_1s_side() {
    let mut scene = scene([2, 3]);
    let address = scene.tunnel.address();
    let payer = scene.world.payer;
    let held = scene.world.identity(&address);
    let key4 = Address::new_from_array(*Identity::parse(&address, &held).unwrap().key4);
    for landed in 1..=2 {
        let asks = Start {
            way: Way::Manual,
            payer,
            lamports: LAMPORTS,
            to: scene.receiver,
        };
        let last = (Slot::new(scene.homes[2].path(), 2, 0), key4);
        let told = scene.receiver;
        without_a_round(&mut scene, Way::Manual, Update::Manual, asks, told, last).unwrap();
        assert_eq!(scene.world.lamports(&scene.receiver), landed * LAMPORTS);
        // The manual path writes nothing, so the tunnel's state is as it was.
        assert_eq!(scene.world.identity(&address), held);
    }

    // A receiver person 2's command does not name is refused before any key is shown.
    let asks = Start {
        way: Way::Manual,
        payer,
        lamports: LAMPORTS,
        to: payer,
    };
    let last = (Slot::new(scene.homes[2].path(), 2, 0), key4);
    let told = scene.receiver;
    let refused = without_a_round(&mut scene, Way::Manual, Update::Manual, asks, told, last);
    let sentence =
        format!("the other person asks for 5000000 lamports to {payer}, nothing was signed");
    assert_eq!(refused.err().unwrap(), sentence);
    assert_eq!(scene.world.lamports(&scene.receiver), 2 * LAMPORTS);
}


#[test]
fn a_recovery_for_another_new_key_4_than_this_side_names_is_not_confirmed() {
    let (named, other) = (Address::new_unique(), Address::new_unique());
    let asked = Start {
        way: Way::Recovery,
        payer: Address::new_unique(),
        lamports: 0,
        to: named,
    };
    assert!(peer::same_key4(&named, &asked).is_ok());
    let error = peer::same_key4(&other, &asked).err().unwrap();
    assert_eq!(error.to_string(), "not confirmed, nothing was sent");
}


#[test]
fn two_sides_name_a_new_key_4_and_the_manual_path_then_lands_with_it() {
    let mut scene = scene([1, 2]);
    let address = scene.tunnel.address();
    let payer = scene.world.payer;
    let held = scene.world.identity(&address);
    let key = Identity::parse(&address, &held).unwrap();
    let (old, recovery) = (*key.key4, Address::new_from_array(*key.recovery()));
    let new = Slot::unused(scene.homes[2].path(), 2).first(0).unwrap();
    let asks = Start {
        way: Way::Recovery,
        payer,
        lamports: 0,
        to: new,
    };
    let update = Update::Recovery { key4: new };

    // Person 2's command names another address, so its side signs nothing and the tunnel keeps its key 4.
    let last = (Slot::new(scene.homes[3].path(), 2, 0), recovery);
    let other = Address::new_unique();
    let refused = without_a_round(&mut scene, Way::Recovery, update, asks, other, last);
    assert_eq!(refused.err().unwrap(), "not confirmed, nothing was sent");
    assert_eq!(scene.world.identity(&address), held);

    let last = (Slot::new(scene.homes[3].path(), 2, 0), recovery);
    without_a_round(&mut scene, Way::Recovery, update, asks, new, last).unwrap();
    let held = scene.world.identity(&address);
    let key = Identity::parse(&address, &held).unwrap();
    assert_eq!(*key.key4, new.to_bytes());
    assert_ne!(*key.key4, old);
    //no lamports left the tunnel with the recovery.
    assert_eq!(scene.world.lamports(&scene.receiver), 0);

    // The manual path now takes the new key 4, which key 4's folder finds by the address the tunnel names.
    let slot = Slot::holding(scene.homes[2].path(), 2, key.key4)
        .unwrap()
        .unwrap();
    let asks = Start {
        way: Way::Manual,
        payer,
        lamports: LAMPORTS,
        to: scene.receiver,
    };
    let told = scene.receiver;
    without_a_round(
        &mut scene,
        Way::Manual,
        Update::Manual,
        asks,
        told,
        (slot, new),
    )
    .unwrap();
    assert_eq!(scene.world.lamports(&scene.receiver), LAMPORTS);
}



#[test]
fn a_last_signer_that_is_not_the_one_the_tunnel_names_is_refused_before_anything_is_signed() {
    let mut scene = scene([0, 0]);
    let address = scene.tunnel.address();
    let payer = scene.world.payer;
    let held = scene.world.identity(&address);
    let recovery = Address::new_from_array(*Identity::parse(&address, &held).unwrap().recovery());
    let asks = Start {
        way: Way::Manual,
        payer,
        lamports: LAMPORTS,
        to: scene.receiver,
    };
    // Person 1's side puts the recovery account where key 4 must stand.
    let last = (Slot::new(scene.homes[3].path(), 2, 0), recovery);
    let told = scene.receiver;
    let refused = without_a_round(&mut scene, Way::Manual, Update::Manual, asks, told, last);
    assert_eq!(refused.err().unwrap(), NO_MOVE);
    assert_eq!(scene.world.lamports(&scene.receiver), 0);
}
