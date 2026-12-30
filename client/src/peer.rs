// Two people on two machines: what passes between person 1's side and person 2's side, and what each side checks before it signs.
// Person 2's side listens and person 1's side connects, and every message ends with a check under a key that only the two sides hold.
//Only the moves to the next keys and one signature cross, never a key file or a chain seed.
// Each side reads the ledger itself, builds the whole transaction itself and signs only the digest it worked out, so a wrong word from the other side can only make the transaction fail.
// A side that stays silent is given up on after the time each answer gets.



use std::{
    io::{Error as IoError, ErrorKind, Read, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    path::Path,
    time::{Duration, Instant},
};



use hmac::{Hmac, Mac};
use sha2::Sha256;
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, Instruction};
use solana_quicknet::round_at;
use vector_signer::{Account, Key, SignError, VectorAccount, VectorInstruction, ID as VECTOR};
use vector_tunneling_sdk::{Path as Way, POOL};



use crate::{keys, prepare};


const SYSTEM_PROGRAM: Address = address!("11111111111111111111111111111111");


// How long each answer of the other side gets.
pub const ANSWER: Duration = Duration::from_secs(120);



// The longest message in bytes. Nothing that crosses is longer than a whole V2 transaction.
const MOST: usize = 8_192;



// The length of a Migrate's data: its code, a u16 and the hash of the next key.
const MIGRATE_LEN: usize = 35;



/// The kind of each side's first message, its 32 fresh bytes, and the length of the check after every other message.
const FRESH: u8 = 4;
const CHECK_LEN: usize = 32;


// the furthest past its own slot that person 2's side lets a transaction stay valid.
pub const MOST_AHEAD: u64 = 450;



pub const CONNECTED: &str = "the other person is connected";
pub const NOT_ITS_MOVE: &str =
    "the other person's move is not a move of its drawn account, nothing was signed";



pub fn waiting(port: u16) -> String {
    format!("waiting for the other person on port {port}")
}


pub fn wrote(file: &Path) -> String {
    format!("wrote {}, give it to person 1", file.display())
}



// What a side is told when the other gives no answer in the time an answer gets.
pub fn silent(wait: Duration) -> SignError {
    format!(
        "the other person did not answer in {} seconds",
        wait.as_secs()
    )
    .into()
}


fn unreadable() -> SignError {
    IoError::from(ErrorKind::InvalidData).into()
}



// whose an account is that signs beside the tunnel: a person's, or the last signer's, which is key 4 or the recovery account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Person(u8),
    Last,
}


// where a signer stands among the others: the person the round puts first, then the other person, then the last signer.
// Without a round person 1 is first.
pub fn place(role: Role, first: u8) -> u8 {
    match role {
        Role::Person(person) if person == first => 0,
        Role::Person(_) => 1,
        Role::Last => 2,
    }
}



// What person 1's side opens with: the path, who pays, and what the tunnel pays out to whom.
// On the recovery path `to` is the new key 4 and no lamports leave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub way: Way,
    pub payer: Address,
    pub lamports: u64,
    pub to: Address,
}



///One account that signs, as its side sends it: the Migrate that moves it to its next key, and what its signature writes, which is the next leaf of an XMSS key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Moved {
    pub moves: Instruction,
    pub writes: Vec<u8>,
}



/// what a side sends once its keys are whole on the ledger. Person 1's side adds the last slot the transaction is good for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ready {
    pub accounts: Vec<Moved>,
    pub valid_until: u64,
}



#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Start(Start),
    Ready(Ready),
    Signature(Vec<u8>),
}



impl Message {
    // a message on the wire: one byte for its kind, its length as a u32, then its fields in order with every number little-endian.
    fn to_bytes(&self) -> Vec<u8> {
        let (kind, body) = match self {
            Self::Start(start) => {
                let mut body = vec![start.way as u8];
                body.extend(start.payer.to_bytes());
                body.extend(start.lamports.to_le_bytes());
                body.extend(start.to.to_bytes());
                (0, body)
            }
            Self::Ready(ready) => {
                let mut body = ready.valid_until.to_le_bytes().to_vec();
                body.push(ready.accounts.len() as u8);
                for account in &ready.accounts {
                    let moves = &account.moves;
                    body.extend(moves.program_id.to_bytes());
                    body.push(moves.accounts.len() as u8);
                    for meta in &moves.accounts {
                        body.extend(meta.pubkey.to_bytes());
                        body.push(u8::from(meta.is_signer) | u8::from(meta.is_writable) << 1);
                    }
                    body.extend((moves.data.len() as u16).to_le_bytes());
                    body.extend(&moves.data);
                    body.extend((account.writes.len() as u16).to_le_bytes());
                    body.extend(&account.writes);
                }
                (2, body)
            }
            Self::Signature(signature) => (3, signature.clone()),
        };
        [&[kind][..], &(body.len() as u32).to_le_bytes(), &body].concat()
    }

    fn from_parts(kind: u8, body: &[u8]) -> Option<Self> {
        let mut body = Fields(body);
        let message = match kind {
            0 => Self::Start(Start {
                way: match body.byte()? {
                    1 => Way::Manual,
                    2 => Way::Recovery,
                    _ => return None,
                },
                payer: body.address()?,
                lamports: body.u64()?,
                to: body.address()?,
            }),
            2 => {
                let valid_until = body.u64()?;
                let mut accounts = vec![];
                for _ in 0..body.byte()? {
                    let program_id = body.address()?;
                    let mut metas = vec![];
                    for _ in 0..body.byte()? {
                        let pubkey = body.address()?;
                        let flags = body.byte()?;
                        if flags > 3 {
                            return None;
                        }
                        metas.push(AccountMeta {
                            pubkey,
                            is_signer: flags & 1 == 1,
                            is_writable: flags & 2 == 2,
                        });
                    }
                    let data = body.counted()?;
                    let moves = Instruction {
                        program_id,
                        accounts: metas,
                        data,
                    };
                    let writes = body.counted()?;
                    accounts.push(Moved { moves, writes });
                }
                Self::Ready(Ready {
                    accounts,
                    valid_until,
                })
            }
            3 => Self::Signature(body.take(body.0.len())?.to_vec()),
            _ => return None,
        };
        // a message with anything after its last field is not read.
        body.0.is_empty().then_some(message)
    }
}



/// the bytes of a message that are not read yet.
struct Fields<'a>(&'a [u8]);


impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    fn address(&mut self) -> Option<Address> {
        self.array().map(Address::new_from_array)
    }

    /// bytes with their length as a u16 before them.
    fn counted(&mut self) -> Option<Vec<u8>> {
        let len = self.array().map(u16::from_le_bytes)?;
        Some(self.take(len.into())?.to_vec())
    }
}



// The connection between the two sides, with what the check of every message on it covers.
pub struct Link {
    stream: TcpStream,
    key: [u8; 32],
    // The fresh bytes of both sides, person 1's first...
    fresh: [u8; 64],
    // Which side this is, 1 or 2, and how many messages it has sent and taken.
    side: u8,
    sent: u64,
    received: u64,
}


impl Link {
    // Person 1's side connects to where person 2's side listens, as `host:port`, with the link key of the tunnel.
    pub fn connect(to: &str, wait: Duration, key: &[u8; 32]) -> Result<Self, SignError> {
        let until = Instant::now() + wait;
        let Some(at) = to.to_socket_addrs()?.next() else {
            return Err(IoError::from(ErrorKind::AddrNotAvailable).into());
        };
        let stream = match TcpStream::connect_timeout(&at, wait) {
            Err(error) if error.kind() == ErrorKind::TimedOut => return Err(silent(wait)),
            connected => connected?,
        };
        stream.set_nodelay(true)?;
        Self::greet(stream, key, 1, until, wait)
    }

    ///each side says 32 fresh bytes before anything else and takes the other side's.
    /// Every check covers both, so a message of another connection never passes on this one.
    fn greet(
        stream: TcpStream,
        key: &[u8; 32],
        side: u8,
        until: Instant,
        wait: Duration,
    ) -> Result<Self, SignError> {
        let own: [u8; 32] = keys::random()?;
        let mut link = Self {
            stream,
            key: *key,
            fresh: [0; 64],
            side,
            sent: 0,
            received: 0,
        };
        let said = [&[FRESH][..], &32u32.to_le_bytes(), &own].concat();
        link.stream.write_all(&said)?;
        link.stream.flush()?;
        let mut theirs = [0; 37];
        if !link.fill(&mut theirs, until)? {
            return Err(silent(wait));
        }
        let (head, theirs) = theirs.split_at(5);
        if head != &said[..5] {
            return Err(unreadable());
        }
        let (first, second) = link.fresh.split_at_mut(32);
        let (mine, other) = match side {
            1 => (first, second),
            _ => (second, first),
        };
        mine.copy_from_slice(&own);
        other.copy_from_slice(theirs);
        Ok(link)
    }

    // The check of a message: HMAC-SHA256 under the link key over the fresh bytes of both sides, who sends it, its number on this connection, then the message.
    fn check(&self, side: u8, number: u64, frame: &[u8]) -> Result<Hmac<Sha256>, SignError> {
        let mut check = Hmac::<Sha256>::new_from_slice(&self.key).map_err(|_| unreadable())?;
        check.update(&self.fresh);
        check.update(&[side]);
        check.update(&number.to_le_bytes());
        check.update(frame);
        Ok(check)
    }

    pub fn send(&mut self, message: &Message) -> Result<(), SignError> {
        let frame = message.to_bytes();
        let check = self.check(self.side, self.sent, &frame)?.finalize();
        self.sent += 1;
        self.stream
            .write_all(&[&frame[..], &check.into_bytes()].concat())?;
        Ok(self.stream.flush()?)
    }

    // the other side's next message, for which it has `wait` in all. Silence that long, a side that hung up and a message that cannot be read are all errors.
    pub fn receive(&mut self, wait: Duration) -> Result<Message, SignError> {
        self.waits(wait)?.ok_or_else(|| silent(wait))
    }

    // the same, with nothing in place of an error when the other side stays silent for `wait`.
    pub fn waits(&mut self, wait: Duration) -> Result<Option<Message>, SignError> {
        let until = Instant::now() + wait;
        let mut head = [0; 5];
        if !self.fill(&mut head, until)? {
            return Ok(None);
        }
        let [kind, len @ ..] = head;
        let len = u32::from_le_bytes(len) as usize;
        if len > MOST {
            return Err(unreadable());
        }
        let mut rest = vec![0; len + CHECK_LEN];
        if !self.fill(&mut rest, until)? {
            return Ok(None);
        }
        let (body, check) = rest.split_at(len);
        // The check must be the other side's, for the number of messages taken from it so far. Nothing of a message is read before its check holds.
        let frame = [&head[..], body].concat();
        let expected = self.check(3 - self.side, self.received, &frame)?;
        if expected.verify_slice(check).is_err() {
            return Err(unreadable());
        }
        self.received += 1;
        Message::from_parts(kind, body)
            .map(Some)
            .ok_or_else(unreadable)
    }

    // reads until `bytes` is full. It gives false if the time is over first.
    fn fill(&mut self, mut bytes: &mut [u8], until: Instant) -> Result<bool, SignError> {
        while !bytes.is_empty() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            self.stream.set_read_timeout(Some(left))?;
            match self.stream.read(bytes) {
                Ok(0) => return Err(IoError::from(ErrorKind::ConnectionAborted).into()),
                Ok(read) => bytes = &mut bytes[read..],
                Err(error) => match error.kind() {
                    ErrorKind::WouldBlock | ErrorKind::TimedOut => return Ok(false),
                    ErrorKind::Interrupted => {}
                    _ => return Err(error.into()),
                },
            }
        }
        Ok(true)
    }
}



// Where person 2's side listens for person 1's.
pub struct Door {
    listener: TcpListener,
}



impl Door {
    // Listens on `port` of every network address of this machine. Port 0 takes any free port.
    pub fn open(port: u16) -> Result<Self, SignError> {
        Ok(Self {
            listener: TcpListener::bind(("0.0.0.0", port))?,
        })
    }

    pub fn port(&self) -> u16 {
        self.listener.local_addr().map_or(0, |at| at.port())
    }

    // Waits at most `wait` for the other side to connect and say its fresh bytes.
    pub fn let_in(&self, wait: Duration, key: &[u8; 32]) -> Result<Link, SignError> {
        self.listener.set_nonblocking(true)?;
        let until = Instant::now() + wait;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    stream.set_nodelay(true)?;
                    return Link::greet(stream, key, 2, until, wait);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= until {
                        return Err(silent(wait));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}


// Person 2's side signs only for the lamports and the receiver its own command names.
pub fn agreed(lamports: u64, to: &Address, asked: &Start) -> Result<(), SignError> {
    if asked.lamports == lamports && asked.to == *to {
        return Ok(());
    }
    Err(format!(
        "the other person asks for {} lamports to {}, nothing was signed",
        asked.lamports, asked.to
    )
    .into())
}


// on the recovery path person 2's side signs only for the new key 4 its own command names.
pub fn same_key4(named: &Address, asked: &Start) -> Result<(), SignError> {
    match asked.to == *named {
        true => Ok(()),
        false => Err("not confirmed, nothing was sent".into()),
    }
}


// the account the other side's `moves` moves to a next key. It must be one of `among` and paid by the payer both sides agreed on.
// Everything but the next key is compared with the Migrate Vector's SDK builds, so the instruction can do nothing else.
pub fn moves_one_of(
    moves: &Instruction,
    among: &[[u8; 32]],
    payer: &Address,
) -> Result<Address, SignError> {
    let found = || {
        let [account, verifier, _, _] = &moves.accounts[..] else {
            return None;
        };
        let as_built = Instruction {
            program_id: VECTOR,
            accounts: vec![
                AccountMeta::new(account.pubkey, true),
                AccountMeta::new_readonly(verifier.pubkey, false),
                AccountMeta::new(*payer, true),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data: moves.data.clone(),
        };
        let migrate =
            moves.data.len() == MIGRATE_LEN && moves.data[0] == VectorInstruction::Migrate as u8;
        let named = among.contains(account.pubkey.as_array());
        (migrate && named && *moves == as_built).then_some(account.pubkey)
    };
    found().ok_or_else(|| NOT_ITS_MOVE.into())
}


// Another person's key as the ledger shows it: enough to build its part of the transaction, and nothing that signs.
#[derive(Clone)]
struct Shown {
    verifier: Address,
    identity: Vec<u8>,
    state_len: u16,
    signature_len: usize,
}


impl Key for Shown {
    type Update = Vec<u8>;

    fn verifier(&self) -> Address {
        self.verifier
    }

    fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }

    fn state_len(&self) -> u16 {
        self.state_len
    }

    fn update(&self, update: &Vec<u8>) -> Result<Vec<u8>, SignError> {
        Ok(update.clone())
    }

    fn signature_len(&self) -> usize {
        self.signature_len
    }
}



// The other side's account in the transaction, and whether its key signs only so many times.
pub struct Other {
    pub approval: prepare::Approval,
    pub one_time: bool,
}



// The approval of the other side's account at `at` from what the ledger holds for it, with what that side says its signature writes.
// It gives nothing unless the account shows a whole key of one of the four schemes or a Winternitz key, since only such a key can sign.
pub fn shown(at: &Address, data: &[u8], writes: &[u8]) -> Option<Other> {
    let header = VectorAccount::load(data).ok()?;
    let verifier = header.verifier;
    let (signature_len, one_time) = match verifier {
        id if id == vector_mldsa44::ID => (vector_mldsa44::SIGNATURE_LEN, false),
        id if id == vector_falcon512::ID => (vector_falcon512::SIGNATURE_LEN, false),
        id if id == vector_mayo2::ID => (vector_mayo2::SIGNATURE_LEN, false),
        id if id == vector_xmss::ID => (vector_xmss::SIGNATURE_LEN, true),
        id if id == vector_winternitz::ID => (
            vector_winternitz::PUBLIC_KEY_LEN + vector_winternitz::SIGNATURE_LEN,
            true,
        ),
        _ => return None,
    };
    let key = Shown {
        verifier,
        identity: data.get(VectorAccount::HEADER_LEN..)?.to_vec(),
        state_len: header.state_len(),
        signature_len,
    };
    let account = Account::from_address(*at, key);
    let approval = prepare::approval(&account, header.nonce, writes.to_vec()).ok()?;
    Some(Other { approval, one_time })
}


/// whether the account with `data` has moved to the key with the hash `commitment`: it then holds that hash and no key.
///An older state of the account, from before its key was shown, holds another hash and is not taken for the move.
pub fn moved_to(data: &[u8], commitment: &[u8; 32]) -> bool {
    VectorAccount::load_unchecked(data).is_ok_and(|account| account.has_commitment())
        && data.get(VectorAccount::HEADER_LEN..) == Some(&commitment[..])
}


/// What person 2's side writes for person 1's side before the tunnel is created: its four accounts, the end of its chain and the key of the link.
/// The link key makes the file a secret between the two people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined {
    pub accounts: [Address; POOL],
    pub end: [u8; 32],
    pub link: [u8; 32],
}


impl Joined {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![];
        for account in &self.accounts {
            bytes.extend(account.to_bytes());
        }
        bytes.extend(self.end);
        bytes.extend(self.link);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignError> {
        let mut fields = Fields(bytes);
        let mut read = || {
            let accounts = [(); POOL].map(|()| fields.address());
            let accounts = [accounts[0]?, accounts[1]?, accounts[2]?, accounts[3]?];
            let end = fields.array()?;
            let link = fields.array()?;
            fields.0.is_empty().then_some(Self {
                accounts,
                end,
                link,
            })
        };
        read().ok_or_else(unreadable)
    }
}



// Person 2's side takes the last valid slot person 1's side names only within its own bound.
// With a key that signs only so many times the transaction must never expire, which Vector asks of such a key, and without one it must.
pub fn good_until(valid_until: u64, slot: u64, one_time: bool) -> Result<(), SignError> {
    let good = match one_time {
        true => valid_until == u64::MAX,
        false => valid_until != u64::MAX && valid_until <= slot.saturating_add(MOST_AHEAD),
    };
    match good {
        true => Ok(()),
        false => Err(unreadable()),
    }
}



// the time of the ledger's clock, from the 40 bytes of its account: the time is the last 8 of them.
pub fn clock_time(data: &[u8]) -> Option<i64> {
    let data: &[u8; 40] = data.try_into().ok()?;
    data.last_chunk().copied().map(i64::from_le_bytes)
}


// Whether the program would still take `round` at `time` of the ledger's clock, with the tunnel's window of rounds.
// A round the clock has left behind lands nothing.
pub fn still_open(round: u64, time: i64, window: u32) -> Result<(), SignError> {
    match round_at(time) > round.saturating_add(window.into()) {
        true => Err(format!("round {round} does not open the tunnel").into()),
        false => Ok(()),
    }
}
