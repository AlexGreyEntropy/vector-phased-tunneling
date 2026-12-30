// the tunnel: a Vector account whose third key is a random moment, proven by a round of drand quicknet.
//Each person holds four Vector accounts, key 4 is the owner's manual signing, and a recovery account can only name a new key 4.
// A moment takes three steps: when a round opens the tunnel the first person signs, then the second person in a slot drawn from the round and both persons' secret chain values, then the round's proof alone runs the action in a slot of its own.
//Without a round, key 4 signs with any one account of each person instead, or finishes an action both persons approved, so three of four keys always land a transaction.
// Every account that signs must move to a new key in the same transaction, and the program and the client share every rule in this file, so they can never draw a different account.

#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::{address, declare_id, Address};
use solana_nostd_sha256::hashv;

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
pub use client::{action_of, Path, Tunnel, Update};

declare_id!("BEqgJeKzDWFYsSXPAr1sfbvdLbxDGrx2o5SUyC3R5C5o");

pub const INSTRUCTIONS_SYSVAR: Address = address!("Sysvar1nstructions1111111111111111111111111");

/// the state Vector's Advance writes: `after`, the chain end of each person, key 4, the stage of a moment and the hash of its action.
pub const STATE_LEN: u16 = ACTION_AT + 32;

// Where key 4, the stage and the action stand in the state.
pub const KEY4_AT: u16 = 8 + 32 + 32;
pub const STAGE_AT: u16 = KEY4_AT + 32;
pub const ACTION_AT: u16 = STAGE_AT + 1;

pub const PROOF_LEN: usize = solana_quicknet::Proof::LEN;

// Accounts per person, one for each post-quantum scheme.
pub const POOL: usize = 4;

// how many steps a revealed chain value may be from the stored end.
pub const MOST_HASHES: usize = 4;

// How many rounds a beacon may be ahead of the Solana clock.
pub const AHEAD: u64 = 2;

const FIXED_LEN: usize = STATE_LEN as usize + 8 + 4 + 4 + 4 + 4 + 1;
const KEY_TAG: &[u8] = b"vector-tunnel/key";
const ORDER_TAG: &[u8] = b"vector-tunnel/order";
const SLOT_TAG: &[u8] = b"vector-tunnel/slot";
const ACTION_TAG: &[u8] = b"vector-tunnel/action";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum TunnelError {
    BadKey = 0x100,
    AfterMovesBack,
    TooEarly,
    NotYet,
    Closed,
    Barrier,
    NotQuicknet,
    SecondTunnel,
    BadChain,
    NotDrawnKey,
    SignerMissing,
    Key4Missing,
    StateChanged,
    AfterNotRound,
    NotMoved,
    RecoveryMissing,
    RecoveryActs,
    WrongOrder,
    NotThisStep,
    NotThisSlot,
    ActionChanged,
    Expired,
    StepActs,
}

impl From<TunnelError> for ProgramError {
    fn from(error: TunnelError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

// The identity of a tunnel account:
// after (u64 LE) | chain end of person 1 (32) | chain end of person 2 (32) | key 4 (32) | stage (u8) | action (32) | odds (u64 LE) | window (u32 LE) | span (u32 LE) | late (u32 LE) | life (u32 LE) | people (u8) | accounts (32 each).
// The accounts are person 1's four, then peerson 2's four if there are two people, then the recovery account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity<'a> {
    pub after: u64,
    pub chains: [[u8; 32]; 2],
    pub key4: &'a [u8; 32],
    pub stage: u8,
    pub action: &'a [u8; 32],
    pub odds: u64,
    pub window: u32,
    pub span: u32,
    pub late: u32,
    pub life: u32,
    pub people: u8,
    pub accounts: &'a [[u8; 32]],
}

impl<'a> Identity<'a> {
    // None for a key that could never sign or that its accounts do not protect: odds of 0, not one or two people,
    // a wrong number of accounts, an account or key 4 named twice or the tunnel itself, a chain end of zero for a person, or one for a person who is not there.
    // Also None for a span of 0, a window of late slots as long as the span, a life of 0, or a stage byte that names no stage.
    pub fn parse(vector: &Address, identity: &'a [u8]) -> Option<Self> {
        let (fixed, accounts) = identity.split_first_chunk::<FIXED_LEN>()?;
        let (accounts, rest) = accounts.as_chunks::<32>();
        let (after, fixed) = fixed.split_first_chunk::<8>()?;
        let (chain1, fixed) = fixed.split_first_chunk::<32>()?;
        let (chain2, fixed) = fixed.split_first_chunk::<32>()?;
        let (key4, fixed) = fixed.split_first_chunk::<32>()?;
        let (stage, fixed) = fixed.split_first()?;
        let (action, fixed) = fixed.split_first_chunk::<32>()?;
        let (odds, fixed) = fixed.split_first_chunk::<8>()?;
        let (window, fixed) = fixed.split_first_chunk::<4>()?;
        let (span, fixed) = fixed.split_first_chunk::<4>()?;
        let (late, fixed) = fixed.split_first_chunk::<4>()?;
        let (life, people) = fixed.split_first_chunk::<4>()?;
        let key = Self {
            after: u64::from_le_bytes(*after),
            chains: [*chain1, *chain2],
            key4,
            stage: *stage,
            action,
            odds: u64::from_le_bytes(*odds),
            window: u32::from_le_bytes(*window),
            span: u32::from_le_bytes(*span),
            late: u32::from_le_bytes(*late),
            life: u32::from_le_bytes(*life),
            people: people[0],
            accounts,
        };
        let others = |(i, account): (usize, &[u8; 32])| {
            account != vector.as_array() && !accounts[..i].contains(account)
        };
        let chains_set = match key.people {
            1 => *chain1 != [0; 32] && *chain2 == [0; 32],
            2 => *chain1 != [0; 32] && *chain2 != [0; 32],
            _ => false,
        };
        (rest.is_empty()
            && key.odds > 0
            && key.span > 0
            && key.late < key.span
            && key.life > 0
            && Stage::from_byte(key.stage).is_some()
            && chains_set
            && accounts.len() == POOL * usize::from(key.people) + 1
            && accounts.iter().enumerate().all(others)
            && key.fits_key4(vector, key4))
        .then_some(key)
    }

    // whether `key4` can be key 4 of this tunnel: not the tunnel itself and not an account it already names.
    pub fn fits_key4(&self, vector: &Address, key4: &[u8; 32]) -> bool {
        key4 != vector.as_array() && !self.accounts.contains(key4)
    }

    // The four accounts of person `n`, 1 or 2.
    pub fn person(&self, n: u8) -> &'a [[u8; 32]] {
        let start = POOL * usize::from(n - 1);
        &self.accounts[start..start + POOL]
    }

    pub fn recovery(&self) -> &'a [u8; 32] {
        &self.accounts[self.accounts.len() - 1]
    }

    // whether a round opens the account, with a chance of 1 in `odds`...
    pub fn opens(&self, vector: &Address, randomness: &[u8; 32]) -> bool {
        let draw = hashv(&[b"vector-tunnel", vector.as_ref(), randomness]);
        let draw = u64::from_be_bytes(*draw.first_chunk().unwrap());
        draw <= u64::MAX / self.odds
    }
}

// which of person `n`'s four accounts must sign, from the round's randomness and both people's revealed chain values.
pub fn drawn(vector: &Address, n: u8, randomness: &[u8; 32], values: &[[u8; 32]; 2]) -> usize {
    let draw = hashv(&[
        KEY_TAG,
        vector.as_ref(),
        &[n],
        randomness,
        &values[0],
        &values[1],
    ]);
    (u64::from_be_bytes(*draw.first_chunk().unwrap()) % POOL as u64) as usize
}

// Which person's check must stand first when two people sign on the moment path, 1 or 2.
// It is one bit of a hash of the round's randomness and both people's chain values, so nobody knows the order before the round.
pub fn stands_first(vector: &Address, randomness: &[u8; 32], values: &[[u8; 32]; 2]) -> u8 {
    let draw = hashv(&[
        ORDER_TAG,
        vector.as_ref(),
        randomness,
        &values[0],
        &values[1],
    ]);
    1 + (draw[0] & 1)
}

// The value one step before `end` on the chain of `value`, if `value` hashes to `end` in one to MOST_HASHES steps.
// The draw uses this value and never the one sent, so sending a value further back cannot change who must sign...
pub fn before_end(value: &[u8; 32], end: &[u8; 32]) -> Option<[u8; 32]> {
    let mut step = *value;
    for _ in 0..MOST_HASHES {
        let next = hashv(&[&step]);
        if next == *end {
            return Some(step);
        }
        step = next;
    }
    None
}

// whether `value` hashes to `end` in one to MOST_HASHES steps.
pub fn reaches(value: &[u8; 32], end: &[u8; 32]) -> bool {
    before_end(value, end).is_some()
}

// how many hashes take `value` to `end`, one to MOST_HASHES.
pub fn depth(value: &[u8; 32], end: &[u8; 32]) -> Option<u8> {
    let mut step = *value;
    for n in 1..=MOST_HASHES as u8 {
        step = hashv(&[&step]);
        if step == *end {
            return Some(n);
        }
    }
    None
}

// `value` hashed `steps` times.
pub fn forward(value: &[u8; 32], steps: u8) -> [u8; 32] {
    (0..steps).fold(*value, |step, _| hashv(&[&step]))
}

// The stage of a moment, kept in one byte of the state: the step it is at (0 none, 1 after the first person, 2 ready for the last step),
// who went first, and how many hashes back each person's revealed value was, so the value one step before its old end can be found again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage {
    pub step: u8,
    pub first: u8,
    pub depths: [u8; 2],
}

impl Stage {
    pub const IDLE: Self = Self {
        step: 0,
        first: 1,
        depths: [1, 1],
    };

    pub fn to_byte(&self) -> u8 {
        self.step
            | ((self.first - 1) << 2)
            | ((self.depths[0] - 1) << 3)
            | ((self.depths[1] - 1) << 5)
    }

    // None for a byte that names no stage: a step past 2, the top bit set, or anything set with no step.
    pub fn from_byte(byte: u8) -> Option<Self> {
        let stage = Self {
            step: byte & 3,
            first: 1 + ((byte >> 2) & 1),
            depths: [1 + ((byte >> 3) & 3), 1 + ((byte >> 5) & 3)],
        };
        let fits = byte & 0x80 == 0 && stage.step <= 2 && (stage.step != 0 || byte == 0);
        fits.then_some(stage)
    }
}

// The slot a step may land from, out of every `span` slots, drawn from the round's randomness and both persons' values one step before their chain ends.
// `step` is 2 for the second person's step and 3 for the last one.
pub fn slot_drawn(
    vector: &Address,
    step: u8,
    randomness: &[u8; 32],
    values: &[[u8; 32]; 2],
    span: u32,
) -> u64 {
    let draw = hashv(&[
        SLOT_TAG,
        vector.as_ref(),
        &[step],
        randomness,
        &values[0],
        &values[1],
    ]);
    u64::from_be_bytes(*draw.first_chunk().unwrap()) % u64::from(span)
}

/// whether `slot` is from the drawn slot `x` to `late` slots after it, in any span of slots.
pub fn in_window(slot: u64, x: u64, span: u32, late: u32) -> bool {
    let span = u64::from(span);
    (slot % span + span - x % span) % span <= u64::from(late)
}

//The hash of what the last step of a moment runs, as a chain of SHA-256 from the tunnel's address:
// for each instruction its program, its number of accounts, the length of its data and its data, then each account's address, without its signer and writable flags.
pub struct ActionHash([u8; 32]);

impl ActionHash {
    pub fn new(vector: &Address) -> Self {
        Self(hashv(&[ACTION_TAG, vector.as_ref()]))
    }

    pub fn instruction(&mut self, program: &[u8; 32], accounts: u8, data: &[u8]) {
        let len = (data.len() as u32).to_le_bytes();
        self.0 = hashv(&[&self.0, program, &[accounts], &len, data]);
    }

    pub fn account(&mut self, address: &[u8; 32]) {
        self.0 = hashv(&[&self.0, address]);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0
    }
}

// the module of the program person stands last. The tunnel program holds the line numbers of the code above, so a line put in above this one changes its bytes.
pub mod program;
