//! Checks a beacon of [drand] quicknet on Solana: quicknet signs the number of each round, one every 3 seconds, with BLS12-381.
//! Solana has instructions for the pairing (SIMD-0388) but none for the hash that turns the round into a point of the curve, and taking that point from the caller is not safe, since the point and the signature of an old round would pass under a new number.
//! So this computes the hash itself, as RFC 9380 defines it.
//! The caller sends the square roots and inverses as [`Hints`], and this checks each with a multiplication or two.
//! Every hint has one right value, so a caller can be refused but cannot choose.
//!
//! [drand]: https://docs.drand.love
#![no_std]


mod bls;
#[cfg(any(test, feature = "client"))]
mod client;
mod constants;
mod field;
mod hash;
#[cfg(test)]
mod tests;



use constants::{MINUS_G2, QUICKNET_KEY};



/// seconds between rounds.
pub const PERIOD: u64 = 3;
/// When round 1 was, in Unix seconds.
pub const GENESIS: i64 = 1_692_803_367;



/// the round quicknet is at, at a Unix time. 0 before the first.
pub fn round_at(unix_timestamp: i64) -> u64 {
    match u64::try_from(unix_timestamp.saturating_sub(GENESIS)) {
        Ok(elapsed) => elapsed / PERIOD + 1,
        Err(_) => 0,
    }
}


/// A beacon, and what makes its hash cheap to check.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof {
    /// big-endian.
    round: [u8; 8],
    /// as drand's API gives it.
    signature: [u8; 48],
    hints: Hints,
}


/// the answers to the hard parts of the hash to the curve. No secret is in them:
/// anyone can make them for any round.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hints {
    /// Bits 0 and 1: whether the first and the second map took its second
    /// candidate.
    second: u8,
    /// the two points that the round maps to, x and y, on the curve before the
    /// isogeny.
    points: [[[u8; 48]; 2]; 2],
    ///The slope of the line through them.
    slope: [u8; 48],
    /// their sum, through the isogeny, on BLS12-381.
    image: [u8; 96],
}



impl Proof {
    ///length of a proof.
    pub const LEN: usize = 8 + 48 + 1 + 4 * 48 + 48 + 96;

    /// the proof that `bytes` are, read in place...
    pub fn from_bytes(bytes: &[u8]) -> Option<&Self> {
        let bytes: &[u8; Self::LEN] = bytes.try_into().ok()?;
        // SAFETY: `Proof` is `LEN` bytes with an alignment of 1, and every
        // value of them is valid.
        Some(unsafe { &*bytes.as_ptr().cast() })
    }

    /// The bytes that [`from_bytes`](Self::from_bytes) reads.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        // SAFETY: `Proof` is `LEN` bytes, with no padding between them.
        unsafe { &*core::ptr::from_ref(self).cast() }
    }

    pub fn round(&self) -> u64 {
        u64::from_be_bytes(self.round)
    }

    /// the round's random number: the SHA-256 of its signature, as drand's API
    /// gives it. Worth nothing until the proof verifies.
    pub fn randomness(&self) -> [u8; 32] {
        solana_nostd_sha256::hashv(&[&self.signature])
    }

    /// Whether quicknet signed this round.
    #[inline(never)]
    pub fn verify(&self) -> bool {
        let Some(signature) = bls::decompress(&self.signature) else {
            return false;
        };
        let Some(hash) = hash::to_g1(self.round, &self.hints) else {
            return false;
        };
        // A signature that is the point at infinity fails here: the pairing of
        // the hash and the key alone is not 1.
        bls::pairing_is_one(&[signature, hash], &[MINUS_G2, QUICKNET_KEY])
    }
}
const _: () = assert!(size_of::<Proof>() == Proof::LEN && align_of::<Proof>() == 1);
