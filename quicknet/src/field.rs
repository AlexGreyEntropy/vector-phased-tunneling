//! numbers mod p, the field of BLS12-381.

// One index runs through the limbs of several numbers.
#![allow(clippy::needless_range_loop)]

use crate::constants::{N0, P, R2, R2_HIGH};

///A number mod p, in Montgomery form, always below p: so equal numbers are
/// equal limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fp(pub(crate) [u32; LIMBS]);

/// 14 limbs of 28 bits. A product of two is 56 bits, so a u64 holds the sum of
///all 28 that meet in one column, and nothing carries until the column is done..
const LIMBS: usize = 14;
pub(crate) const BITS: u32 = 28;
pub(crate) const MASK: u32 = (1 << BITS) - 1;

impl Fp {
    pub(crate) const ZERO: Self = Self([0; LIMBS]);

    /// From 48 bytes, big-endian. `None` from p up..
    pub(crate) fn from_bytes(bytes: &[u8; 48]) -> Option<Self> {
        let raw = Self::raw(bytes);
        raw.is_below_p().then(|| raw.mul(&R2))
    }

    /// 64 bytes, big-endian, mod p.
    pub(crate) fn from_uniform([high, low]: &[[u8; 32]; 2]) -> Self {
        Self::raw(high).mul(&R2_HIGH).add(&Self::raw(low).mul(&R2))
    }

    /// up to 48 bytes, big-endian, as limbs.
    fn raw(bytes: &[u8]) -> Self {
        let mut limbs = [0; LIMBS];
        let (mut held, mut bits, mut next) = (0u64, 0, 0);
        for four in bytes.rchunks_exact(4) {
            held |= u64::from(u32::from_be_bytes([four[0], four[1], four[2], four[3]])) << bits;
            bits += 32;
            while bits >= BITS {
                limbs[next] = held as u32 & MASK;
                next += 1;
                held >>= BITS;
                bits -= BITS;
            }
        }
        if next < LIMBS {
            limbs[next] = held as u32;
        }
        Self(limbs)
    }

    pub(crate) fn is_zero(&self) -> bool {
        *self == Self::ZERO
    }

    /// the limbs of the number itself.
    pub(crate) fn out_of_montgomery(&self) -> [u32; LIMBS] {
        let mut one = [0; LIMBS];
        one[0] = 1;
        self.mul(&Self(one)).0
    }

    /// The lowest bit of the number itself.
    pub(crate) fn parity(&self) -> u8 {
        (self.out_of_montgomery()[0] & 1) as u8
    }

    fn is_below_p(&self) -> bool {
        for i in (0..LIMBS).rev() {
            if self.0[i] != P[i] {
                return self.0[i] < P[i];
            }
        }
        false
    }

    /// Less p, from p up.
    fn reduced(mut self) -> Self {
        if !self.is_below_p() {
            let mut borrow = 0;
            for i in 0..LIMBS {
                let limb = self.0[i].wrapping_sub(P[i]).wrapping_sub(borrow);
                self.0[i] = limb & MASK;
                borrow = limb >> 31;
            }
        }
        self
    }

    pub(crate) fn add(&self, other: &Self) -> Self {
        let mut sum = [0; LIMBS];
        let mut carry = 0;
        for i in 0..LIMBS {
            carry += self.0[i] + other.0[i];
            sum[i] = carry & MASK;
            carry >>= BITS;
        }
        // Two numbers below p are below 2^382 together: nothing carries out.
        Self(sum).reduced()
    }

    pub(crate) fn sub(&self, other: &Self) -> Self {
        let mut difference = [0; LIMBS];
        let mut borrow = 0;
        for i in 0..LIMBS {
            let limb = self.0[i].wrapping_sub(other.0[i]).wrapping_sub(borrow);
            difference[i] = limb & MASK;
            borrow = limb >> 31;
        }
        if borrow != 0 {
            let mut carry = 0;
            for i in 0..LIMBS {
                carry += difference[i] + P[i];
                difference[i] = carry & MASK;
                carry >>= BITS;
            }
        }
        Self(difference)
    }

    pub(crate) fn times_11(&self) -> Self {
        let two = self.add(self);
        let eight = two.add(&two);
        let eight = eight.add(&eight);
        eight.add(&two).add(self)
    }

    /// the Montgomery product, column by column. A column is at most 28
    /// products below 2^56 and a carry below 2^33: under 2^61.
    #[inline(never)]
    // column 0 has no loop.
    #[allow(unused_comparisons)]
    pub(crate) fn mul(&self, other: &Self) -> Self {
        let (a, b) = (&self.0, &other.0);
        let mut m = [0u32; LIMBS];
        let mut product = [0u32; LIMBS];
        let mut column = 0u64;
        // Written out: the column's number is known when this is compiled, so
        // p's limbs are immediates and no loop is left to count.
        macro_rules! low {
            ($($k:literal)*) => {$(
                let mut i = 0;
                while i < $k {
                    column = column.wrapping_add(u64::from(a[i]).wrapping_mul(u64::from(b[$k - i])));
                    column = column.wrapping_add(u64::from(m[i]).wrapping_mul(u64::from(P[$k - i])));
                    i += 1;
                }
                column = column.wrapping_add(u64::from(a[$k]).wrapping_mul(u64::from(b[0])));
                m[$k] = (column as u32).wrapping_mul(N0) & MASK;
                column = column.wrapping_add(u64::from(m[$k]).wrapping_mul(u64::from(P[0]))) >> BITS;
            )*};
        }
        macro_rules! high {
            ($($k:literal)*) => {$(
                let mut i = $k - (LIMBS - 1);
                while i < LIMBS {
                    column = column.wrapping_add(u64::from(a[i]).wrapping_mul(u64::from(b[$k - i])));
                    column = column.wrapping_add(u64::from(m[i]).wrapping_mul(u64::from(P[$k - i])));
                    i += 1;
                }
                product[$k - LIMBS] = column as u32 & MASK;
                column >>= BITS;
            )*};
        }
        low!(0 1 2 3 4 5 6 7 8 9 10 11 12 13);
        high!(14 15 16 17 18 19 20 21 22 23 24 25 26);
        product[LIMBS - 1] = column as u32;
        Self(product).reduced()
    }
}
