//! The three operations on BLS12-381 that the check needs: the syscalls of
//! SIMD-0388 on chain, and off chain the library that a validator runs for them.
//! Points are big-endian, as Zcash and drand write them.



///An uncompressed point of G1: x, then y.
pub type G1 = [u8; 96];
/// an uncompressed point of G2: x, then y, each with its imaginary half first.
pub type G2 = [u8; 192];
/// an ellement of the target group.
type Gt = [u8; 576];



#[cfg(target_os = "solana")]
mod ops {
    use core::mem::MaybeUninit;

    use solana_define_syscall::{
        curve_constants::{BLS12_381_BE, BLS12_381_G1_BE, GROUP_OP_ADD},
        definitions::{sol_curve_decompress, sol_curve_group_op, sol_curve_pairing_map},
    };

    use super::{Gt, G1, G2};

    /// `a + b`. Both must be on the curve. Neither has to be in the subgroup.
    pub fn add(a: &G1, b: &G1) -> Option<G1> {
        let mut sum = MaybeUninit::<G1>::uninit();
        // SAFETY: The syscall reads a point from each input and writes one.
        let status = unsafe {
            sol_curve_group_op(
                BLS12_381_G1_BE,
                GROUP_OP_ADD,
                a.as_ptr(),
                b.as_ptr(),
                sum.as_mut_ptr().cast(),
            )
        };
        // SAFETY: It returns 0 only once it has written the whole point.
        (status == 0).then(|| unsafe { sum.assume_init() })
    }

    /// The pooint, if it is on the curve and in the subgroup.
    pub fn decompress(point: &[u8; 48]) -> Option<G1> {
        let mut out = MaybeUninit::<G1>::uninit();
        // SAFETY: The syscall reads 48 bytes and writes a point.
        let status = unsafe {
            sol_curve_decompress(BLS12_381_G1_BE, point.as_ptr(), out.as_mut_ptr().cast())
        };
        // SAFETY: It returns 0 only once it has written the whole point.
        (status == 0).then(|| unsafe { out.assume_init() })
    }

    /// the prodcut of the two pairings, in `gt`. It checks every point in full.
    pub fn pairing(g1: &[G1; 2], g2: &[G2; 2], gt: &mut Gt) -> bool {
        // SAFETY: The syscall reads two points from each input and writes one
        // element of the target group.
        let status = unsafe {
            sol_curve_pairing_map(
                BLS12_381_BE,
                2,
                g1.as_ptr().cast(),
                g2.as_ptr().cast(),
                gt.as_mut_ptr(),
            )
        };
        status == 0
    }
}



#[cfg(not(target_os = "solana"))]
mod ops {
    use solana_bls12_381_syscall::{
        bls12_381_g1_addition_unchecked, bls12_381_g1_decompress, bls12_381_pairing_map,
        Endianness::BE, PodG1Compressed, PodG1Point, PodG2Point, Version::V0,
    };

    use super::{Gt, G1, G2};

    pub fn add(a: &G1, b: &G1) -> Option<G1> {
        bls12_381_g1_addition_unchecked(V0, &PodG1Point(*a), &PodG1Point(*b), BE).map(|sum| sum.0)
    }

    pub fn decompress(point: &[u8; 48]) -> Option<G1> {
        bls12_381_g1_decompress(V0, &PodG1Compressed(*point), BE).map(|point| point.0)
    }

    pub fn pairing(g1: &[G1; 2], g2: &[G2; 2], gt: &mut Gt) -> bool {
        bls12_381_pairing_map(V0, &g1.map(PodG1Point), &g2.map(PodG2Point), BE)
            .map(|product| *gt = product.0)
            .is_some()
    }
}



pub use ops::{add, decompress};



/// whether the product of the two pairings is 1.
#[inline(never)]
pub fn pairing_is_one(g1: &[G1; 2], g2: &[G2; 2]) -> bool {
    let mut gt = [0; 576];
    // 1, big-endian: 575 zeros, then a 1.
    ops::pairing(g1, g2, &mut gt) && gt[575] == 1 && gt[..575].iter().all(|byte| *byte == 0)
}
