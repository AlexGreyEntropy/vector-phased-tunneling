//! RFC 9380's hash of a round to G1, checked from its hints.
//!
//! Two things keep it small. The two halves of the hash are added before the
//! isogeny and not after, so that it runs once. And the cofactor is cleared with
//! 69 additions: Solana's multiplication refuses a point outside the
//! prime-order subgroup, as this one is until then, and its addition takes it.


use solana_nostd_sha256::hashv;


use crate::{
    bls::{self, G1},
    constants::{ISO_A, ISO_B, MINUS_ISO_B, ONE, X_DEN, X_NUM, Y_DEN, Y_NUM},
    field::Fp,
    Hints,
};


/// drand's domain separation tag, and its length after it.
const DST: &[u8; 44] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_\x2b";
/// 1 - x of the curve: what multiplies a point into the subgroup.
const COFACTOR: u64 = 0xd201_0000_0001_0001;


pub(crate) type Point = (Fp, Fp);


/// The hash of `round`, if `hints` are the right ones.
// Not inlined, as a frame of the stack is 4,096 bytes on Solana: so each of these
// has one of its own, and `Proof::verify` stays small in its caller's.
#[inline(never)]
pub(crate) fn to_g1(round: [u8; 8], hints: &Hints) -> Option<G1> {
    // One encodnig of the two flags.
    if hints.second > 3 {
        return None;
    }
    let [first, second] = expand(round);
    let first = map(&first, &hints.points[0], hints.second & 1 != 0)?;
    let second = map(&second, &hints.points[1], hints.second & 2 != 0)?;
    let sum = add(&first, &second, &hints.slope)?;
    if !is_image(&sum, &hints.image) {
        return None;
    }
    clear_cofactor(&hints.image)
}



///`expand_message_xmd` of the SHA-256 of `round`, to 128 bytes: two numbers of
/// 64.
pub(crate) fn expand(round: [u8; 8]) -> [[[u8; 32]; 2]; 2] {
    let first = hashv(&[&[0; 64], &hashv(&[&round]), &[0, 128, 0], DST]);
    let mut blocks = [[0; 32]; 4];
    let mut last = [0; 32];
    for (i, block) in blocks.iter_mut().enumerate() {
        for (last, first) in last.iter_mut().zip(&first) {
            *last ^= first;
        }
        last = hashv(&[&last, &[i as u8 + 1], DST]);
        *block = last;
    }
    let [a, b, c, d] = blocks;
    [[a, b], [c, d]]
}



/// The point that the simplified SWU map takes `uniform` to, if `(x, y)` is it.
///
/// With `t = 11 u^2`, the candidates for x are `x1 = -B/A (1 + 1/(t^2 + t))` and
/// `x2 = t x1`, and the map takes the first whose `x^3 + Ax + B` is a square.
/// Exactly one is, since `x2`'s is `t^3` timees `x1`'s, 11 is no square and the
/// curve has no point with `y = 0`, so a root for `x2` shows that `x1` has none.
#[inline(never)]
pub(crate) fn map(uniform: &[[u8; 32]; 2], [x, y]: &[[u8; 48]; 2], second: bool) -> Option<Point> {
    let u = Fp::from_uniform(uniform);
    let t = u.mul(&u).times_11();
    let d = t.mul(&t).add(&t);
    // Three values of u that no round will ever hash to. At u = 0 any x would pass.
    if d.is_zero() {
        return None;
    }
    //Of the two roots, y is the one with the parity of u.
    if (y[47] & 1) != u.parity() {
        return None;
    }
    let (x, y) = (Fp::from_bytes(x)?, Fp::from_bytes(y)?);
    let mut right = d.add(&ONE).mul(&MINUS_ISO_B);
    if second {
        right = right.mul(&t);
    }
    let is_candidate = d.mul(&ISO_A).mul(&x) == right;
    let on_curve = x.mul(&x).add(&ISO_A).mul(&x).add(&ISO_B) == y.mul(&y);
    (is_candidate && on_curve).then_some((x, y))
}


/// The sum of two pointts, given the slope between them.
pub(crate) fn add(a: &Point, b: &Point, slope: &[u8; 48]) -> Option<Point> {
    let slope = Fp::from_bytes(slope)?;
    let run = b.0.sub(&a.0);
    if run.is_zero() || slope.mul(&run) != b.1.sub(&a.1) {
        return None;
    }
    let x = slope.mul(&slope).sub(&a.0).sub(&b.0);
    let y = slope.mul(&a.0.sub(&x)).sub(&a.1);
    Some((x, y))
}



/// Whether the 11-isogeny takes `point` to `image`.
#[inline(never)]
fn is_image((x, y): &Point, image: &G1) -> bool {
    let (image_x, image_y) = image.split_at(48);
    let number = |bytes: &[u8]| Fp::from_bytes(bytes.try_into().ok()?);
    let (Some(image_x), Some(image_y)) = (number(image_x), number(image_y)) else {
        return false;
    };
    let (x_den, y_den) = (horner(&X_DEN, x), horner(&Y_DEN, x));
    !x_den.is_zero()
        && !y_den.is_zero()
        && image_x.mul(&x_den) == horner(&X_NUM, x)
        && image_y.mul(&y_den) == horner(&Y_NUM, x).mul(y)
}


/// The polynomial with `coefficients`, from the constant up, at `x`.
pub(crate) fn horner<const N: usize>(coefficients: &[Fp; N], x: &Fp) -> Fp {
    let mut sum = coefficients[N - 1];
    for coefficient in coefficients[..N - 1].iter().rev() {
        // The denominators start with 1: no product for that one.
        sum = if sum == ONE { *x } else { sum.mul(x) };
        sum = sum.add(coefficient);
    }
    sum
}


/// `COFACTOR * point`, by double-and-add.
#[inline(never)]
fn clear_cofactor(point: &G1) -> Option<G1> {
    let mut sum = *point;
    for bit in (0..63).rev() {
        sum = bls::add(&sum, &sum)?;
        if COFACTOR >> bit & 1 != 0 {
            sum = bls::add(&sum, point)?;
        }
    }
    Some(sum)
}
