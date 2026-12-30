//! Making a proof: the slow half, off chain.



use crate::{
    constants::{ISO_A, ISO_B, MINUS_ISO_B, ONE, P, X_DEN, X_NUM, Y_DEN, Y_NUM},
    field::{Fp, BITS, MASK},
    hash::{add, expand, horner, Point},
    Hints, Proof,
};



impl Proof {
    /// The proof of a round, from its signature as drand's API gives it. It takes
    ///any signature: [`verify`](Self::verify) says whether it is quicknet's.
    pub fn new(round: u64, signature: &[u8; 48]) -> Self {
        Self {
            round: round.to_be_bytes(),
            signature: *signature,
            hints: Hints::new(round),
        }
    }
}


impl Hints {
    /// The hints of a round.
    fn new(round: u64) -> Self {
        let mut second = 0;
        let uniform = expand(round.to_be_bytes());
        let points = core::array::from_fn(|i| {
            let u = Fp::from_uniform(&uniform[i]);
            let t = u.mul(&u).times_11();
            let d = t.mul(&t).add(&t);
            let root = |x: &Fp| x.mul(x).add(&ISO_A).mul(x).add(&ISO_B).root();
            let mut x = (d.inverse().add(&ONE))
                .mul(&MINUS_ISO_B)
                .mul(&ISO_A.inverse());
            let y = root(&x).unwrap_or_else(|| {
                second |= 1 << i;
                x = x.mul(&t);
                root(&x).expect("one of the two candidates is on the curve")
            });
            let same_parity = y.parity() == u.parity();
            (x, if same_parity { y } else { y.negate() })
        });
        Self::of(second, &points)
    }

    /// The hints that follow from the two points.
    pub(crate) fn of(second: u8, points: &[Point; 2]) -> Self {
        let [a, b] = points;
        let slope = b.1.sub(&a.1).mul(&b.0.sub(&a.0).inverse()).to_bytes();
        let (x, y) = add(a, b, &slope).expect("the slope is theirs");
        let image_x = horner(&X_NUM, &x).mul(&horner(&X_DEN, &x).inverse());
        let image_y = horner(&Y_NUM, &x)
            .mul(&horner(&Y_DEN, &x).inverse())
            .mul(&y);
        let mut image = [0; 96];
        image[..48].copy_from_slice(&image_x.to_bytes());
        image[48..].copy_from_slice(&image_y.to_bytes());
        Self {
            second,
            points: points.map(|(x, y)| [x.to_bytes(), y.to_bytes()]),
            slope,
            image,
        }
    }
}


impl Fp {
    /// 48 bytes, big-endian.
    pub(crate) fn to_bytes(self) -> [u8; 48] {
        let limbs = self.out_of_montgomery();
        core::array::from_fn(|i| {
            let bit = 8 * (47 - i);
            let (limb, shift) = (bit / BITS as usize, bit % BITS as usize);
            let next = limbs.get(limb + 1).map_or(0, |next| u64::from(*next));
            ((u64::from(limbs[limb]) | next << BITS) >> shift) as u8
        })
    }

    /// `self ^ ((p + add) >> shift)`.
    fn pow_p(&self, add: i64, shift: u32) -> Self {
        let mut exponent = P;
        let mut carry = add;
        for limb in &mut exponent {
            carry += i64::from(*limb);
            *limb = carry as u32 & MASK;
            carry >>= BITS;
        }
        (shift..384).rev().fold(ONE, |power, i| {
            let square = power.mul(&power);
            match exponent[(i / BITS) as usize] >> (i % BITS) & 1 {
                0 => square,
                _ => square.mul(self),
            }
        })
    }

    /// 1 / self. 0 for 0.
    pub(crate) fn inverse(&self) -> Self {
        self.pow_p(-2, 0)
    }

    /// a square root, if there is one: p is 3 mod 4.
    pub(crate) fn root(&self) -> Option<Self> {
        let root = self.pow_p(1, 2);
        (root.mul(&root) == *self).then_some(root)
    }

    pub(crate) fn negate(&self) -> Self {
        Self::ZERO.sub(self)
    }
}
