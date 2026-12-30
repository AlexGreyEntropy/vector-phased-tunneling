extern crate std;


use std::{println, vec::Vec};


use crate::{
    bls::G1,
    constants::ONE,
    field::Fp,
    hash::{self, Point},
    round_at, Hints, Proof, GENESIS, PERIOD,
};



fn unhex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}



/// Real rounds of quicknet, from drand's API.
fn proofs() -> Vec<Proof> {
    include_str!("../fixtures/beacons.txt")
        .lines()
        .map(|line| {
            let (round, signature) = line.split_once(' ').unwrap();
            Proof::new(round.parse().unwrap(), &unhex(signature))
        })
        .collect()
}



/// What `hash::to_g1` makes of `hints`.
fn hash_of(round: [u8; 8], hints: &Hints) -> Option<G1> {
    hash::to_g1(round, hints)
}


fn points(hints: &Hints) -> [Point; 2] {
    let number = |bytes| Fp::from_bytes(bytes).unwrap();
    hints.points.each_ref().map(|[x, y]| (number(x), number(y)))
}



#[test]
fn real_rounds_verify() {
    for proof in proofs() {
        assert!(proof.verify(), "round {}", proof.round());
        assert_eq!(Proof::from_bytes(proof.as_bytes()), Some(&proof));
    }
    assert!(Proof::from_bytes(&[0; Proof::LEN - 1]).is_none());
    assert!(Proof::from_bytes(&[0; Proof::LEN + 1]).is_none());
}



/// the `randomness` that drand's API gave with round 34,958,313.
#[test]
fn the_randomness_is_drands() {
    let proof = proofs()[6];
    assert_eq!(proof.round(), 34_958_313);
    let drands = "327c430f04ec9819847f2d0469ef78ae13b0fc40e844093f365f9634525b3b5a";
    assert_eq!(proof.randomness(), unhex(drands));
}



/// the hash is blst's, which Solana's validators run, for the first rounds and for
/// a spread of them up to 2^63.
#[test]
fn the_hash_is_blsts() {
    let dst = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";
    for round in (1..=500).chain((0..500).map(|i| (1u64 << 63) / (3 * i + 1))) {
        let message = solana_nostd_sha256::hashv(&[&round.to_be_bytes()]);
        let mut point = blst::blst_p1::default();
        let mut expected = [0; 96];
        // SAFETY: Each pointer is to as many bytes as the length after it, or to
        // one point, and there is no augmentation.
        unsafe {
            blst::blst_hash_to_g1(
                &mut point,
                message.as_ptr(),
                message.len(),
                dst.as_ptr(),
                dst.len(),
                core::ptr::null(),
                0,
            );
            blst::blst_p1_serialize(expected.as_mut_ptr(), &point);
        }
        let hash = hash_of(round.to_be_bytes(), &Proof::new(round, &[0; 48]).hints);
        assert_eq!(hash, Some(expected), "round {round}");
    }
}


/// And that of a third implementation, in Python, for 400 rounds.
#[test]
fn the_hash_is_the_references() {
    for line in include_str!("../fixtures/hashes.txt").lines() {
        let (round, point) = line.split_once(' ').unwrap();
        let round: u64 = round.parse().unwrap();
        let hash = hash_of(round.to_be_bytes(), &Proof::new(round, &[0; 48]).hints);
        assert_eq!(hash, Some(unhex(point)), "round {round}");
    }
}


#[test]
fn a_beacon_is_for_its_own_round() {
    let all = proofs();
    for a in &all {
        for b in all.iter().filter(|b| b.round != a.round) {
            //Another round's signature, with the right hints for this one.
            assert!(!Proof {
                signature: b.signature,
                ..*a
            }
            .verify());
            // Another round's signature and hash: what pasess where the caller
            // supplies the hash.
            assert!(!Proof {
                round: a.round,
                ..*b
            }
            .verify());
            // and with that hash itself, which is in the subgroup, as the image.
            let image = hash_of(b.round, &b.hints).unwrap();
            let hints = Hints { image, ..b.hints };
            assert!(!Proof {
                round: a.round,
                hints,
                ..*b
            }
            .verify());
        }
    }
}


/// Every bit matters: no two encodings of one proof. The hash refuses a hint by
/// itself, before the pairing could.
#[test]
fn every_flipped_bit_is_refused() {
    let good = proofs()[6];
    for bit in 0..8 * Proof::LEN {
        let mut bytes = *good.as_bytes();
        bytes[bit / 8] ^= 1 << (bit % 8);
        let bad = Proof::from_bytes(&bytes).unwrap();
        let in_signature = (64..448).contains(&bit);
        let passes = match in_signature {
            true => bad.verify(),
            false => hash_of(bad.round, &bad.hints).is_some(),
        };
        assert!(!passes, "bit {bit}");
    }
}



/// Wrong answers that fit each other, as a caller would make them: each is refused
/// by the one check it breaks.
#[test]
fn every_hint_has_one_value() {
    const P: &str = "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";
    const CUBE_ROOT: &str = "00000000000000005f19672fdf76ce51ba69c6076a0f77eaddb3a93be6f89688de17d813620a00022e01fffffffefffe";
    let p: [u8; 48] = unhex(P);
    let plus_p = |number: &[u8; 48]| -> [u8; 48] {
        let (mut sum, mut carry) = ([0; 48], 0);
        for i in (0..48).rev() {
            let digit = u16::from(p[i]) + u16::from(number[i]) + carry;
            (sum[i], carry) = (digit as u8, digit >> 8);
        }
        sum
    };
    let all = proofs();
    for (n, proof) in all.iter().enumerate() {
        let (round, hints) = (proof.round, &proof.hints);
        let another = &all[(n + 1) % all.len()].hints;
        let refused = |hints: Hints| assert_eq!(hash_of(round, &hints), None);
        let (ours, theirs) = (points(hints), points(another));
        assert_eq!(Hints::of(hints.second, &ours), *hints);
        assert!(hash_of(round, hints).is_some());
        for i in 0..2 {
            // the other root, with the slope and the image it makes.
            let mut other = ours;
            other[i].1 = other[i].1.negate();
            refused(Hints::of(hints.second, &other));
            // Another point of the curve, with its own.
            for second in 0..4 {
                let mut other = ours;
                other[i] = theirs[i];
                refused(Hints::of(second, &other));
            }
            // The same x off the curve, with the same parity.
            let mut other = ours;
            other[i].1 = other[i].1.add(&ONE).add(&ONE);
            refused(Hints::of(hints.second, &other));
            //The other candidate.
            refused(Hints::of(hints.second ^ 1 << i, &ours));
            // the same number plus p...
            for j in 0..2 {
                let mut other = *hints;
                other.points[i][j] = plus_p(&hints.points[i][j]);
                refused(other);
            }
        }
        //the slope to the second point's negative, which makes their difference.
        let [a, b] = ours;
        let difference = Hints::of(hints.second, &[a, (b.0, b.1.negate())]);
        refused(Hints {
            points: hints.points,
            ..difference
        });
        refused(Hints {
            slope: plus_p(&hints.slope),
            ..*hints
        });
        // On the curve too: the image's negative, its x times a cube root of 1, and
        //another round's..
        let half = |at: usize| -> [u8; 48] { hints.image[at..at + 48].try_into().unwrap() };
        let image = |x: [u8; 48], y: [u8; 48]| -> G1 {
            core::array::from_fn(|i| if i < 48 { x[i] } else { y[i - 48] })
        };
        let (x, y) = (
            Fp::from_bytes(&half(0)).unwrap(),
            Fp::from_bytes(&half(48)).unwrap(),
        );
        let turned = x.mul(&Fp::from_bytes(&unhex(CUBE_ROOT)).unwrap());
        for image in [
            image(half(0), y.negate().to_bytes()),
            image(turned.to_bytes(), half(48)),
            another.image,
            image(plus_p(&half(0)), half(48)),
            image(half(0), plus_p(&half(48))),
        ] {
            refused(Hints { image, ..*hints });
        }
        // the signature's negative, and infinity.
        let mut other = *proof;
        other.signature[0] ^= 0x20;
        assert!(!other.verify());
        other.signature = [0; 48];
        other.signature[0] = 0xc0;
        assert!(!other.verify());
    }
}


/// the formula divides by zero at three values of u, where RFC 9380 has another. No
/// ronud will ever hash there, and none passes: at u = 0 any x would.
#[test]
fn the_exceptional_values_are_refused() {
    let [(x, y), _] = points(&proofs()[0].hints);
    let y = if y.parity() == 0 { y } else { y.negate() };
    for second in [false, true] {
        let point = [x.to_bytes(), y.to_bytes()];
        assert!(hash::map(&[[0; 32]; 2], &point, second).is_none());
    }
}


/// the attack that the curve check in `hash::map` stops. The x of both points are
///the round's. If their y could be anything, a caller could choose two whose sum
/// is the hash of an old round, and pass its signature under a later number.
#[test]
fn an_old_signature_cannot_be_renumbered() {
    let old = proofs()[2];
    let sum = hash::add(
        &points(&old.hints)[0],
        &points(&old.hints)[1],
        &old.hints.slope,
    );
    let (x, y) = sum.unwrap();
    let mut forged = 0;
    for round in 40_000_000.. {
        let honest = Proof::new(round, &old.signature);
        let ours = points(&honest.hints);
        // the line through the old sum's negative that meets both x.
        let Some(slope) = ours[0].0.add(&ours[1].0).add(&x).root() else {
            continue;
        };
        for slope in [slope, slope.negate()] {
            let points = ours.map(|(at, _)| (at, slope.mul(&at.sub(&x)).sub(&y)));
            let hints = Hints::of(honest.hints.second, &points);
            // the parity of each y is checked by itself.
            let parity = |hints: &Hints| hints.points.map(|[_, y]| y[47] & 1);
            if parity(&hints) != parity(&honest.hints) {
                continue;
            }
            assert_eq!(hints.image, old.hints.image);
            assert!(!Proof { hints, ..honest }.verify());
            forged += 1;
        }
        if forged >= 3 {
            break;
        }
    }
    println!("{forged} forgeries refused");
}


#[test]
fn the_clock_at_its_edges() {
    for (time, round) in [
        (GENESIS - 1, 0),
        (GENESIS, 1),
        (GENESIS + 2, 1),
        (GENESIS + 3, 2),
        (0, 0),
        (i64::MIN, 0),
        (i64::MAX, (i64::MAX - GENESIS) as u64 / PERIOD + 1),
        // The second that a real round was due.
        (1_797_678_303, 34_958_313),
    ] {
        assert_eq!(round_at(time), round, "{time}");
    }
}
