// This module contains a safe wrapper around the blst library.

use super::{G1Point, G2Point, PairingPair};
use crate::precompiles::{
    PrecompileHalt,
    bls12_381::{G1PointScalar, G2PointScalar},
    bls12_381_const::{FP_LENGTH, G1_LENGTH, G2_LENGTH, SCALAR_LENGTH, SCALAR_LENGTH_BITS},
};
use alloc::vec::Vec;
use alloy_primitives::aliases::U384;
use blst::{
    MultiPoint, blst_bendian_from_fp, blst_final_exp, blst_fp, blst_fp_add, blst_fp_cneg,
    blst_fp_from_bendian, blst_fp_from_uint64, blst_fp_mul, blst_fp_mul_by_3, blst_fp_sqr,
    blst_fp_sub, blst_fp2, blst_fp2_add, blst_fp2_mul, blst_fp2_mul_by_3, blst_fp2_sqr,
    blst_fp2_sub, blst_fp12, blst_fp12_is_one, blst_fp12_one, blst_map_to_g1, blst_map_to_g2,
    blst_miller_loop_n, blst_p1, blst_p1_affine, blst_p1_affine_in_g1, blst_p1_affine_on_curve,
    blst_p1_from_affine, blst_p1_mult, blst_p2, blst_p2_affine, blst_p2_affine_in_g2,
    blst_p2_affine_on_curve, blst_p2_from_affine, blst_p2_mult, blst_scalar,
    blst_scalar_from_be_bytes, blst_scalar_from_bendian, blst_uint64_from_fp,
};

// Big-endian non-Montgomery form.
const MODULUS_REPR: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

// Big-endian subgroup order `r`.
const SCALAR_MODULUS_REPR: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// The base field modulus.
const MODULUS: U384 = U384::from_be_bytes(MODULUS_REPR);

/// One in Fp2, as blst stores it. Its first component is one in Fp.
#[inline]
fn fp2_one() -> blst_fp2 {
    // SAFETY: `blst_fp12_one` returns a pointer to a static valid value.
    unsafe { (*blst_fp12_one()).fp6[0].fp2[0] }
}

/// Returns `1 / a`, or zero if `a` is zero, as blst's own inversion does.
///
/// blst inverts in constant time, which precompiles do not need since their inputs are public.
/// Lehmer's extended GCD from ruint is faster for this modulus.
#[inline]
fn fp_inverse_vartime(a: &blst_fp) -> blst_fp {
    let mut limbs = [0u64; 6];
    // SAFETY: `limbs` holds the 6 limbs of a field element, and `a` is a blst value.
    unsafe { blst_uint64_from_fp(limbs.as_mut_ptr(), a) };
    let Some(inverse) = U384::from_limbs(limbs).inv_mod(MODULUS) else {
        return blst_fp::default();
    };
    let mut out = blst_fp::default();
    // SAFETY: `inverse` has 6 limbs and is below the modulus, and `out` is a blst value.
    unsafe { blst_fp_from_uint64(&mut out, inverse.as_limbs().as_ptr()) };
    out
}

/// Returns `1 / a` in Fp2, or zero if `a` is zero, as `(a0 - a1 u) / (a0^2 + a1^2)` with one
/// variable-time Fp inversion.
#[inline]
fn fp2_inverse_vartime(a: &blst_fp2) -> blst_fp2 {
    let [a0, a1] = &a.fp;
    let mut out = blst_fp2::default();
    // SAFETY: all inputs are valid blst values.
    unsafe {
        let mut t0 = blst_fp::default();
        let mut t1 = blst_fp::default();
        blst_fp_sqr(&mut t0, a0);
        blst_fp_sqr(&mut t1, a1);
        let mut norm = blst_fp::default();
        blst_fp_add(&mut norm, &t0, &t1);
        let norm_inverse = fp_inverse_vartime(&norm);
        blst_fp_mul(&mut out.fp[0], a0, &norm_inverse);
        blst_fp_mul(&mut t1, a1, &norm_inverse);
        blst_fp_cneg(&mut out.fp[1], &t1, true);
    }
    out
}

/// Converts a Jacobian point `(X, Y, Z)` to affine `(X / Z^2, Y / Z^3)` like
/// `blst_p1_to_affine`, which maps infinity to `(0, 0)`, but with a variable-time inversion.
///
/// A point with `Z = 1` is already affine and is copied, as blst does. This is the result of
/// adding infinity, and inverting one would make that case about 20% slower than blst.
#[inline]
fn p1_to_affine(p: &blst_p1) -> blst_p1_affine {
    if p.z == fp2_one().fp[0] {
        return blst_p1_affine { x: p.x, y: p.y };
    }
    let z_inverse = fp_inverse_vartime(&p.z);
    let mut p_affine = blst_p1_affine::default();
    // SAFETY: all inputs are valid blst values.
    unsafe {
        let mut zz = blst_fp::default();
        blst_fp_sqr(&mut zz, &z_inverse);
        blst_fp_mul(&mut p_affine.x, &p.x, &zz);
        let mut zzz = blst_fp::default();
        blst_fp_mul(&mut zzz, &zz, &z_inverse);
        blst_fp_mul(&mut p_affine.y, &p.y, &zzz);
    }
    p_affine
}

#[inline]
fn p1_from_affine(p_affine: &blst_p1_affine) -> blst_p1 {
    let mut p = blst_p1::default();
    // SAFETY: both inputs are valid blst types
    unsafe { blst_p1_from_affine(&mut p, p_affine) };
    p
}

/// Converts a Jacobian point to affine like `blst_p2_to_affine`, which maps infinity to
/// `(0, 0)`, but with a variable-time inversion.
#[inline]
fn p2_to_affine(p: &blst_p2) -> blst_p2_affine {
    if p.z == fp2_one() {
        return blst_p2_affine { x: p.x, y: p.y };
    }
    let z_inverse = fp2_inverse_vartime(&p.z);
    let mut p_affine = blst_p2_affine::default();
    // SAFETY: all inputs are valid blst values.
    unsafe {
        let mut zz = blst_fp2::default();
        blst_fp2_sqr(&mut zz, &z_inverse);
        blst_fp2_mul(&mut p_affine.x, &p.x, &zz);
        let mut zzz = blst_fp2::default();
        blst_fp2_mul(&mut zzz, &zz, &z_inverse);
        blst_fp2_mul(&mut p_affine.y, &p.y, &zzz);
    }
    p_affine
}

#[inline]
fn p2_from_affine(p_affine: &blst_p2_affine) -> blst_p2 {
    let mut p = blst_p2::default();
    // SAFETY: both inputs are valid blst types
    unsafe { blst_p2_from_affine(&mut p, p_affine) };
    p
}

/// Adds two G1 points in affine form, returning the result in affine form.
///
/// Uses the affine chord-and-tangent formulas directly, which needs one field inversion and no
/// conversion through Jacobian coordinates. `a` and `b` can be the same point. The point at
/// infinity is `(0, 0)`, as in blst.
#[inline]
fn p1_add_affine(a: &blst_p1_affine, b: &blst_p1_affine) -> blst_p1_affine {
    let zero = blst_fp::default();
    if a.x == zero && a.y == zero {
        return *b;
    }
    if b.x == zero && b.y == zero {
        return *a;
    }
    let mut num = blst_fp::default();
    let mut den = blst_fp::default();
    // SAFETY: all inputs are valid blst values.
    unsafe {
        if a.x == b.x {
            // `b` is `a` or `-a`. The curve has odd order, so no point has `y = 0`.
            if a.y != b.y {
                return blst_p1_affine::default();
            }
            // Tangent: `3 x^2 / 2 y`.
            blst_fp_sqr(&mut num, &a.x);
            blst_fp_mul_by_3(&mut num, &num);
            blst_fp_add(&mut den, &a.y, &a.y);
        } else {
            // Chord: `(y2 - y1) / (x2 - x1)`.
            blst_fp_sub(&mut num, &b.y, &a.y);
            blst_fp_sub(&mut den, &b.x, &a.x);
        }
        let mut lambda = fp_inverse_vartime(&den);
        blst_fp_mul(&mut lambda, &lambda, &num);

        let mut out = blst_p1_affine::default();
        blst_fp_sqr(&mut out.x, &lambda);
        blst_fp_sub(&mut out.x, &out.x, &a.x);
        blst_fp_sub(&mut out.x, &out.x, &b.x);
        blst_fp_sub(&mut out.y, &a.x, &out.x);
        blst_fp_mul(&mut out.y, &out.y, &lambda);
        blst_fp_sub(&mut out.y, &out.y, &a.y);
        out
    }
}

/// Adds two G2 points in affine form, returning the result in affine form.
///
/// See [`p1_add_affine`].
#[inline]
fn p2_add_affine(a: &blst_p2_affine, b: &blst_p2_affine) -> blst_p2_affine {
    let zero = blst_fp2::default();
    if a.x == zero && a.y == zero {
        return *b;
    }
    if b.x == zero && b.y == zero {
        return *a;
    }
    let mut num = blst_fp2::default();
    let mut den = blst_fp2::default();
    // SAFETY: all inputs are valid blst values.
    unsafe {
        if a.x == b.x {
            // `b` is `a` or `-a`. The twist has odd order, so no point has `y = 0`.
            if a.y != b.y {
                return blst_p2_affine::default();
            }
            blst_fp2_sqr(&mut num, &a.x);
            blst_fp2_mul_by_3(&mut num, &num);
            blst_fp2_add(&mut den, &a.y, &a.y);
        } else {
            blst_fp2_sub(&mut num, &b.y, &a.y);
            blst_fp2_sub(&mut den, &b.x, &a.x);
        }
        let mut lambda = fp2_inverse_vartime(&den);
        blst_fp2_mul(&mut lambda, &lambda, &num);

        let mut out = blst_p2_affine::default();
        blst_fp2_sqr(&mut out.x, &lambda);
        blst_fp2_sub(&mut out.x, &out.x, &a.x);
        blst_fp2_sub(&mut out.x, &out.x, &b.x);
        blst_fp2_sub(&mut out.y, &a.x, &out.x);
        blst_fp2_mul(&mut out.y, &out.y, &lambda);
        blst_fp2_sub(&mut out.y, &out.y, &a.y);
        out
    }
}

/// Performs a G1 scalar multiplication
///
/// Takes a G1 point in affine form and a scalar, and returns the result
/// of the scalar multiplication in affine form
///
/// Note: The scalar is expected to be in Big Endian format.
#[inline]
fn p1_scalar_mul(p: &blst_p1_affine, scalar: &blst_scalar) -> blst_p1_affine {
    // Convert point to Jacobian coordinates
    let p_jacobian = p1_from_affine(p);

    let mut result = blst_p1::default();

    // SAFETY: all inputs are valid blst types
    unsafe { blst_p1_mult(&mut result, &p_jacobian, scalar.b.as_ptr(), scalar.b.len() * 8) };

    // Convert result back to affine coordinates
    p1_to_affine(&result)
}

/// Performs a G2 scalar multiplication
///
/// Takes a G2 point in affine form and a scalar, and returns the result
/// of the scalar multiplication in affine form
///
/// Note: The scalar is expected to be in Big Endian format.
#[inline]
fn p2_scalar_mul(p: &blst_p2_affine, scalar: &blst_scalar) -> blst_p2_affine {
    // Convert point to Jacobian coordinates
    let p_jacobian = p2_from_affine(p);

    let mut result = blst_p2::default();
    // SAFETY: all inputs are valid blst types
    unsafe { blst_p2_mult(&mut result, &p_jacobian, scalar.b.as_ptr(), scalar.b.len() * 8) };

    // Convert result back to affine coordinates
    p2_to_affine(&result)
}

/// Performs multi-scalar multiplication (MSM) for G1 points
///
/// Takes a vector of G1 points and corresponding scalars, and returns their weighted sum
///
/// Note: This method assumes that `g1_points` does not contain any points at infinity.
#[inline]
fn p1_msm(g1_points: Vec<blst_p1_affine>, scalars: Vec<blst_scalar>) -> blst_p1_affine {
    assert_eq!(
        g1_points.len(),
        scalars.len(),
        "number of scalars should equal the number of g1 points"
    );

    // When no inputs are given, we return the point at infinity.
    // This case can only trigger, if the initial MSM pairs
    // all had, either a scalar reduced to zero or the point at infinity.
    //
    // The precompile will return an error, if the initial input
    // was empty, in accordance with EIP-2537.
    if g1_points.is_empty() {
        return blst_p1_affine::default();
    }

    // When there is only a single point, we use a simpler scalar multiplication
    // procedure
    if g1_points.len() == 1 {
        return p1_scalar_mul(&g1_points[0], &scalars[0]);
    }

    // SAFETY: blst_scalar is repr(C) with a single `b: [u8; 32]` field.
    let scalars_bytes =
        unsafe { core::slice::from_raw_parts(scalars.as_ptr() as *const u8, scalars.len() * 32) };
    // Perform multi-scalar multiplication
    let multiexp = g1_points.mult(scalars_bytes, SCALAR_LENGTH_BITS);

    // Convert result back to affine coordinates
    p1_to_affine(&multiexp)
}

/// Performs multi-scalar multiplication (MSM) for G2 points
///
/// Takes a vector of G2 points and corresponding scalars, and returns their weighted sum
///
/// Note: Scalars are expected to be in Big Endian format.
/// This method assumes that `g2_points` does not contain any points at infinity.
#[inline]
fn p2_msm(g2_points: Vec<blst_p2_affine>, scalars: Vec<blst_scalar>) -> blst_p2_affine {
    assert_eq!(
        g2_points.len(),
        scalars.len(),
        "number of scalars should equal the number of g2 points"
    );

    // When no inputs are given, we return the point at infinity.
    // This case can only trigger, if the initial MSM pairs
    // all had, either a scalar reduced to zero or the point at infinity.
    //
    // The precompile will return an error, if the initial input
    // was empty, in accordance with EIP-2537.
    if g2_points.is_empty() {
        return blst_p2_affine::default();
    }

    // When there is only a single point, we use a simpler scalar multiplication
    // procedure
    if g2_points.len() == 1 {
        return p2_scalar_mul(&g2_points[0], &scalars[0]);
    }

    // SAFETY: blst_scalar is repr(C) with a single `b: [u8; 32]` field.
    let scalars_bytes =
        unsafe { core::slice::from_raw_parts(scalars.as_ptr() as *const u8, scalars.len() * 32) };

    // Perform multi-scalar multiplication
    let multiexp = g2_points.mult(scalars_bytes, SCALAR_LENGTH_BITS);

    // Convert result back to affine coordinates
    p2_to_affine(&multiexp)
}

/// Maps a field element to a G1 point
///
/// Takes a field element (blst_fp) and returns the corresponding G1 point in affine form
#[inline]
fn map_fp_to_g1(fp: &blst_fp) -> blst_p1_affine {
    // Create a new G1 point in Jacobian coordinates
    let mut p = blst_p1::default();

    // Map the field element to a point on the curve
    // SAFETY: `p` and `fp` are blst values
    // Third argument is unused if null
    unsafe { blst_map_to_g1(&mut p, fp, core::ptr::null()) };

    // Convert to affine coordinates
    p1_to_affine(&p)
}

/// Maps a field element to a G2 point
///
/// Takes a field element (blst_fp2) and returns the corresponding G2 point in affine form
#[inline]
fn map_fp2_to_g2(fp2: &blst_fp2) -> blst_p2_affine {
    // Create a new G2 point in Jacobian coordinates
    let mut p = blst_p2::default();

    // Map the field element to a point on the curve
    // SAFETY: `p` and `fp2` are blst values
    // Third argument is unused if null
    unsafe { blst_map_to_g2(&mut p, fp2, core::ptr::null()) };

    // Convert to affine coordinates
    p2_to_affine(&p)
}

/// final_exp computes the final exponentiation on an fp12 element
#[inline]
fn final_exp(f: &blst_fp12) -> blst_fp12 {
    let mut result = blst_fp12::default();

    // SAFETY: All arguments are valid blst types
    unsafe { blst_final_exp(&mut result, f) }

    result
}

/// is_fp12_one checks if an fp12 element equals
/// multiplicative identity element, one
#[inline]
fn is_fp12_one(f: &blst_fp12) -> bool {
    // SAFETY: argument is a valid blst type
    unsafe { blst_fp12_is_one(f) }
}

/// pairing_check performs a pairing check on a list of G1 and G2 point pairs and
/// returns true if the result is equal to the identity element.
///
/// Note: `pairs` must not contain points at infinity. Callers must skip such
/// pairs (their pairing is the identity element): `blst_miller_loop_n`, unlike
/// the per-pair `blst_miller_loop`, does not special-case infinity and would
/// feed the all-zero point representation into the line evaluations.
#[inline]
fn pairing_check(pairs: &[(blst_p1_affine, blst_p2_affine)]) -> bool {
    // When no inputs are given, we return true
    // This case can only trigger, if the initial pairing components
    // all had, either the G1 element as the point at infinity
    // or the G2 element as the point at infinity.
    //
    // The precompile will return an error, if the initial input
    // was empty, in accordance with EIP-2537.
    if pairs.is_empty() {
        return true;
    }
    // Fused multi-miller loop over all pairs, matching the arkworks backend's
    // `multi_pairing`. We use the raw FFI, not blst's `miller_loop_n` wrapper, which
    // threads (undesirable in a precompile, unavailable on no_std).
    let (g1_points, g2_points): (Vec<blst_p1_affine>, Vec<blst_p2_affine>) =
        pairs.iter().copied().unzip();

    // `blst_miller_loop_n` takes null-terminated arrays of pointers to point arrays.
    let qs: [*const blst_p2_affine; 2] = [g2_points.as_ptr(), core::ptr::null()];
    let ps: [*const blst_p1_affine; 2] = [g1_points.as_ptr(), core::ptr::null()];

    let mut acc = blst_fp12::default();
    // SAFETY: `qs`/`ps` are null-terminated arrays over `pairs.len()` valid points.
    unsafe { blst_miller_loop_n(&mut acc, qs.as_ptr(), ps.as_ptr(), pairs.len()) };

    is_fp12_one(&final_exp(&acc))
}

/// Encodes a G1 point in affine format into byte slice.
///
/// Note: The encoded bytes are in Big Endian format.
fn encode_g1_point(input: &blst_p1_affine) -> [u8; G1_LENGTH] {
    let mut out = [0u8; G1_LENGTH];
    fp_to_bytes(&mut out[..FP_LENGTH], &input.x);
    fp_to_bytes(&mut out[FP_LENGTH..], &input.y);
    out
}

/// Encodes a single finite field element into byte slice.
///
/// Note: The encoded bytes are in Big Endian format.
fn fp_to_bytes(out: &mut [u8], input: &blst_fp) {
    if out.len() != FP_LENGTH {
        return;
    }
    // SAFETY: Out length is checked previously, `input` is a blst value.
    unsafe { blst_bendian_from_fp(out.as_mut_ptr(), input) };
}

/// Returns a `blst_p1_affine` from the provided byte slices, which represent the x and y
/// affine coordinates of the point.
///
/// Note: Coordinates are expected to be in Big Endian format.
///
/// - If the x or y coordinate do not represent a canonical field element, an error is returned. See
///   [read_fp] for more information.
/// - If the point is not on the curve, an error is returned.
fn decode_g1_on_curve(
    p0_x: &[u8; FP_LENGTH],
    p0_y: &[u8; FP_LENGTH],
) -> Result<blst_p1_affine, PrecompileHalt> {
    let out = blst_p1_affine { x: read_fp(p0_x)?, y: read_fp(p0_y)? };

    // From EIP-2537:
    //
    // Error cases:
    //
    // * An input is neither a point on the G1 elliptic curve nor the infinity point
    //
    // SAFETY: Out is a blst value.
    if unsafe { !blst_p1_affine_on_curve(&out) } {
        return Err(PrecompileHalt::Bls12381G1NotOnCurve);
    }

    Ok(out)
}

/// Extracts a G1 point in Affine format from the x and y coordinates.
///
/// Note: Coordinates are expected to be in Big Endian format.
/// By default, subgroup checks are performed.
fn read_g1(x: &[u8; FP_LENGTH], y: &[u8; FP_LENGTH]) -> Result<blst_p1_affine, PrecompileHalt> {
    _extract_g1_input(x, y, true)
}
/// Extracts a G1 point in Affine format from the x and y coordinates
/// without performing a subgroup check.
///
/// Note: Coordinates are expected to be in Big Endian format.
/// Skipping subgroup checks can introduce security issues.
/// This method should only be called if:
///     - The EIP specifies that no subgroup check should be performed
///     - One can be certain that the point is in the correct subgroup.
fn read_g1_no_subgroup_check(
    x: &[u8; FP_LENGTH],
    y: &[u8; FP_LENGTH],
) -> Result<blst_p1_affine, PrecompileHalt> {
    _extract_g1_input(x, y, false)
}
/// Extracts a G1 point in Affine format from the x and y coordinates.
///
/// Note: Coordinates are expected to be in Big Endian format.
/// This function will perform a G1 subgroup check if `subgroup_check` is set to `true`.
fn _extract_g1_input(
    x: &[u8; FP_LENGTH],
    y: &[u8; FP_LENGTH],
    subgroup_check: bool,
) -> Result<blst_p1_affine, PrecompileHalt> {
    let out = decode_g1_on_curve(x, y)?;

    if subgroup_check {
        // NB: Subgroup checks
        //
        // Scalar multiplications, MSMs and pairings MUST perform a subgroup check.
        //
        // Implementations SHOULD use the optimized subgroup check method:
        //
        // https://eips.ethereum.org/assets/eip-2537/fast_subgroup_checks
        //
        // On any input that fail the subgroup check, the precompile MUST return an error.
        //
        // As endomorphism acceleration requires input on the correct subgroup, implementers MAY
        // use endomorphism acceleration.
        if unsafe { !blst_p1_affine_in_g1(&out) } {
            return Err(PrecompileHalt::Bls12381G1NotInSubgroup);
        }
    }
    Ok(out)
}

/// Encodes a G2 point in affine format into byte slice.
///
/// Note: The encoded bytes are in Big Endian format.
fn encode_g2_point(input: &blst_p2_affine) -> [u8; G2_LENGTH] {
    let mut out = [0u8; G2_LENGTH];
    fp_to_bytes(&mut out[..FP_LENGTH], &input.x.fp[0]);
    fp_to_bytes(&mut out[FP_LENGTH..2 * FP_LENGTH], &input.x.fp[1]);
    fp_to_bytes(&mut out[2 * FP_LENGTH..3 * FP_LENGTH], &input.y.fp[0]);
    fp_to_bytes(&mut out[3 * FP_LENGTH..4 * FP_LENGTH], &input.y.fp[1]);
    out
}

/// Returns a `blst_p2_affine` from the provided byte slices, which represent the x and y
/// affine coordinates of the point.
///
/// Note: Coordinates are expected to be in Big Endian format.
///
/// - If the x or y coordinate do not represent a canonical field element, an error is returned. See
///   [read_fp2] for more information.
/// - If the point is not on the curve, an error is returned.
fn decode_g2_on_curve(
    x1: &[u8; FP_LENGTH],
    x2: &[u8; FP_LENGTH],
    y1: &[u8; FP_LENGTH],
    y2: &[u8; FP_LENGTH],
) -> Result<blst_p2_affine, PrecompileHalt> {
    let out = blst_p2_affine { x: read_fp2(x1, x2)?, y: read_fp2(y1, y2)? };

    // From EIP-2537:
    //
    // Error cases:
    //
    // * An input is neither a point on the G2 elliptic curve nor the infinity point
    //
    // SAFETY: Out is a blst value.
    if unsafe { !blst_p2_affine_on_curve(&out) } {
        return Err(PrecompileHalt::Bls12381G2NotOnCurve);
    }

    Ok(out)
}

/// Creates a blst_fp2 element from two field elements.
///
/// Field elements are expected to be in Big Endian format.
/// Returns an error if either of the input field elements is not canonical.
fn read_fp2(
    input_1: &[u8; FP_LENGTH],
    input_2: &[u8; FP_LENGTH],
) -> Result<blst_fp2, PrecompileHalt> {
    let fp_1 = read_fp(input_1)?;
    let fp_2 = read_fp(input_2)?;

    let fp2 = blst_fp2 { fp: [fp_1, fp_2] };

    Ok(fp2)
}
/// Extracts a G2 point in Affine format from the x and y coordinates.
///
/// Note: Coordinates are expected to be in Big Endian format.
/// By default, subgroup checks are performed.
fn read_g2(
    a_x_0: &[u8; FP_LENGTH],
    a_x_1: &[u8; FP_LENGTH],
    a_y_0: &[u8; FP_LENGTH],
    a_y_1: &[u8; FP_LENGTH],
) -> Result<blst_p2_affine, PrecompileHalt> {
    _extract_g2_input(a_x_0, a_x_1, a_y_0, a_y_1, true)
}
/// Extracts a G2 point in Affine format from the x and y coordinates
/// without performing a subgroup check.
///
/// Note: Coordinates are expected to be in Big Endian format.
/// Skipping subgroup checks can introduce security issues.
/// This method should only be called if:
///     - The EIP specifies that no subgroup check should be performed
///     - One can be certain that the point is in the correct subgroup.
fn read_g2_no_subgroup_check(
    a_x_0: &[u8; FP_LENGTH],
    a_x_1: &[u8; FP_LENGTH],
    a_y_0: &[u8; FP_LENGTH],
    a_y_1: &[u8; FP_LENGTH],
) -> Result<blst_p2_affine, PrecompileHalt> {
    _extract_g2_input(a_x_0, a_x_1, a_y_0, a_y_1, false)
}
/// Extracts a G2 point in Affine format from the x and y coordinates.
///
/// Note: Coordinates are expected to be in Big Endian format.
/// This function will perform a G2 subgroup check if `subgroup_check` is set to `true`.
fn _extract_g2_input(
    a_x_0: &[u8; FP_LENGTH],
    a_x_1: &[u8; FP_LENGTH],
    a_y_0: &[u8; FP_LENGTH],
    a_y_1: &[u8; FP_LENGTH],
    subgroup_check: bool,
) -> Result<blst_p2_affine, PrecompileHalt> {
    let out = decode_g2_on_curve(a_x_0, a_x_1, a_y_0, a_y_1)?;

    if subgroup_check {
        // NB: Subgroup checks
        //
        // Scalar multiplications, MSMs and pairings MUST perform a subgroup check.
        //
        // Implementations SHOULD use the optimized subgroup check method:
        //
        // https://eips.ethereum.org/assets/eip-2537/fast_subgroup_checks
        //
        // On any input that fail the subgroup check, the precompile MUST return an error.
        //
        // As endomorphism acceleration requires input on the correct subgroup, implementers MAY
        // use endomorphism acceleration.
        if unsafe { !blst_p2_affine_in_g2(&out) } {
            return Err(PrecompileHalt::Bls12381G2NotInSubgroup);
        }
    }
    Ok(out)
}

/// Checks whether or not the input represents a canonical field element
/// returning the field element if successful.
///
/// Note: The field element is expected to be in big endian format.
fn read_fp(input: &[u8; FP_LENGTH]) -> Result<blst_fp, PrecompileHalt> {
    // Performs the check for canonical field elements.
    if !is_valid_be(input) {
        return Err(PrecompileHalt::NonCanonicalFp);
    }
    let mut fp = blst_fp::default();
    // SAFETY: `input` has fixed length, and `fp` is a blst value.
    unsafe {
        blst_fp_from_bendian(&mut fp, input.as_ptr());
    }

    Ok(fp)
}

/// Extracts a scalar from a 32 byte slice representation, decoding the input as a Big Endian
/// unsigned integer reduced modulo the subgroup order `r`. Returns `None` if the reduced scalar is
/// zero. If the input is not exactly 32 bytes long, an error is returned.
///
/// From [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537):
/// * A scalar for the multiplication operation is encoded as 32 bytes by performing BigEndian
///   encoding of the corresponding (unsigned) integer.
///
/// The EIP does not require the integer to be less than `r`. Reducing it is sound because every
/// MSM point passes the subgroup check, so `k * P == (k mod r) * P`. Reduced scalars fit in 255
/// bits and let blst use its GLV/GLS multiplication, which it only uses for scalars below `r`.
fn read_scalar(input: &[u8]) -> Result<Option<blst_scalar>, PrecompileHalt> {
    if input.len() != SCALAR_LENGTH {
        return Err(PrecompileHalt::Bls12381ScalarInputLength);
    }

    let mut out = blst_scalar::default();
    if input < SCALAR_MODULUS_REPR.as_slice() {
        // SAFETY: `input` length is checked previously, out is a blst value.
        unsafe { blst_scalar_from_bendian(&mut out, input.as_ptr()) };
        return Ok((out.b != [0; SCALAR_LENGTH]).then_some(out));
    }

    // SAFETY: `input` length is checked previously, out is a blst value.
    let nonzero = unsafe { blst_scalar_from_be_bytes(&mut out, input.as_ptr(), SCALAR_LENGTH) };

    Ok(nonzero.then_some(out))
}

/// Checks if the input is a valid big-endian representation of a field element.
fn is_valid_be(input: &[u8; 48]) -> bool {
    *input < MODULUS_REPR
}

// Byte-oriented versions of the functions for external API compatibility

/// Performs point addition on two G1 points taking byte coordinates.
#[inline]
pub(crate) fn p1_add_affine_bytes(
    a: G1Point,
    b: G1Point,
) -> Result<[u8; G1_LENGTH], crate::precompiles::PrecompileHalt> {
    let (a_x, a_y) = a;
    let (b_x, b_y) = b;
    // Parse first point
    let p1 = read_g1_no_subgroup_check(&a_x, &a_y)?;

    // Parse second point
    let p2 = read_g1_no_subgroup_check(&b_x, &b_y)?;

    // Perform addition
    let result = p1_add_affine(&p1, &p2);

    // Encode result
    Ok(encode_g1_point(&result))
}

/// Performs point addition on two G2 points taking byte coordinates.
#[inline]
pub(crate) fn p2_add_affine_bytes(
    a: G2Point,
    b: G2Point,
) -> Result<[u8; G2_LENGTH], crate::precompiles::PrecompileHalt> {
    let (a_x_0, a_x_1, a_y_0, a_y_1) = a;
    let (b_x_0, b_x_1, b_y_0, b_y_1) = b;
    // Parse first point
    let p1 = read_g2_no_subgroup_check(&a_x_0, &a_x_1, &a_y_0, &a_y_1)?;

    // Parse second point
    let p2 = read_g2_no_subgroup_check(&b_x_0, &b_x_1, &b_y_0, &b_y_1)?;

    // Perform addition
    let result = p2_add_affine(&p1, &p2);

    // Encode result
    Ok(encode_g2_point(&result))
}

/// Maps a field element to a G1 point from bytes
#[inline]
pub(crate) fn map_fp_to_g1_bytes(
    fp_bytes: &[u8; FP_LENGTH],
) -> Result<[u8; G1_LENGTH], crate::precompiles::PrecompileHalt> {
    let fp = read_fp(fp_bytes)?;
    let result = map_fp_to_g1(&fp);
    Ok(encode_g1_point(&result))
}

/// Maps field elements to a G2 point from bytes
#[inline]
pub(crate) fn map_fp2_to_g2_bytes(
    fp2_x: &[u8; FP_LENGTH],
    fp2_y: &[u8; FP_LENGTH],
) -> Result<[u8; G2_LENGTH], crate::precompiles::PrecompileHalt> {
    let fp2 = read_fp2(fp2_x, fp2_y)?;
    let result = map_fp2_to_g2(&fp2);
    Ok(encode_g2_point(&result))
}

/// Performs multi-scalar multiplication (MSM) for G1 points taking byte inputs.
#[inline]
pub(crate) fn p1_msm_bytes(
    point_scalar_pairs: impl Iterator<Item = Result<G1PointScalar, crate::precompiles::PrecompileHalt>>,
) -> Result<[u8; G1_LENGTH], crate::precompiles::PrecompileHalt> {
    let (lower, _) = point_scalar_pairs.size_hint();
    let mut g1_points = Vec::with_capacity(lower);
    let mut scalars = Vec::with_capacity(lower);

    // Parse all points and scalars
    for pair_result in point_scalar_pairs {
        let ((x, y), scalar_bytes) = pair_result?;

        // NB: MSM requires subgroup check
        let point = read_g1(&x, &y)?;

        // Skip scalars that reduce to zero, after validating the point
        let Some(scalar) = read_scalar(&scalar_bytes)? else {
            continue;
        };
        g1_points.push(point);
        scalars.push(scalar);
    }

    // Return point at infinity if no pairs were provided or all scalars reduced to zero
    if g1_points.is_empty() {
        return Ok([0u8; G1_LENGTH]);
    }

    // Perform MSM
    let result = p1_msm(g1_points, scalars);

    // Encode result
    Ok(encode_g1_point(&result))
}

/// Performs multi-scalar multiplication (MSM) for G2 points taking byte inputs.
#[inline]
pub(crate) fn p2_msm_bytes(
    point_scalar_pairs: impl Iterator<Item = Result<G2PointScalar, crate::precompiles::PrecompileHalt>>,
) -> Result<[u8; G2_LENGTH], crate::precompiles::PrecompileHalt> {
    let (lower, _) = point_scalar_pairs.size_hint();
    let mut g2_points = Vec::with_capacity(lower);
    let mut scalars = Vec::with_capacity(lower);

    // Parse all points and scalars
    for pair_result in point_scalar_pairs {
        let ((x_0, x_1, y_0, y_1), scalar_bytes) = pair_result?;

        // NB: MSM requires subgroup check
        let point = read_g2(&x_0, &x_1, &y_0, &y_1)?;

        // Skip scalars that reduce to zero, after validating the point
        let Some(scalar) = read_scalar(&scalar_bytes)? else {
            continue;
        };
        g2_points.push(point);
        scalars.push(scalar);
    }

    // Return point at infinity if no pairs were provided or all scalars reduced to zero
    if g2_points.is_empty() {
        return Ok([0u8; G2_LENGTH]);
    }

    // Perform MSM
    let result = p2_msm(g2_points, scalars);

    // Encode result
    Ok(encode_g2_point(&result))
}

/// pairing_check_bytes performs a pairing check on a list of G1 and G2 point pairs taking byte
/// inputs.
#[inline]
pub(crate) fn pairing_check_bytes(
    pairs: &[PairingPair],
) -> Result<bool, crate::precompiles::PrecompileHalt> {
    super::pairing_common::pairing_check_bytes_generic(pairs, read_g1, read_g2, pairing_check)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use blst::{
        blst_fp_inverse, blst_fp_sqrt, blst_fp2_inverse, blst_fp2_sqrt, blst_p1_add_or_double,
        blst_p1_add_or_double_affine, blst_p1_cneg, blst_p1_generator, blst_p1_to_affine,
        blst_p2_add_or_double, blst_p2_add_or_double_affine, blst_p2_cneg, blst_p2_generator,
        blst_p2_to_affine,
    };

    fn fp_from_u64(value: u64) -> blst_fp {
        let mut fp = blst_fp::default();
        unsafe { blst_fp_from_uint64(&mut fp, [value, 0, 0, 0, 0, 0].as_ptr()) };
        fp
    }

    /// Deterministic xorshift64 test inputs.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn scalar(&mut self) -> blst_scalar {
            let mut b = [0u8; 32];
            for chunk in b.chunks_mut(8) {
                chunk.copy_from_slice(&self.next().to_le_bytes());
            }
            blst_scalar { b }
        }

        /// A field element, not quite uniform, which is fine for tests.
        fn fp(&mut self) -> blst_fp {
            let mut limbs = [0u64; 6];
            for limb in &mut limbs {
                *limb = self.next();
            }
            let value = U384::from_limbs(limbs) % MODULUS;
            let mut fp = blst_fp::default();
            unsafe { blst_fp_from_uint64(&mut fp, value.as_limbs().as_ptr()) };
            fp
        }

        /// A point on the G1 curve, usually outside the subgroup.
        fn p1_on_curve(&mut self) -> blst_p1_affine {
            let four = fp_from_u64(4);
            loop {
                let x = self.fp();
                let mut rhs = blst_fp::default();
                let mut y = blst_fp::default();
                unsafe {
                    blst_fp_sqr(&mut rhs, &x);
                    blst_fp_mul(&mut rhs, &rhs, &x);
                    blst_fp_add(&mut rhs, &rhs, &four);
                    if blst_fp_sqrt(&mut y, &rhs) {
                        let p = blst_p1_affine { x, y };
                        assert!(blst_p1_affine_on_curve(&p));
                        return p;
                    }
                }
            }
        }

        /// A point on the G2 twist, usually outside the subgroup.
        fn p2_on_curve(&mut self) -> blst_p2_affine {
            let generator = unsafe { *blst_p2_generator() };
            let mut b = blst_fp2::default();
            unsafe {
                // b = y^2 - x^3 from the generator, i.e. 4 (1 + u).
                let mut t = blst_fp2::default();
                blst_fp2_sqr(&mut b, &generator.y);
                blst_fp2_sqr(&mut t, &generator.x);
                blst_fp2_mul(&mut t, &t, &generator.x);
                blst_fp2_sub(&mut b, &b, &t);
            }
            loop {
                let x = blst_fp2 { fp: [self.fp(), self.fp()] };
                let mut rhs = blst_fp2::default();
                let mut y = blst_fp2::default();
                unsafe {
                    blst_fp2_sqr(&mut rhs, &x);
                    blst_fp2_mul(&mut rhs, &rhs, &x);
                    blst_fp2_add(&mut rhs, &rhs, &b);
                    if blst_fp2_sqrt(&mut y, &rhs) {
                        let p = blst_p2_affine { x, y };
                        assert!(blst_p2_affine_on_curve(&p));
                        return p;
                    }
                }
            }
        }
    }

    fn reference_p1_add(a: &blst_p1_affine, b: &blst_p1_affine) -> blst_p1_affine {
        let mut sum = blst_p1::default();
        let mut out = blst_p1_affine::default();
        unsafe {
            blst_p1_add_or_double_affine(&mut sum, &p1_from_affine(a), b);
            blst_p1_to_affine(&mut out, &sum);
        }
        out
    }

    fn reference_p2_add(a: &blst_p2_affine, b: &blst_p2_affine) -> blst_p2_affine {
        let mut sum = blst_p2::default();
        let mut out = blst_p2_affine::default();
        unsafe {
            blst_p2_add_or_double_affine(&mut sum, &p2_from_affine(a), b);
            blst_p2_to_affine(&mut out, &sum);
        }
        out
    }

    /// Subgroup points, curve points outside the subgroup and infinity.
    fn p1_points(rng: &mut Rng) -> Vec<blst_p1_affine> {
        let generator = unsafe { *blst_p1_generator() };
        let generator = p1_to_affine(&generator);
        // `(0, 2)` is a finite point on the curve, not infinity.
        let zero_x = blst_p1_affine { x: blst_fp::default(), y: fp_from_u64(2) };
        let mut points = vec![generator, blst_p1_affine::default(), zero_x];
        for _ in 0..100 {
            let scalar = rng.scalar();
            points.push(p1_scalar_mul(&generator, &scalar));
            points.push(rng.p1_on_curve());
        }
        points
    }

    fn p2_points(rng: &mut Rng) -> Vec<blst_p2_affine> {
        let generator = unsafe { *blst_p2_generator() };
        let generator = p2_to_affine(&generator);
        let mut points = vec![generator, blst_p2_affine::default()];
        for _ in 0..100 {
            let scalar = rng.scalar();
            points.push(p2_scalar_mul(&generator, &scalar));
            points.push(rng.p2_on_curve());
        }
        points
    }

    #[test]
    fn p1_add_affine_matches_blst() {
        let points = p1_points(&mut Rng(0x9e37_79b9_7f4a_7c15));
        for (i, a) in points.iter().enumerate() {
            let mut negated = p1_from_affine(a);
            unsafe { blst_p1_cneg(&mut negated, true) };
            let negated = p1_to_affine(&negated);
            // Each point with itself, its negation and the next two points.
            for b in [*a, negated].iter().chain(points.iter().skip(i + 1).take(2)) {
                assert_eq!(p1_add_affine(a, b), reference_p1_add(a, b), "{a:?} + {b:?}");
                assert_eq!(p1_add_affine(b, a), reference_p1_add(b, a), "{b:?} + {a:?}");
            }
        }
    }

    #[test]
    fn p2_add_affine_matches_blst() {
        let points = p2_points(&mut Rng(0x2545_f491_4f6c_dd1d));
        for (i, a) in points.iter().enumerate() {
            let mut negated = p2_from_affine(a);
            unsafe { blst_p2_cneg(&mut negated, true) };
            let negated = p2_to_affine(&negated);
            for b in [*a, negated].iter().chain(points.iter().skip(i + 1).take(2)) {
                assert_eq!(p2_add_affine(a, b), reference_p2_add(a, b), "{a:?} + {b:?}");
                assert_eq!(p2_add_affine(b, a), reference_p2_add(b, a), "{b:?} + {a:?}");
            }
        }
    }

    fn g1_point(p: &blst_p1_affine) -> G1Point {
        let bytes = encode_g1_point(p);
        (bytes[..FP_LENGTH].try_into().unwrap(), bytes[FP_LENGTH..].try_into().unwrap())
    }

    fn g2_point(p: &blst_p2_affine) -> G2Point {
        let b = encode_g2_point(p);
        let fp = |i: usize| <[u8; FP_LENGTH]>::try_from(&b[i * FP_LENGTH..(i + 1) * FP_LENGTH]);
        (fp(0).unwrap(), fp(1).unwrap(), fp(2).unwrap(), fp(3).unwrap())
    }

    /// Inputs with the same bytes must give the same output or error as the Jacobian path.
    #[test]
    fn p1_add_affine_bytes_matches_blst() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let generator = p1_to_affine(&unsafe { *blst_p1_generator() });
        let valid = [
            generator,
            blst_p1_affine::default(),
            blst_p1_affine { x: blst_fp::default(), y: fp_from_u64(2) },
            p1_scalar_mul(&generator, &rng.scalar()),
            rng.p1_on_curve(),
        ];
        let mut inputs = valid.iter().map(g1_point).collect::<Vec<_>>();
        let (x, y) = inputs[0];
        let not_canonical = [0xff; FP_LENGTH];
        inputs.extend([
            // Off curve.
            ([0; FP_LENGTH], [1; FP_LENGTH]),
            (y, x),
            // Non-canonical coordinates, including `p` itself.
            (MODULUS_REPR, y),
            (x, MODULUS_REPR),
            (not_canonical, not_canonical),
            (MODULUS_REPR, MODULUS_REPR),
        ]);
        for a in &inputs {
            for b in &inputs {
                let expected = read_g1_no_subgroup_check(&a.0, &a.1).and_then(|a| {
                    let b = read_g1_no_subgroup_check(&b.0, &b.1)?;
                    Ok(encode_g1_point(&reference_p1_add(&a, &b)))
                });
                assert_eq!(p1_add_affine_bytes(*a, *b), expected, "{a:?} + {b:?}");
            }
        }
        assert_eq!(
            p1_add_affine_bytes(inputs[0], inputs[5]),
            Err(PrecompileHalt::Bls12381G1NotOnCurve)
        );
        assert_eq!(p1_add_affine_bytes(inputs[8], inputs[0]), Err(PrecompileHalt::NonCanonicalFp));
    }

    #[test]
    fn p2_add_affine_bytes_matches_blst() {
        let mut rng = Rng(0x0fed_cba9_8765_4321);
        let generator = p2_to_affine(&unsafe { *blst_p2_generator() });
        let valid = [
            generator,
            blst_p2_affine::default(),
            p2_scalar_mul(&generator, &rng.scalar()),
            rng.p2_on_curve(),
        ];
        let mut inputs = valid.iter().map(g2_point).collect::<Vec<_>>();
        let (x0, x1, y0, y1) = inputs[0];
        let not_canonical = [0xff; FP_LENGTH];
        inputs.extend([
            // Off curve.
            (x0, x1, y1, y0),
            ([0; FP_LENGTH], [0; FP_LENGTH], [1; FP_LENGTH], [0; FP_LENGTH]),
            // Non-canonical coordinates, including `p` itself.
            (MODULUS_REPR, x1, y0, y1),
            (x0, x1, y0, MODULUS_REPR),
            (not_canonical, not_canonical, not_canonical, not_canonical),
        ]);
        for a in &inputs {
            for b in &inputs {
                let expected = read_g2_no_subgroup_check(&a.0, &a.1, &a.2, &a.3).and_then(|a| {
                    let b = read_g2_no_subgroup_check(&b.0, &b.1, &b.2, &b.3)?;
                    Ok(encode_g2_point(&reference_p2_add(&a, &b)))
                });
                assert_eq!(p2_add_affine_bytes(*a, *b), expected, "{a:?} + {b:?}");
            }
        }
        assert_eq!(
            p2_add_affine_bytes(inputs[0], inputs[4]),
            Err(PrecompileHalt::Bls12381G2NotOnCurve)
        );
        assert_eq!(p2_add_affine_bytes(inputs[6], inputs[0]), Err(PrecompileHalt::NonCanonicalFp));
    }

    fn reference_p1_to_affine(p: &blst_p1) -> blst_p1_affine {
        let mut affine = blst_p1_affine::default();
        unsafe { blst_p1_to_affine(&mut affine, p) };
        affine
    }

    fn reference_p2_to_affine(p: &blst_p2) -> blst_p2_affine {
        let mut affine = blst_p2_affine::default();
        unsafe { blst_p2_to_affine(&mut affine, p) };
        affine
    }

    /// Jacobian multiples of a generator, with varied `z`, and sums of them.
    fn p1_jacobian_points(rng: &mut Rng) -> Vec<blst_p1> {
        let generator = unsafe { *blst_p1_generator() };
        let mut points = vec![generator, blst_p1::default()];
        for _ in 0..200 {
            let scalar = rng.scalar();
            let mut p = blst_p1::default();
            unsafe { blst_p1_mult(&mut p, &generator, scalar.b.as_ptr(), 255) };
            let mut sum = blst_p1::default();
            unsafe { blst_p1_add_or_double(&mut sum, &p, points.last().unwrap()) };
            points.extend([p, sum]);
        }
        // P + (-P) is infinity with a nonzero x and y.
        let mut negated = generator;
        unsafe { blst_p1_cneg(&mut negated, true) };
        let mut infinity = blst_p1::default();
        unsafe { blst_p1_add_or_double(&mut infinity, &generator, &negated) };
        points.push(infinity);
        points
    }

    fn p2_jacobian_points(rng: &mut Rng) -> Vec<blst_p2> {
        let generator = unsafe { *blst_p2_generator() };
        let mut points = vec![generator, blst_p2::default()];
        for _ in 0..200 {
            let scalar = rng.scalar();
            let mut p = blst_p2::default();
            unsafe { blst_p2_mult(&mut p, &generator, scalar.b.as_ptr(), 255) };
            let mut sum = blst_p2::default();
            unsafe { blst_p2_add_or_double(&mut sum, &p, points.last().unwrap()) };
            points.extend([p, sum]);
        }
        let mut negated = generator;
        unsafe { blst_p2_cneg(&mut negated, true) };
        let mut infinity = blst_p2::default();
        unsafe { blst_p2_add_or_double(&mut infinity, &generator, &negated) };
        points.push(infinity);
        points
    }

    #[test]
    fn fp_inverse_vartime_matches_blst() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut minus_one = blst_fp::default();
        unsafe { blst_fp_cneg(&mut minus_one, &fp_from_u64(1), true) };
        let mut inputs = vec![blst_fp::default(), fp_from_u64(1), fp_from_u64(2), minus_one];
        inputs.extend((0..2000).map(|_| rng.fp()));
        for a in inputs {
            let mut expected = blst_fp::default();
            unsafe { blst_fp_inverse(&mut expected, &a) };
            assert_eq!(fp_inverse_vartime(&a), expected, "{a:?}");
        }
    }

    #[test]
    fn fp2_inverse_vartime_matches_blst() {
        let mut rng = Rng(0x1b87_3593_9e37_79b1);
        let (zero, one) = (blst_fp::default(), fp_from_u64(1));
        // Zero, one, and elements with one zero component.
        let mut inputs = vec![[zero, zero], [one, zero], [zero, one], [one, one]];
        inputs.extend((0..500).map(|_| [rng.fp(), rng.fp()]));
        inputs.extend((0..100).map(|_| [rng.fp(), zero]));
        inputs.extend((0..100).map(|_| [zero, rng.fp()]));
        for fp in inputs {
            let a = blst_fp2 { fp };
            let mut expected = blst_fp2::default();
            unsafe { blst_fp2_inverse(&mut expected, &a) };
            assert_eq!(fp2_inverse_vartime(&a), expected, "{a:?}");
        }
    }

    #[test]
    fn p1_to_affine_matches_blst() {
        for p in p1_jacobian_points(&mut Rng(0x2545_f491_4f6c_dd1d)) {
            assert_eq!(p1_to_affine(&p), reference_p1_to_affine(&p), "{p:?}");
        }
    }

    #[test]
    fn p2_to_affine_matches_blst() {
        for p in p2_jacobian_points(&mut Rng(0xd1b5_4a32_d192_ed03)) {
            assert_eq!(p2_to_affine(&p), reference_p2_to_affine(&p), "{p:?}");
        }
    }
}
