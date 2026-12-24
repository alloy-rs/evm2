//! k256 implementation of `ecrecover`. More about it in [`crate::precompiles::secp256k1`].

#![allow(dead_code)]

use alloy_primitives::{B256, B512, keccak256};
use k256::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar, Secp256k1,
    ecdsa::{Error, RecoveryId, Signature, VerifyingKey},
    elliptic_curve::{
        BatchNormalize, Curve, PrimeField,
        bigint::CheckedAdd,
        field,
        ops::{Invert, MulByGeneratorVartime, Reduce},
        point::DecompressPoint,
    },
};

/// Recover the public key from a signature and a message.
///
/// This function is using the `k256` crate.
pub(crate) fn ecrecover(sig: &B512, mut recid: u8, msg: &B256) -> Result<B256, Error> {
    // parse signature
    let sig = Signature::from_slice(sig.as_slice())?;

    // normalize signature and flip recovery id if needed.
    let sig_normalized = sig.normalize_s();
    if sig != sig_normalized {
        recid ^= 1;
    }
    let recid = RecoveryId::from_byte(recid).expect("recovery ID is valid");

    // recover key
    let recovered_key = recover_from_prehash_vartime(msg, &sig_normalized, recid)?;
    // hash it
    let mut hash = keccak256(&recovered_key.to_sec1_point(/* compress = */ false).as_bytes()[1..]);

    // truncate to 20 bytes
    hash[..12].fill(0);
    Ok(hash)
}

/// Same as [`VerifyingKey::recover_from_prehash`], but inverts `r` and normalizes the recovered
/// point in variable time. Every input is public.
fn recover_from_prehash_vartime(
    msg: &B256,
    signature: &Signature,
    recid: RecoveryId,
) -> Result<VerifyingKey, Error> {
    let (r, s) = signature.split_scalars();
    let z = Scalar::reduce(&FieldBytes::from(msg.0));

    let r_bytes = if recid.is_x_reduced() {
        let uint = field::bytes_to_uint::<Secp256k1>(&r.to_repr())
            .checked_add(&Secp256k1::ORDER)
            .into_option()
            .ok_or_else(Error::new)?;
        field::uint_to_bytes::<Secp256k1>(&uint)
    } else {
        r.to_repr()
    };

    let big_r = AffinePoint::decompress(&r_bytes, u8::from(recid.is_y_odd()).into())
        .into_option()
        .ok_or_else(Error::new)?;

    let r_inv = *r.invert_vartime();
    let u1 = -(r_inv * z);
    let u2 = r_inv * *s;
    let pk = ProjectivePoint::mul_by_generator_and_mul_add_vartime(&u1, &u2, &big_r.into());
    VerifyingKey::from_affine(ProjectivePoint::batch_normalize_vartime(&[pk])[0])
}
