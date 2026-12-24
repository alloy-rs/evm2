//! KZG point evaluation precompile using the c-kzg implementation.

#![allow(dead_code)]

use c_kzg::{Bytes32, Bytes48};

/// Verify KZG proof using the c-kzg implementation.
#[inline]
pub(crate) fn verify_kzg_proof(
    commitment: &[u8; 48],
    z: &[u8; 32],
    y: &[u8; 32],
    proof: &[u8; 48],
) -> bool {
    let as_bytes48 = |bytes: &[u8; 48]| -> &Bytes48 { unsafe { &*bytes.as_ptr().cast() } };
    let as_bytes32 = |bytes: &[u8; 32]| -> &Bytes32 { unsafe { &*bytes.as_ptr().cast() } };

    let kzg_settings = c_kzg::ethereum_kzg_settings(8);
    kzg_settings
        .verify_kzg_proof(as_bytes48(commitment), as_bytes32(z), as_bytes32(y), as_bytes48(proof))
        .unwrap_or(false)
}
