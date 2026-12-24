//! `ecrecover` precompile.
//!
//! Depending on enabled features, it will use different implementations of `ecrecover`.
//! * [`k256`](https://crates.io/crates/k256) - uses maintained pure rust lib `k256`, it is perfect
//!   use for no_std environments.
//! * [`secp256k1`](https://crates.io/crates/secp256k1) - uses `bitcoin_secp256k1` lib, it is a C
//!   implementation of secp256k1 used in bitcoin core. It is faster than k256 and enabled by
//!   default and in std environment.
//!
//! Order of preference is `secp256k1` -> `k256`. Where if no features are enabled, it will use
//! `k256`.
//!
//! Input format:
//! [32 bytes for message][64 bytes for signature][1 byte for recovery id]
//!
//! Output format:
//! [32 bytes for recovered address]

#[cfg(feature = "secp256k1")]
pub(crate) mod bitcoin_secp256k1;
pub(crate) mod k256;

use crate::{
    interpreter::GasTracker,
    precompiles::{PrecompileOutput, PrecompileResult},
    utils::right_pad,
};
use alloy_primitives::Bytes;

/// `ecrecover` precompile function. Read more about input and output format in [this module
/// docs](self).
pub fn run(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    const ECRECOVER_BASE: u64 = 3_000;

    gas.spend(ECRECOVER_BASE)?;

    let input = right_pad::<128>(input);

    // `v` must be a 32-byte big-endian integer equal to 27 or 28.
    if !(input[32..63].iter().all(|&b| b == 0) && matches!(input[63], 27 | 28)) {
        return Ok(PrecompileOutput::new(Bytes::new()));
    }

    let msg = input.first_chunk().unwrap();
    let recid = input[63] - 27;
    let sig = input.last_chunk().unwrap();

    let res = crate::precompiles::crypto().secp256k1_ecrecover(sig, recid, msg).ok();
    let out = res.map(|o| o.into()).unwrap_or_default();
    Ok(PrecompileOutput::new(out))
}

pub(crate) fn ecrecover_bytes(sig: &[u8; 64], recid: u8, msg: &[u8; 32]) -> Option<[u8; 32]> {
    ecrecover(sig.into(), recid, msg.into()).ok().map(|address| address.0)
}

// Select the correct implementation based on the enabled features.
core::cfg_select! {
    feature = "secp256k1" => {
        pub(crate) use bitcoin_secp256k1::ecrecover;
    }
    _ => {
        pub(crate) use k256::ecrecover;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::k256::{
        FieldBytes, ProjectivePoint, Scalar, Secp256k1,
        ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey},
        elliptic_curve::{Curve, PrimeField, bigint::U256, ops::Reduce, sec1::ToSec1Point},
    };
    use alloy_primitives::{B256, B512, keccak256};
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    /// `ecrecover` as implemented with `VerifyingKey::recover_from_prehash`.
    fn recover_from_prehash_ct(sig: &B512, mut recid: u8, msg: &B256) -> Option<B256> {
        let sig = Signature::from_slice(sig.as_slice()).ok()?;
        let sig_normalized = sig.normalize_s();
        if sig != sig_normalized {
            recid ^= 1;
        }
        let recid = RecoveryId::from_byte(recid).unwrap();
        let key = VerifyingKey::recover_from_prehash(&msg[..], &sig_normalized, recid).ok()?;
        let mut hash = keccak256(&key.to_sec1_point(false).as_bytes()[1..]);
        hash[..12].fill(0);
        Some(hash)
    }

    fn check(sig: &B512, recid: u8, msg: &B256) -> bool {
        let expected = recover_from_prehash_ct(sig, recid, msg);
        assert_eq!(
            k256::ecrecover(sig, recid, msg).ok(),
            expected,
            "k256: sig={sig} recid={recid} msg={msg}"
        );
        #[cfg(feature = "secp256k1")]
        assert_eq!(
            bitcoin_secp256k1::ecrecover(sig, recid, msg).ok(),
            expected,
            "secp256k1: sig={sig} recid={recid} msg={msg}"
        );
        expected.is_some()
    }

    fn sig_bytes(r: &[u8; 32], s: &[u8; 32]) -> B512 {
        let mut sig = B512::ZERO;
        sig[..32].copy_from_slice(r);
        sig[32..].copy_from_slice(s);
        sig
    }

    fn be(x: U256) -> [u8; 32] {
        x.to_be_bytes().into()
    }

    #[test]
    fn k256_ecrecover_vartime_matches_constant_time() {
        let n = *Secp256k1::ORDER;
        let one = U256::ONE;
        let half_n = n >> 1;
        let rs = [
            U256::ZERO,
            one,
            U256::from(2u8),
            U256::from(0xdead_beefu32),
            U256::ONE << 128,
            half_n,
            n.wrapping_sub(&one),
            n,
            n.wrapping_add(&one),
            U256::MAX,
        ];
        let ss = [
            U256::ZERO,
            one,
            U256::from(0xdead_beefu32),
            half_n,
            half_n.wrapping_add(&one),
            n.wrapping_sub(&one),
            n,
            U256::MAX,
        ];
        let msgs = [
            B256::ZERO,
            B256::repeat_byte(0xff),
            B256::from(be(n)),
            B256::from(be(n.wrapping_sub(&one))),
            keccak256(b"edge"),
        ];

        let mut recovered = [0usize; 4];
        for r in rs {
            for s in ss {
                let sig = sig_bytes(&be(r), &be(s));
                for msg in &msgs {
                    for recid in 0..4 {
                        recovered[recid as usize] += check(&sig, recid, msg) as usize;
                    }
                }
            }
        }
        // Small `r` must recover for the x-reduced ids too.
        assert!(recovered.iter().all(|&c| c > 0), "{recovered:?}");

        // With `R = k*G`, `r = x(R)`, `s = 1` and message `k` the recovered point is the identity.
        for k in 1u8..20 {
            let point = (ProjectivePoint::GENERATOR * Scalar::from(u64::from(k))).to_affine();
            let encoded = point.to_sec1_point(true);
            let r = encoded.x().unwrap();
            let sig = sig_bytes(&(*r).into(), &be(U256::ONE));
            let recid = encoded.as_bytes()[0] & 1;
            let msg = B256::from(be(U256::from(k)));
            assert!(!check(&sig, recid, &msg));
        }

        let mut rng = StdRng::seed_from_u64(0x6563_7265);
        let mut recovered = [0usize; 4];
        for _ in 0..300 {
            let key = SigningKey::from_bytes(&FieldBytes::from(rng.random::<[u8; 32]>())).unwrap();
            let msg = B256::from(rng.random::<[u8; 32]>());
            let (sig, id) = key.sign_prehash_recoverable(msg.as_slice());
            let (r, s) = (sig.r().to_repr(), sig.s().to_repr());
            let high_s = (-*sig.s().as_ref()).to_repr();
            let other_msg = B256::from(rng.random::<[u8; 32]>());

            for s in [s, high_s] {
                let sig = sig_bytes(&r.into(), &s.into());
                for recid in 0..4 {
                    recovered[recid as usize] += check(&sig, recid, &msg) as usize;
                    check(&sig, recid, &other_msg);
                }
            }
            // The genuine signature recovers the signer's address.
            let sig = sig_bytes(&r.into(), &s.into());
            let mut address = keccak256(&key.verifying_key().to_sec1_point(false).as_bytes()[1..]);
            address[..12].fill(0);
            assert_eq!(k256::ecrecover(&sig, id.to_byte(), &msg).ok(), Some(address));

            // Random scalars as `r` and `s`: about half of the `r` values lie on the curve.
            let r = Scalar::reduce(&FieldBytes::from(rng.random::<[u8; 32]>()));
            let s = Scalar::reduce(&FieldBytes::from(rng.random::<[u8; 32]>()));
            check(
                &sig_bytes(&r.to_repr().into(), &s.to_repr().into()),
                rng.random_range(0..4),
                &msg,
            );
        }
        assert!(recovered[..2].iter().all(|&c| c > 0), "{recovered:?}");
    }
}
