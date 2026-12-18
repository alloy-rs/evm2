//! The blst BLS12-381 MSM precompiles must run on the calling thread.
//!
//! blst's threaded wrappers share one process-wide thread pool, which spawns its workers on first
//! use, so this lives in its own test binary and checks that no thread was spawned.

#![cfg(all(feature = "blst", target_os = "linux"))]

use alloy_primitives::hex;
use evm2::{
    interpreter::GasTracker,
    precompiles::bls12_381::{g1_msm, g2_msm},
};

const G1_GENERATOR: [u8; 128] = hex!(
    "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
);
const G2_GENERATOR: [u8; 256] = hex!(
    "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"
);

fn thread_count() -> usize {
    std::fs::read_dir("/proc/self/task").unwrap().count()
}

/// `k` copies of `point` with scalars 1..=k.
fn msm_input(point: &[u8], k: u8) -> Vec<u8> {
    (1..=k).flat_map(|s| [point, &[0; 31], &[s]].concat()).collect()
}

#[test]
fn msm_runs_on_calling_thread() {
    let before = thread_count();
    for k in [2, 64] {
        g1_msm::run(&msm_input(&G1_GENERATOR, k), &mut GasTracker::new(u64::MAX)).unwrap();
        g2_msm::run(&msm_input(&G2_GENERATOR, k), &mut GasTracker::new(u64::MAX)).unwrap();
    }
    assert_eq!(thread_count(), before);
}
