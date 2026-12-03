use evm2::tier::TierConfig;
use evm2_jit_runtime::{
    OptimizationLevel,
    runtime::{ArtifactStore, JitBackend, RuntimeArtifactStore, RuntimeConfig, RuntimeTuning},
};
use std::sync::Arc;

/// The tier config that compiles every bytecode on its first frame and waits for it.
pub(crate) fn tier_config() -> TierConfig {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    TierConfig {
        worker_count: cpus,
        // Every resident program holds memory mappings, and the full corpus compiles more
        // distinct programs than a default `vm.max_map_count` allows. A small budget evicts old
        // programs.
        code_cache_bytes: 8 * 1024 * 1024,
        ..TierConfig::eager()
    }
}

pub(crate) fn make_backend(aot: bool) -> Result<JitBackend, String> {
    let store = if aot {
        Some(Arc::new(RuntimeArtifactStore::new().map_err(|err| err.to_string())?)
            as Arc<dyn ArtifactStore>)
    } else {
        None
    };
    JitBackend::new(RuntimeConfig {
        tier: tier_config(),
        aot,
        store,
        tuning: RuntimeTuning {
            jit_opt_level: OptimizationLevel::None,
            aot_opt_level: OptimizationLevel::None,
            ..Default::default()
        },
        ..Default::default()
    })
    .map_err(|err| err.to_string())
}
