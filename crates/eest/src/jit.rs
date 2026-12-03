use evm2::{BaseEvmTypes, ExecutionConfig, SpecId, Version, tier::TierConfig};
use evm2_jit_runtime::{
    OptimizationLevel,
    runtime::{JitBackend, RuntimeConfig},
};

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
    let spec = SpecId::default();
    let exec = ExecutionConfig::<BaseEvmTypes>::for_spec_and_version(spec, Version::new(spec));
    JitBackend::new(
        RuntimeConfig {
            tier: tier_config(),
            aot,
            opt_level: OptimizationLevel::None,
            ..Default::default()
        },
        &exec,
    )
    .map_err(|err| err.to_string())
}
