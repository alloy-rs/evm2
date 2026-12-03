//! Runtime configuration.

use crate::{CompileTimings, eyre, runtime::storage::ArtifactStore};
use alloy_primitives::B256;
use evm2::{
    BaseEvmTypes, EvmTypesHost, ExecutionConfig, OpcodeConfig, OpcodeView, SpecId,
    tier::{Tier2Compile, TierConfig},
    version::GasParams,
};
use evm2_jit_builtins::Builtin;
use evm2_jit_codegen::HostLayout;
use std::{any::TypeId, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

const JIT_MODE_ENV: &str = "EVM2_JIT_MODE";
const JIT_HELPER_PATH_ENV: &str = "EVM2_JIT_HELPER_PATH";
const JIT_HELPER_MEMORY_LIMIT_ENV: &str = "EVM2_JIT_HELPER_MEMORY_LIMIT_BYTES";
const JIT_HELPER_CPU_COUNT_ENV: &str = "EVM2_JIT_HELPER_CPU_COUNT";

/// Runtime configuration.
#[derive(Clone, derive_more::Debug)]
pub struct RuntimeConfig {
    /// The tier config that the runtime was built with, which decides when code is compiled and
    /// bounds the compiled code. Give the same value to the `ExecutionConfig` of the `Evm` that
    /// runs with this runtime: the EVM reads the thresholds, and the runtime the resources.
    ///
    /// [`tier2_enabled`](TierConfig::tier2_enabled) starts the runtime enabled, and
    /// [`Tier2Compile::Blocking`] makes it a debugging runtime in which the caller waits for each
    /// compilation.
    ///
    /// Defaults to [`TierConfig::reth`] with tier 2 off (safe rollout default).
    pub tier: TierConfig,

    /// Name for the backend thread.
    ///
    /// Defaults to `"evm2-jit-backend"`.
    pub thread_name: String,

    /// Artifact store for loading precompiled AOT artifacts.
    ///
    /// `None` means no AOT preload—only JIT will populate the map (in later phases).
    #[debug(skip)]
    pub store: Option<Arc<dyn ArtifactStore>>,

    /// Tuning knobs.
    pub tuning: RuntimeTuning,

    /// Base directory for compiler debug dumps.
    ///
    /// When set, the compiler dumps IR, assembly, and bytecode for each compiled contract
    /// to `{dump_dir}/{spec_id}/{code_hash}/`.
    ///
    /// Defaults to `None` (no dumps).
    pub dump_dir: Option<PathBuf>,

    /// Enable debug assertions in compiled code.
    ///
    /// When `true`, the compiler inserts runtime checks (e.g. stack bounds)
    /// that `panic!` on violation. Useful for diagnosing JIT correctness bugs.
    ///
    /// Defaults to `false`.
    pub debug_assertions: bool,

    /// Collapse every JIT failure path to a single
    /// `OutOfGas` instruction result constant.
    ///
    /// Failures (stack under/overflow, invalid jump, real OOG, invalid opcode, etc.) are
    /// semantically interchangeable for callers that only branch on success vs failure, so
    /// this lets LLVM DCE the per-failure-site materialization and the failure-block phi.
    /// Successful exits (`STOP`/`RETURN`/`REVERT`) keep their original codes.
    ///
    /// This is a deliberate trade-off: the compiled function reports `OutOfGas` where the
    /// interpreter reports the real halt reason (for example, an invalid jump). Preserving the
    /// reasons (`false`) makes the JIT 4.0% larger, compile 10.7% more instructions, and
    /// execute 3.8% more instructions in total across the benchmarks (`onchain_lm_v2` +4.3%).
    ///
    /// Defaults to `true`.
    pub single_error: bool,

    /// Disable the block deduplication pass.
    ///
    /// When `true`, the dedup pass that merges identical basic blocks is skipped.
    /// Useful for isolating dedup-related JIT correctness bugs.
    ///
    /// Defaults to `false`.
    pub no_dedup: bool,

    /// Disable the dead store elimination pass.
    ///
    /// When `true`, DSE is skipped. Useful for debugging JIT correctness issues
    /// where DSE incorrectly eliminates live stack operations.
    ///
    /// Defaults to `false`.
    pub no_dse: bool,

    /// Custom gas parameters for compile-time gas folding.
    ///
    /// Overrides the default gas schedule derived from `spec_id` when compiling
    /// bytecode. Useful for custom chains with non-standard gas costs (e.g.
    /// modified SSTORE, CREATE, or EXP costs).
    ///
    /// When `None`, the compiler uses the evm2 spec gas schedule.
    ///
    /// Defaults to `None`.
    pub gas_params: Option<GasParams>,

    /// Host ABI used by in-process compiled code.
    pub host: HostConfig,

    /// AOT mode: requests for compiled code compile AOT artifacts instead of JIT code.
    ///
    /// Requires [`store`](Self::store) to be set, and is incompatible with
    /// [`JitMode::OutOfProcess`].
    ///
    /// Defaults to `false`.
    pub aot: bool,

    /// Where JIT compilation work runs.
    ///
    /// Defaults to [`JitMode::InProcess`].
    pub jit_mode: JitMode,

    /// Helper executable used when [`jit_mode`](Self::jit_mode)
    /// is [`JitMode::OutOfProcess`].
    ///
    /// When `None`, the runtime spawns the running executable and expects it
    /// to call [`super::maybe_run_jit_helper`] during startup.
    ///
    /// Defaults to `None`.
    pub jit_helper_path: Option<PathBuf>,

    /// Callback invoked after each compilation completes (success or failure).
    ///
    /// Defaults to `None`.
    #[debug(skip)]
    pub on_compilation: Option<Arc<dyn Fn(CompilationEvent) + Send + Sync>>,
}

/// Event emitted after a compilation attempt completes.
#[derive(Clone, Copy, Debug)]
pub struct CompilationEvent {
    /// The code hash of the compiled bytecode.
    pub code_hash: B256,
    /// The hardfork spec the bytecode was compiled for.
    pub spec_id: SpecId,
    /// Wall-clock time spent compiling.
    pub duration: Duration,
    /// Whether this was a JIT or AOT compilation.
    pub kind: CompilationKind,
    /// Whether compilation succeeded.
    pub success: bool,
    /// Per-phase timing breakdown (translate, optimize, codegen).
    pub timings: CompileTimings,
}

/// The kind of compilation that was performed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompilationKind {
    /// JIT compilation (in-memory function pointer).
    Jit,
    /// AOT compilation (relocatable object artifact).
    Aot,
}

/// Where JIT compilation work runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JitMode {
    /// Compile on background threads in this process.
    #[default]
    InProcess,
    /// Compile in a helper process and link the result into this process.
    ///
    /// This is reserved for the out-of-process JIT implementation and is
    /// disabled by default.
    OutOfProcess,
}

impl FromStr for JitMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "in-process" => Self::InProcess,
            "out-of-process" => Self::OutOfProcess,
            _ => return Err(format!("unknown JIT mode: {s}")),
        })
    }
}

impl RuntimeConfig {
    /// Applies runtime environment overrides.
    ///
    /// Recognized variables are `EVM2_JIT_MODE`, `EVM2_JIT_HELPER_PATH`,
    /// `EVM2_JIT_HELPER_MEMORY_LIMIT_BYTES`, and `EVM2_JIT_HELPER_CPU_COUNT`.
    pub fn with_env_overrides(mut self) -> eyre::Result<Self> {
        if let Some(mode) = env_var(JIT_MODE_ENV) {
            self.jit_mode = mode.parse().map_err(|e: String| eyre::eyre!("{JIT_MODE_ENV}: {e}"))?;
        }
        if let Some(path) = env_path(JIT_HELPER_PATH_ENV) {
            self.jit_helper_path = Some(path);
        }
        if let Some(limit) = parse_env_u64(JIT_HELPER_MEMORY_LIMIT_ENV)? {
            self.tuning.jit_helper_memory_limit_bytes = limit;
        }
        if let Some(count) = parse_env_usize(JIT_HELPER_CPU_COUNT_ENV)? {
            self.tuning.jit_helper_cpu_count = count;
        }
        Ok(self)
    }
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            tier: TierConfig { tier2_enabled: false, ..TierConfig::reth() },
            thread_name: "evm2-jit-backend".into(),
            store: None,
            tuning: RuntimeTuning::default(),
            dump_dir: None,
            debug_assertions: false,
            single_error: true,
            no_dedup: false,
            no_dse: false,
            gas_params: None,
            host: HostConfig::for_types::<BaseEvmTypes>(),
            aot: false,
            jit_mode: JitMode::default(),
            jit_helper_path: None,
            on_compilation: None,
        }
    }
}

/// Tuning knobs for the runtime that are not tier knobs.
#[derive(Clone, Copy, Debug)]
pub struct RuntimeTuning {
    /// Capacity of the channel between API callers and the backend.
    ///
    /// Defaults to `4096`.
    pub channel_capacity: usize,

    /// Timeout for joining the backend thread during shutdown.
    ///
    /// Defaults to `5s`.
    pub shutdown_timeout: Duration,

    /// Maximum address space for the out-of-process JIT helper, in bytes.
    ///
    /// `0` disables the limit. On Unix this is applied with `RLIMIT_AS` before
    /// the helper process starts executing.
    ///
    /// Defaults to `0`.
    pub jit_helper_memory_limit_bytes: u64,

    /// Maximum CPU count for the out-of-process JIT helper.
    ///
    /// `0` disables the limit. On Linux this limits the helper's CPU affinity
    /// to the first N CPUs from the helper's current affinity mask before the
    /// helper process starts executing.
    ///
    /// Defaults to `0`.
    pub jit_helper_cpu_count: usize,

    /// Optimization level for JIT compilation.
    ///
    /// Defaults to [`OptimizationLevel::Default`](crate::OptimizationLevel::Default).
    pub jit_opt_level: crate::OptimizationLevel,

    /// Optimization level for AOT compilation.
    ///
    /// Defaults to [`OptimizationLevel::Default`](crate::OptimizationLevel::Default).
    pub aot_opt_level: crate::OptimizationLevel,

    /// Number of compilations before recycling the compiler to reclaim
    /// accumulated memory. `0` = never recycle.
    ///
    /// Defaults to `1000`.
    pub compiler_recycle_threshold: usize,
}

impl RuntimeConfig {
    /// Returns the number of compile worker threads: the tier config's, or `clamp(ceil(cpus / 2),
    /// 1, 4)` if that is zero.
    pub fn worker_count(&self) -> usize {
        match self.tier.worker_count {
            0 => {
                std::thread::available_parallelism().map_or(1, |n| n.get()).div_ceil(2).clamp(1, 4)
            }
            count => count,
        }
    }

    /// Returns whether callers wait for each compilation.
    pub(crate) const fn blocking(&self) -> bool {
        matches!(self.tier.tier2_compile, Tier2Compile::Blocking)
    }
}

impl Default for RuntimeTuning {
    fn default() -> Self {
        Self {
            channel_capacity: 4096,
            shutdown_timeout: Duration::from_secs(5),
            jit_helper_memory_limit_bytes: 0,
            jit_helper_cpu_count: 0,
            jit_opt_level: crate::OptimizationLevel::default(),
            aot_opt_level: crate::OptimizationLevel::default(),
            compiler_recycle_threshold: 1000,
        }
    }
}

fn parse_env_u64(name: &str) -> eyre::Result<Option<u64>> {
    let Some(value) = env_var(name) else { return Ok(None) };
    value.parse().map(Some).map_err(|e| eyre::eyre!("{name}: {e}"))
}

fn parse_env_usize(name: &str) -> eyre::Result<Option<usize>> {
    let Some(value) = env_var(name) else { return Ok(None) };
    value.parse().map(Some).map_err(|e| eyre::eyre!("{name}: {e}"))
}

fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(|path| {
        let path = PathBuf::from(path);
        path.canonicalize().unwrap_or(path)
    })
}

/// Opcode table of the host's execution config, which compiled code must match.
#[derive(Clone, Debug)]
pub(crate) struct HostOpcodes {
    pub(crate) view: Arc<OpcodeView>,
    /// Address of the `&'static OpcodeConfig<T>` the table was read from.
    pub(crate) config: usize,
}

/// Immutable type identity and layout for an in-process JIT host.
#[derive(Clone, Debug)]
pub struct HostConfig {
    pub(crate) type_id: TypeId,
    pub(crate) layout: HostLayout,
    /// `None` for the base opcode table of the executing spec.
    pub(crate) opcodes: Option<HostOpcodes>,
    /// Suffix of the builtin symbols in objects an out-of-process helper compiles.
    pub(crate) symbol_suffix: Option<usize>,
    /// `None` for the base host, whose builtins are the exported `__revmc_builtin_*` symbols.
    pub(crate) resolver: Option<fn(Builtin) -> usize>,
}

impl HostConfig {
    /// Selects the interpreter layout and builtins for `T`.
    pub fn for_types<T: EvmTypesHost>() -> Self {
        let type_id = TypeId::of::<T>();
        Self {
            type_id,
            layout: HostLayout::for_types::<T>(),
            opcodes: None,
            symbol_suffix: None,
            resolver: (type_id != TypeId::of::<BaseEvmTypes>()).then_some(Builtin::addr::<T>),
        }
    }

    /// Selects the interpreter layout and builtins for `T`, and the opcode table of `config`.
    ///
    /// Compiled code runs only frames whose execution config has this opcode table: it charges
    /// the table's static gas, and runs the host's own instruction for overridden `SSTORE`,
    /// `SLOAD` and other builtin-backed opcodes. Contracts that use opcodes the host adds or
    /// overrides in any other way stay on the interpreter.
    pub fn for_config<T: EvmTypesHost>(config: &ExecutionConfig<T>) -> Self {
        let mut host = Self::for_types::<T>();
        host.opcodes = Some(HostOpcodes {
            view: Arc::new(config.opcode_view()),
            config: config.opcode_config() as *const OpcodeConfig<T> as usize,
        });
        host
    }

    pub(crate) const fn is_default(&self) -> bool {
        self.resolver.is_none() && self.opcodes.is_none()
    }

    /// Replaces builtin addresses for a chain-specific instruction implementation.
    ///
    /// # Safety
    /// Every address must match the selected host type and the corresponding builtin's C ABI.
    pub unsafe fn with_resolver(mut self, resolver: fn(Builtin) -> usize) -> Self {
        self.resolver = Some(resolver);
        self
    }
}
