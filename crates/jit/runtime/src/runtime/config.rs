//! Runtime configuration.

use crate::{
    OptimizationLevel, eyre,
    runtime::storage::{ArtifactStore, RuntimeArtifactStore},
};
use evm2::{
    BaseEvmTypes, EvmTypesHost, ExecutionConfig, OpcodeConfig, OpcodeView, Version,
    tier::TierConfig, version::GasParams,
};
use evm2_jit_builtins::Builtin;
use evm2_jit_codegen::HostLayout;
use std::{any::TypeId, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

/// How a [`JitBackend`](crate::runtime::JitBackend) is built.
///
/// Plain data, given once at startup: nothing changes it afterwards.
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// When code is compiled. The EVM applies the same value to its frames when the runner of the
    /// backend is set on it, so it is given once.
    ///
    /// With [`compile`](TierConfig::compile) off the backend spawns no threads and compiles
    /// nothing.
    ///
    /// Defaults to [`TierConfig::default`].
    pub tier: TierConfig,

    /// Whether a frame that asks for compiled code waits for it.
    ///
    /// Defaults to [`CompileMode::Background`].
    pub compile_mode: CompileMode,

    /// The number of compile threads. Zero derives it as `clamp(ceil(cpus / 2), 1, 4)`.
    ///
    /// Defaults to `0`.
    pub worker_count: usize,

    /// The number of compile jobs that each worker queues.
    ///
    /// Defaults to `64`.
    pub worker_queue_capacity: usize,

    /// The most compile jobs in flight. Requests above it are dropped.
    ///
    /// Defaults to `2048`.
    pub max_pending_jobs: usize,

    /// The most compiled code that the runtime keeps resident, in bytes, with the least recently
    /// used programs evicted above it. Zero is no limit. Bytecode that holds compiled code keeps
    /// it alive after the runtime evicts it.
    ///
    /// Defaults to 1 GiB.
    pub code_cache_bytes: usize,

    /// How long a resident program may go unused before the runtime evicts it, or `None` to keep
    /// it.
    ///
    /// Defaults to one hour.
    pub idle_evict: Option<Duration>,

    /// How often the runtime sweeps for programs to evict, and the length of one recency epoch.
    ///
    /// Defaults to one minute.
    pub eviction_sweep_interval: Duration,

    /// How long a compile job may run in a helper process before the runtime kills the process.
    ///
    /// Defaults to five seconds.
    pub compile_timeout: Duration,

    /// How long a caller waits for a compile job that it needs, in [`CompileMode::Blocking`].
    ///
    /// Defaults to 30 seconds.
    pub sync_compile_timeout: Duration,

    /// Where compiling runs.
    ///
    /// Defaults to [`JitMode::InProcess`].
    pub mode: JitMode,

    /// Helper executable for [`JitMode::OutOfProcess`].
    ///
    /// When `None`, the backend spawns the running executable, which must call
    /// [`maybe_run_jit_helper`](crate::runtime::maybe_run_jit_helper) at the top of `main`.
    ///
    /// Defaults to `None`.
    pub helper_path: Option<PathBuf>,

    /// Maximum address space for the out-of-process helper, in bytes. `0` is no limit. Applied
    /// with `RLIMIT_AS` on Unix.
    ///
    /// Defaults to `0`.
    pub helper_memory_limit_bytes: u64,

    /// Maximum CPU count for the out-of-process helper. `0` is no limit. On Linux the helper's
    /// CPU affinity is limited to the first N CPUs of its current mask.
    ///
    /// Defaults to `0`.
    pub helper_cpu_count: usize,

    /// Optimization level of the compiler.
    ///
    /// Defaults to [`OptimizationLevel::Default`].
    pub opt_level: OptimizationLevel,

    /// Compile ahead-of-time objects and link them, instead of compiling in memory. Incompatible
    /// with [`JitMode::OutOfProcess`].
    ///
    /// For tests and tooling: the object files of every compiled bytecode stay in a temporary
    /// directory, with no quota, until the last handle of the backend drops.
    ///
    /// Defaults to `false`.
    pub aot: bool,

    /// Insert runtime checks, such as stack bounds, into compiled code that `panic!` on a
    /// violation, to diagnose compiler bugs.
    ///
    /// Defaults to `false`.
    pub debug: bool,

    /// Directory for the compiler's dumps of IR, assembly and bytecode, in
    /// `{dump_dir}/{spec_id}/{code_hash}/`.
    ///
    /// Defaults to `None`.
    pub dump_dir: Option<PathBuf>,

    /// Report every failure of a compiled frame as [`OutOfGas`](evm2::interpreter::InstrStop)
    /// instead of its exact halt reason: stack underflow or overflow, invalid jump, out of gas and
    /// the like.
    ///
    /// Results stay correct either way: a frame that fails reverts the same state, and only the
    /// reported halt reason of compiled frames differs, which a caller that branches on success
    /// or failure never reads. Exact reasons make the compiled code 4.0% larger, compile with
    /// 10.7% more instructions and run 3.8% more instructions over the benchmarks (`onchain_lm_v2`
    /// +4.3%). Set `false` when transaction results expose the halt reason.
    ///
    /// Defaults to `true`.
    pub single_error: bool,
}

impl RuntimeConfig {
    /// The config for `tempo`: [`TierConfig::tempo`], and a pool for the 8 core minimum
    /// validators, which also build blocks and compute the state root, and for a hot set of a few
    /// dozen contracts.
    pub fn tempo() -> Self {
        Self {
            tier: TierConfig::tempo(),
            worker_count: 2,
            max_pending_jobs: 256,
            code_cache_bytes: 128 << 20,
            idle_evict: Some(Duration::from_secs(15 * 60)),
            ..Self::default()
        }
    }

    /// A config that compiles every bytecode at its first frame and waits for it, for tests and
    /// debugging.
    pub fn eager() -> Self {
        Self { tier: TierConfig::eager(), compile_mode: CompileMode::Blocking, ..Self::default() }
    }
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            tier: TierConfig::default(),
            compile_mode: CompileMode::Background,
            worker_count: 0,
            worker_queue_capacity: 64,
            max_pending_jobs: 2_048,
            code_cache_bytes: 1 << 30,
            idle_evict: Some(Duration::from_secs(60 * 60)),
            eviction_sweep_interval: Duration::from_secs(60),
            compile_timeout: Duration::from_secs(5),
            sync_compile_timeout: Duration::from_secs(30),
            mode: JitMode::InProcess,
            helper_path: None,
            helper_memory_limit_bytes: 0,
            helper_cpu_count: 0,
            opt_level: OptimizationLevel::default(),
            aot: false,
            debug: false,
            dump_dir: None,
            single_error: true,
        }
    }
}

/// How a frame that asks for compiled code gets it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompileMode {
    /// A frame asks for the compilation and goes on in the interpreter. A worker thread compiles
    /// the code, and later frames run it.
    #[default]
    Background,
    /// A frame waits for the compilation and runs the compiled code.
    Blocking,
}

/// The compile pool and cache settings of a [`RuntimeConfig`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) compile_mode: CompileMode,
    pub(crate) worker_count: usize,
    pub(crate) worker_queue_capacity: usize,
    pub(crate) max_pending_jobs: usize,
    pub(crate) code_cache_bytes: usize,
    pub(crate) idle_evict: Option<Duration>,
    pub(crate) eviction_sweep_interval: Duration,
    pub(crate) compile_timeout: Duration,
    pub(crate) sync_compile_timeout: Duration,
}

impl Limits {
    /// Returns the number of compile worker threads: `worker_count`, or `clamp(ceil(cpus / 2), 1,
    /// 4)` if that is zero.
    pub(crate) fn workers(&self) -> usize {
        match self.worker_count {
            0 => {
                std::thread::available_parallelism().map_or(1, |n| n.get()).div_ceil(2).clamp(1, 4)
            }
            count => count,
        }
    }

    /// Returns whether callers wait for each compilation.
    pub(crate) const fn blocking(&self) -> bool {
        matches!(self.compile_mode, CompileMode::Blocking)
    }
}

impl Default for Limits {
    fn default() -> Self {
        let config = RuntimeConfig::default();
        Self {
            compile_mode: config.compile_mode,
            worker_count: config.worker_count,
            worker_queue_capacity: config.worker_queue_capacity,
            max_pending_jobs: config.max_pending_jobs,
            code_cache_bytes: config.code_cache_bytes,
            idle_evict: config.idle_evict,
            eviction_sweep_interval: config.eviction_sweep_interval,
            compile_timeout: config.compile_timeout,
            sync_compile_timeout: config.sync_compile_timeout,
        }
    }
}

/// The settings of a backend: the [`RuntimeConfig`] and what the backend derives from the host.
///
/// Tests set the fields that `RuntimeConfig` does not expose.
#[cfg_attr(not(feature = "llvm"), allow(dead_code))]
#[derive(Clone, derive_more::Debug)]
pub(crate) struct BackendConfig {
    /// The tier config that the backend was built with, which decides when code is compiled and
    /// bounds the compiled code.
    pub(crate) tier: TierConfig,

    /// The compile pool and cache settings.
    pub(crate) limits: Limits,

    /// Name for the backend thread.
    pub(crate) thread_name: String,

    /// Artifact store for AOT artifacts.
    #[debug(skip)]
    pub(crate) store: Option<Arc<dyn ArtifactStore>>,

    /// Tuning knobs.
    pub(crate) tuning: Tuning,

    /// Base directory for compiler debug dumps.
    pub(crate) dump_dir: Option<PathBuf>,

    /// Enable debug assertions in compiled code.
    pub(crate) debug_assertions: bool,

    /// Collapse every JIT failure path to a single `OutOfGas` instruction result.
    pub(crate) single_error: bool,

    /// Disable the block deduplication pass.
    pub(crate) no_dedup: bool,

    /// Disable the dead store elimination pass.
    pub(crate) no_dse: bool,

    /// Gas parameters for compile-time gas folding, or `None` for those of each key's spec.
    pub(crate) gas_params: Option<GasParams>,

    /// Host ABI used by in-process compiled code.
    pub(crate) host: HostConfig,

    /// AOT mode: requests for compiled code compile AOT artifacts instead of JIT code.
    pub(crate) aot: bool,

    /// Where JIT compilation work runs.
    pub(crate) jit_mode: JitMode,

    /// Helper executable used when `jit_mode` is [`JitMode::OutOfProcess`].
    pub(crate) jit_helper_path: Option<PathBuf>,
}

impl BackendConfig {
    /// Derives the config of a backend for hosts like `exec`, whose gas schedule and opcode table
    /// the compiled code follows.
    pub(crate) fn for_config<T: EvmTypesHost>(
        config: RuntimeConfig,
        exec: &ExecutionConfig<T>,
    ) -> eyre::Result<Self> {
        let base = Version::base(exec.base_spec_id()).gas_params;
        let gas_params = (exec.version().gas_params != base).then_some(exec.version().gas_params);
        let store = config
            .aot
            .then(|| {
                RuntimeArtifactStore::new().map(|store| Arc::new(store) as Arc<dyn ArtifactStore>)
            })
            .transpose()?;
        Ok(Self {
            tier: config.tier,
            limits: Limits {
                compile_mode: config.compile_mode,
                worker_count: config.worker_count,
                worker_queue_capacity: config.worker_queue_capacity,
                max_pending_jobs: config.max_pending_jobs,
                code_cache_bytes: config.code_cache_bytes,
                idle_evict: config.idle_evict,
                eviction_sweep_interval: config.eviction_sweep_interval,
                compile_timeout: config.compile_timeout,
                sync_compile_timeout: config.sync_compile_timeout,
            },
            store,
            tuning: Tuning {
                jit_helper_memory_limit_bytes: config.helper_memory_limit_bytes,
                jit_helper_cpu_count: config.helper_cpu_count,
                jit_opt_level: config.opt_level,
                aot_opt_level: config.opt_level,
                ..Default::default()
            },
            dump_dir: config.dump_dir,
            debug_assertions: config.debug,
            single_error: config.single_error,
            gas_params,
            host: HostConfig::for_config(exec),
            aot: config.aot,
            jit_mode: config.mode,
            jit_helper_path: config.helper_path,
            ..Self::default()
        })
    }
}

/// The kind of compilation that was performed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompilationKind {
    /// JIT compilation (in-memory function pointer).
    Jit,
    /// AOT compilation (relocatable object artifact).
    Aot,
}

/// Where compilation work runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JitMode {
    /// Compile on background threads in this process.
    #[default]
    InProcess,
    /// Compile in a helper process and link the result into this process.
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

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            tier: TierConfig { compile: false, ..TierConfig::reth() },
            limits: Limits::default(),
            thread_name: "evm2-jit-backend".into(),
            store: None,
            tuning: Tuning::default(),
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
        }
    }
}

/// Tuning knobs that are not tier knobs.
#[cfg_attr(not(feature = "llvm"), allow(dead_code))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tuning {
    /// Capacity of the channel between API callers and the backend.
    pub(crate) channel_capacity: usize,

    /// Timeout for joining the backend thread during shutdown.
    pub(crate) shutdown_timeout: Duration,

    /// Maximum address space for the out-of-process JIT helper, in bytes. `0` is no limit.
    pub(crate) jit_helper_memory_limit_bytes: u64,

    /// Maximum CPU count for the out-of-process JIT helper. `0` is no limit.
    pub(crate) jit_helper_cpu_count: usize,

    /// Optimization level for JIT compilation.
    pub(crate) jit_opt_level: OptimizationLevel,

    /// Optimization level for AOT compilation.
    pub(crate) aot_opt_level: OptimizationLevel,

    /// Number of compilations before recycling the compiler to reclaim accumulated memory. `0` is
    /// never.
    pub(crate) compiler_recycle_threshold: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            channel_capacity: 4096,
            shutdown_timeout: Duration::from_secs(5),
            jit_helper_memory_limit_bytes: 0,
            jit_helper_cpu_count: 0,
            jit_opt_level: OptimizationLevel::default(),
            aot_opt_level: OptimizationLevel::default(),
            compiler_recycle_threshold: 1000,
        }
    }
}

/// Opcode table of the host's execution config, which compiled code must match.
#[cfg_attr(not(feature = "llvm"), allow(dead_code))]
#[derive(Clone, Debug)]
pub(crate) struct HostOpcodes {
    pub(crate) view: Arc<OpcodeView>,
    /// Address of the `&'static OpcodeConfig<T>` the table was read from.
    pub(crate) config: usize,
}

/// Immutable type identity and layout for an in-process JIT host.
#[cfg_attr(not(feature = "llvm"), allow(dead_code))]
#[derive(Clone, Debug)]
pub(crate) struct HostConfig {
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
    pub(crate) fn for_types<T: EvmTypesHost>() -> Self {
        let type_id = TypeId::of::<T>();
        Self {
            type_id,
            layout: HostLayout::for_types::<T>(),
            opcodes: None,
            symbol_suffix: None,
            resolver: (type_id != TypeId::of::<BaseEvmTypes>()).then_some(Builtin::addr::<T>),
        }
    }

    /// Selects the interpreter layout and builtins for `T`, and the opcode table of `config` unless
    /// it is the base table of its spec.
    ///
    /// Compiled code runs only frames whose execution config has this opcode table: it charges
    /// the table's static gas, and runs the host's own instruction for overridden `SSTORE`,
    /// `SLOAD` and other builtin-backed opcodes. Contracts that use opcodes the host adds or
    /// overrides in any other way stay on the interpreter.
    pub(crate) fn for_config<T: EvmTypesHost>(config: &ExecutionConfig<T>) -> Self {
        let mut host = Self::for_types::<T>();
        if !config.has_base_opcode_table() {
            host.opcodes = Some(HostOpcodes {
                view: Arc::new(config.opcode_view()),
                config: config.opcode_config() as *const OpcodeConfig<T> as usize,
            });
        }
        host
    }

    pub(crate) const fn is_default(&self) -> bool {
        self.resolver.is_none() && self.opcodes.is_none()
    }

    /// Replaces builtin addresses for a chain-specific instruction implementation.
    ///
    /// # Safety
    /// Every address must match the selected host type and the corresponding builtin's C ABI.
    #[cfg(all(test, feature = "llvm"))]
    pub(crate) unsafe fn with_resolver(mut self, resolver: fn(Builtin) -> usize) -> Self {
        self.resolver = Some(resolver);
        self
    }
}
