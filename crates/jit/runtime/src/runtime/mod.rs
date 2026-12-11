//! Runtime JIT backend: a compile service and code store for compiled code.
//!
//! The tier policy of `evm2` decides which code is hot enough to compile: this runtime counts
//! nothing. A [`JitBackend`] compiles what its runner asks for on a worker pool and keeps the
//! result in a resident map.

use crate::eyre::{self, WrapErr};
use alloy_primitives::Bytes;
use backend::{Command, CompileJitRequest, JitObjectLinker, JobMap, JobPhase, ResidentMap};
use crossbeam_channel as chan;
use evm2::tier::TierConfig;
use stats::RuntimeStats;
use std::{
    ops::ControlFlow,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};
use worker::SyncNotifier;

#[cfg(test)]
use alloy_primitives::B256;
#[cfg(test)]
use backend::PrepareAotRequest;
#[cfg(all(test, feature = "llvm"))]
use evm2::SpecId;

mod api;
#[cfg(test)]
pub(crate) use api::AotRequest;
#[cfg(all(test, feature = "llvm"))]
pub(crate) use api::ProgramKind;
pub(crate) use api::{CompileStatus, CompiledProgram};

mod config;
pub(crate) use config::BackendConfig;
pub use config::{CompileMode, JitMode, RuntimeConfig};
#[cfg(all(test, feature = "llvm"))]
pub(crate) use config::{HostConfig, Limits};

mod backend;

mod stats;
pub use stats::RuntimeStatsSnapshot;

mod storage;
#[cfg(all(test, feature = "llvm"))]
pub(crate) use storage::RuntimeArtifactStore;
pub(crate) use storage::{ArtifactKey, RuntimeCacheKey};
#[cfg(test)]
pub(crate) use storage::{ArtifactManifest, ArtifactStore, StoredArtifact};

#[cfg(all(feature = "llvm", unix))]
mod out_of_process;

mod worker;

/// Runs the out-of-process JIT helper if this process was launched as one.
///
/// Returns [`ControlFlow::Break`] after the helper request has been handled and
/// the caller should exit immediately. Normal application startup should
/// continue on [`ControlFlow::Continue`].
pub fn maybe_run_jit_helper() -> eyre::Result<ControlFlow<()>> {
    #[cfg(all(feature = "llvm", unix))]
    {
        out_of_process::maybe_run_jit_helper()
    }
    #[cfg(not(all(feature = "llvm", unix)))]
    {
        if std::env::var_os("EVM2_JIT_HELPER").is_some() {
            eyre::bail!("out-of-process JIT helper is only available on Unix with LLVM");
        }
        Ok(ControlFlow::Continue(()))
    }
}

#[cfg(test)]
pub(crate) mod tests;

/// State shared between [`JitBackend`] (via [`BackendInner`]) and the backend
/// thread.
///
/// Held by the backend thread as `Arc<BackendShared>`. Crucially, the backend
/// thread does NOT hold an `Arc<BackendInner>` — that would create a reference
/// cycle since `BackendInner::Drop` is what signals the thread to stop. Keeping
/// thread-lifecycle fields outside this struct lets `BackendInner` drop (and
/// trigger shutdown) as soon as the last `JitBackend` clone is released.
#[derive(derive_more::Debug)]
pub(crate) struct BackendShared {
    /// Shared resident compiled map.
    #[debug(skip)]
    resident: ResidentMap,
    /// Keys that are not resident and have a compile request, which runners read to tell a
    /// pending request from a failed one.
    #[debug(skip)]
    jobs: JobMap,
    /// The eviction epoch, which advances on each sweep. Runners store it into the programs they
    /// run.
    epoch: AtomicU32,
    /// Number of active out-of-process helper pauses.
    pause_depth: AtomicUsize,
    /// Shared stats counters.
    #[debug(skip)]
    stats: Arc<RuntimeStats>,
}

/// Inner state for [`JitBackend`]. Owns the backend thread lifecycle.
#[derive(derive_more::Debug)]
pub(crate) struct BackendInner {
    /// State shared with the backend thread.
    shared: Arc<BackendShared>,
    /// Global enable flag.
    enabled: AtomicBool,
    /// Whether the backend thread has been spawned and is draining the command channel.
    started: AtomicBool,
    /// The tier config the backend was built with.
    tier: TierConfig,
    /// The compile pool and cache settings.
    limits: config::Limits,
    /// What tells programs of this backend from those of others in a `CompiledCode`: never
    /// reused, unlike the address of this allocation.
    owner: usize,
    host: config::HostConfig,
    gas_params: Option<evm2::version::GasParams>,
    /// Bounded channel for commands (compile_jit, prepare_aot, clears, shutdown).
    #[debug(skip)]
    tx: chan::Sender<Command>,
    /// Backend thread + done signal. `None` after shutdown.
    #[debug(skip)]
    thread: std::sync::Mutex<Option<BackendThread>>,
    /// Shutdown timeout.
    shutdown_timeout: Duration,
    /// State for lazily spawning the backend thread.
    #[debug(skip)]
    lazy_spawn: std::sync::Mutex<Option<LazySpawnState>>,
}

/// Returns an owner id that no other backend of this process has.
fn next_owner() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// State kept around for lazily spawning the backend thread.
struct LazySpawnState {
    rx: chan::Receiver<Command>,
    config: BackendConfig,
}

/// Backend thread handle and its completion signal.
struct BackendThread {
    handle: std::thread::JoinHandle<eyre::Result<()>>,
    done_rx: chan::Receiver<()>,
}

/// JIT compilation service and code store.
///
/// Created via [`JitBackend::new`]. This type is cheaply cloneable (backed by `Arc`).
/// All clones share the same backend thread, resident map, and statistics.
#[derive(Clone, Debug)]
pub struct JitBackend {
    inner: Arc<BackendInner>,
}

/// Keeps the helper process of a [`JitBackend`] paused until it drops, see
/// [`JitBackend::pause`].
#[derive(Debug)]
#[must_use = "the pause ends when the guard drops"]
pub struct PauseGuard {
    backend: JitBackend,
}

impl Drop for PauseGuard {
    fn drop(&mut self) {
        self.backend.resume_one();
    }
}

impl JitBackend {
    /// Creates a backend that compiles for hosts like `exec`: the compiled code follows the type
    /// layout, builtins, gas schedule and opcode table of that execution config, and the runner
    /// leaves frames of any other schedule or table to the interpreter.
    ///
    /// Spawns the backend thread and workers unless
    /// [`compile`](TierConfig::compile) is off, in which case the backend
    /// compiles nothing and its runner runs only the interpreter.
    pub fn new<T: evm2::EvmTypesHost>(
        config: RuntimeConfig,
        exec: &evm2::ExecutionConfig<T>,
    ) -> eyre::Result<Self> {
        Self::from_config(BackendConfig::for_config(config, exec)?)
    }

    /// Returns the runner that runs the compiled code of this backend, to set on each EVM with
    /// [`Evm::set_interpreter_runner`](evm2::Evm::set_interpreter_runner). The EVM then applies
    /// the [`TierConfig`] of this backend.
    #[inline]
    pub fn runner(&self) -> crate::evm2_evm::JitInterpreterRunner {
        crate::evm2_evm::JitInterpreterRunner::new(self.clone())
    }

    /// Pauses the helper process that compiles, until the returned guard and every other one drops.
    ///
    /// Compiled code still runs, and requests still queue. Pausing is a scheduling signal for
    /// moments when the machine has no CPU to spare for compiling, such as validating a payload.
    /// In in-process mode, and in
    /// [`CompileMode::Blocking`] mode, where the caller
    /// itself waits on compilation, the pause is only counted: [`stats`](Self::stats) reports it.
    ///
    /// Never blocks: if the backend thread is not running or its command channel is full, the
    /// signal is dropped and counted in
    /// [`commands_dropped`](RuntimeStatsSnapshot::commands_dropped).
    pub fn pause(&self) -> PauseGuard {
        if self.inner.shared.pause_depth.fetch_add(1, Ordering::Relaxed) == 0 {
            self.try_send_control(Command::Pause);
        }
        PauseGuard { backend: self.clone() }
    }

    pub(crate) fn from_config(config: BackendConfig) -> eyre::Result<Self> {
        #[cfg(not(unix))]
        if config.jit_mode == JitMode::OutOfProcess {
            eyre::bail!("out-of-process JIT is only available on Unix");
        }
        eyre::ensure!(!config.aot || config.store.is_some(), "AOT mode requires an artifact store");
        eyre::ensure!(
            !config.aot || config.jit_mode != JitMode::OutOfProcess,
            "AOT mode does not support out-of-process compilation"
        );

        eyre::ensure!(
            config.host.is_default() || (!config.aot && config.store.is_none()),
            "custom hosts require JIT without an artifact store"
        );
        let enabled = config.tier.compile;
        let (tx, rx) = chan::bounded::<Command>(config.tuning.channel_capacity);
        let shared = Arc::new(BackendShared {
            resident: ResidentMap::default(),
            jobs: JobMap::default(),
            epoch: AtomicU32::new(0),
            pause_depth: AtomicUsize::new(0),
            stats: Arc::new(RuntimeStats::default()),
        });
        let this = Self {
            inner: Arc::new(BackendInner {
                shared,
                enabled: AtomicBool::new(false),
                started: AtomicBool::new(false),
                tier: config.tier,
                limits: config.limits,
                owner: next_owner(),
                host: config.host.clone(),
                gas_params: config.gas_params,
                tx,
                thread: std::sync::Mutex::new(None),
                shutdown_timeout: config.tuning.shutdown_timeout,
                lazy_spawn: std::sync::Mutex::new(Some(LazySpawnState { rx, config })),
            }),
        };
        this.set_enabled(enabled)?;
        Ok(this)
    }

    /// Counts a frame that ran compiled code.
    #[inline]
    pub(crate) fn count_compiled_run(&self) {
        self.inner.shared.stats.compiled_runs.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a frame that ran on the interpreter because the runtime could not run it.
    pub(crate) fn count_interpreter_fallback(&self) {
        self.inner.shared.stats.interpreter_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    /// Checks that generated code uses the field layout of the interpreter type `T`.
    #[inline]
    pub(crate) fn supports_host_type<T: evm2::EvmTypesHost>(&self) -> bool {
        self.inner.host.type_id == std::any::TypeId::of::<T>()
    }

    /// Checks that generated code matches the interpreter type, gas schedule, and opcode table.
    ///
    /// An enabled backend counts a rejection as an interpreter fallback and logs the reason,
    /// because the caller then runs every frame on the interpreter. Compiled code is not keyed
    /// by gas schedule, so a host whose schedule differs from the backend's is never compiled
    /// for.
    pub(crate) fn supports_host<T: evm2::EvmTypesHost>(
        &self,
        config: &evm2::ExecutionConfig<T>,
    ) -> bool {
        let Some(reason) = self.host_mismatch(config) else { return true };
        if self.enabled() {
            self.count_interpreter_fallback();
            warn!(
                spec_id = ?config.base_spec_id(),
                reason,
                "host unsupported, running the interpreter",
            );
        }
        false
    }

    /// Returns why generated code does not match `config`, or `None` if it does.
    pub(crate) fn host_mismatch<T: evm2::EvmTypesHost>(
        &self,
        config: &evm2::ExecutionConfig<T>,
    ) -> Option<&'static str> {
        if !self.supports_host_type::<T>() {
            return Some("host type differs from the one the backend was built for");
        }
        let gas_params = self
            .inner
            .gas_params
            .as_ref()
            .unwrap_or(&evm2::Version::base(config.base_spec_id()).gas_params);
        if config.version().gas_params != *gas_params {
            return Some("gas schedule differs from the one the backend compiles with");
        }
        if !self.opcodes_match(config) {
            return Some("opcode table differs from the one the backend compiles with");
        }
        None
    }

    /// Checks the active opcode config against the host's opcode table.
    fn opcodes_match<T: evm2::EvmTypesHost>(&self, config: &evm2::ExecutionConfig<T>) -> bool {
        match &self.inner.host.opcodes {
            None => config.has_base_opcode_table(),
            Some(opcodes) => {
                // SAFETY: The caller checked that the host type is `T`, so `opcodes.config` is a
                // `&'static OpcodeConfig<T>`.
                config
                    .opcode_config()
                    .same_table(unsafe { &*(opcodes.config as *const evm2::OpcodeConfig<T>) })
            }
        }
    }

    /// Returns where the compilation of `key` is: its resident program, or whether a request is
    /// pending or failed. Reads the resident map and the job map only.
    #[inline]
    pub(crate) fn status(&self, key: &RuntimeCacheKey) -> CompileStatus {
        let shared = &*self.inner.shared;
        if let Some(program) = shared.resident.get(key) {
            return CompileStatus::Ready(Arc::clone(&program));
        }
        match shared.jobs.get(key).as_deref() {
            Some(JobPhase::Queued | JobPhase::Working) => CompileStatus::Pending,
            Some(JobPhase::Failed) => CompileStatus::Failed,
            None => CompileStatus::Absent,
        }
    }

    /// Returns the compiled program of `code_hash` for `spec_id`, if it is resident.
    #[cfg(all(test, feature = "llvm"))]
    pub(crate) fn get_compiled(
        &self,
        code_hash: B256,
        spec_id: SpecId,
    ) -> Option<Arc<CompiledProgram>> {
        let key = RuntimeCacheKey { code_hash, spec_id };
        self.inner.shared.resident.get(&key).map(|entry| Arc::clone(&entry))
    }

    /// Returns what tells programs of this backend from those of others in a
    /// [`CompiledCode`](evm2::tier::CompiledCode).
    #[inline]
    pub(crate) fn owner(&self) -> usize {
        self.inner.owner
    }

    /// Returns the eviction epoch, which advances on each sweep. A runner that runs a program
    /// stores it into [`CompiledProgram::last_used`], which keeps the program from idle eviction.
    #[inline]
    pub(crate) fn epoch(&self) -> u32 {
        self.inner.shared.epoch.load(Ordering::Relaxed)
    }

    /// Returns the tier config that this backend was built with.
    #[inline]
    pub(crate) fn tier_config(&self) -> &TierConfig {
        &self.inner.tier
    }

    /// Asks for the compilation of `code`, unless a request for the key is pending or failed, and
    /// returns whether a request is pending afterwards.
    ///
    /// Never blocks: if the command channel is full or the backend is not running, the request is
    /// dropped and counted in [`commands_dropped`](RuntimeStatsSnapshot::commands_dropped), and the
    /// caller may ask again later. The backend dedups requests, drops those that exceed the
    /// pending-job cap, and compiles AOT instead of JIT in AOT mode.
    pub(crate) fn compile_jit(&self, key: RuntimeCacheKey, code: Bytes) -> bool {
        let shared = &*self.inner.shared;
        if !self.ensure_started_for_enqueue() {
            return false;
        }
        match shared.jobs.entry(key) {
            dashmap::Entry::Occupied(job) => return *job.get() != JobPhase::Failed,
            dashmap::Entry::Vacant(job) => {
                job.insert(JobPhase::Queued);
            }
        }
        let cmd = Command::CompileJit(CompileJitRequest {
            key,
            bytecode: code,
            sync_notifier: SyncNotifier::none(),
        });
        if self.inner.tx.try_send(cmd).is_err() {
            shared.jobs.remove(&key);
            shared.stats.commands_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Asks for the compilation of `code` and blocks until it completes.
    ///
    /// Returns `Ok(())` when the compiled function is available in the resident map,
    /// or when the compilation fails. Use [`status`](Self::status) to retrieve the result after
    /// this returns. Waits at most [`sync_compile_timeout`](RuntimeConfig::sync_compile_timeout).
    pub(crate) fn compile_jit_sync(&self, key: RuntimeCacheKey, code: Bytes) -> eyre::Result<()> {
        self.ensure_started()?;
        let (tx, rx) = chan::bounded(1);
        let cmd = Command::CompileJit(CompileJitRequest {
            key,
            bytecode: code,
            sync_notifier: SyncNotifier::new(tx),
        });
        self.inner.tx.send(cmd).map_err(|_| eyre::eyre!("backend channel closed"))?;
        self.recv_compile_completion(&rx)
    }

    fn recv_compile_completion(&self, rx: &chan::Receiver<()>) -> eyre::Result<()> {
        match rx.recv_timeout(self.inner.limits.sync_compile_timeout) {
            Ok(()) => Ok(()),
            Err(chan::RecvTimeoutError::Timeout) => {
                eyre::bail!("timed out waiting for compilation to complete");
            }
            Err(chan::RecvTimeoutError::Disconnected) => {
                eyre::bail!("backend shut down before compilation completed");
            }
        }
    }

    /// Enqueues a single AOT preparation request.
    ///
    /// Compilation happens asynchronously on the worker pool. The resulting artifact is
    /// persisted via [`ArtifactStore::store`] and loaded into the resident map.
    /// May block during startup or when the command channel is full. If startup fails,
    /// the request is dropped and a warning is logged.
    #[cfg(test)]
    pub(crate) fn prepare_aot(&self, req: AotRequest) {
        self.prepare_aot_batch(vec![req]);
    }

    /// Enqueues a single AOT preparation request and blocks until it completes.
    ///
    /// Returns `Ok(())` when the preparation attempt completed, whether it
    /// succeeded or failed. Use [`get_compiled`](Self::get_compiled) to retrieve
    /// the result after this returns.
    #[cfg(all(test, feature = "llvm"))]
    pub(crate) fn prepare_aot_sync(&self, req: AotRequest) -> eyre::Result<()> {
        self.prepare_aot_batch_sync(vec![req])
    }

    /// Enqueues a batch of AOT preparation requests.
    ///
    /// Blocks if the command channel is full to guarantee delivery. If the backend
    /// could not be started, the requests are dropped and a warning is logged.
    #[cfg(test)]
    pub(crate) fn prepare_aot_batch(&self, reqs: Vec<AotRequest>) {
        if !self.ensure_started_for_enqueue() {
            return;
        }
        let owned: Vec<PrepareAotRequest> = reqs
            .into_iter()
            .map(|r| PrepareAotRequest {
                key: RuntimeCacheKey { code_hash: r.code_hash, spec_id: r.spec_id },
                bytecode: r.code,
                sync_notifier: SyncNotifier::none(),
            })
            .collect();
        let cmd = Command::PrepareAot(owned);
        let _ = self.inner.tx.send(cmd);
    }

    /// Enqueues a batch of AOT preparation requests and blocks until they complete.
    ///
    /// Returns `Ok(())` when all preparation attempts completed, whether they
    /// succeeded or failed. Use [`get_compiled`](Self::get_compiled) to retrieve
    /// the results after this returns.
    #[cfg(all(test, feature = "llvm"))]
    pub(crate) fn prepare_aot_batch_sync(&self, reqs: Vec<AotRequest>) -> eyre::Result<()> {
        self.ensure_started()?;
        if reqs.is_empty() {
            return Ok(());
        }

        let (tx, rx) = chan::bounded(reqs.len());
        let owned: Vec<PrepareAotRequest> = reqs
            .into_iter()
            .map(|r| PrepareAotRequest {
                key: RuntimeCacheKey { code_hash: r.code_hash, spec_id: r.spec_id },
                bytecode: r.code,
                sync_notifier: SyncNotifier::new(tx.clone()),
            })
            .collect();
        let completions = owned.len();
        let cmd = Command::PrepareAot(owned);
        self.inner.tx.send(cmd).map_err(|_| eyre::eyre!("backend channel closed"))?;
        for _ in 0..completions {
            self.recv_compile_completion(&rx)?;
        }
        Ok(())
    }

    /// Clears the in-memory resident compiled map.
    ///
    /// All compiled programs are removed from the map. Active references
    /// held by callers remain valid until dropped.
    ///
    /// Before startup, clears the map in place instead of queueing an undrained command.
    /// May block waiting for startup or for space in the running backend's command channel.
    #[cfg(test)]
    pub(crate) fn clear_resident(&self) {
        self.send_clear(Command::ClearResident);
    }

    /// Clears persisted artifacts from the artifact store.
    ///
    /// Before startup, clears the store in place instead of queueing an undrained command.
    /// May block on store I/O, startup, or the running backend's command channel.
    #[cfg(test)]
    pub(crate) fn clear_persisted(&self) {
        self.send_clear(Command::ClearPersisted);
    }

    /// Clears both the resident map and persisted artifacts.
    ///
    /// Before startup, clears both in place instead of queueing an undrained command.
    /// May block on store I/O, startup, or the running backend's command channel.
    #[cfg(test)]
    pub(crate) fn clear_all(&self) {
        self.send_clear(Command::ClearAll);
    }

    /// Returns whether callers wait for each compilation.
    pub(crate) fn blocking(&self) -> bool {
        self.inner.limits.blocking()
    }

    /// Returns whether the runtime is enabled.
    pub(crate) fn enabled(&self) -> bool {
        self.inner.enabled.load(Ordering::Relaxed)
    }

    /// Ends one pause, and resumes the helper once all pauses have ended.
    ///
    /// Delivery is best-effort and never blocks, like [`pause`](Self::pause).
    fn resume_one(&self) {
        if self
            .inner
            .shared
            .pause_depth
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |depth| Some(depth.saturating_sub(1)))
            .is_ok_and(|depth| depth == 1)
        {
            self.try_send_control(Command::Resume);
        }
    }

    /// Sends a best-effort control command without ever blocking the caller.
    ///
    /// The command channel is bounded, so a plain `send` can block. Pause/resume are issued on
    /// the caller's block-validation critical path and must never block there:
    ///
    /// - If the backend thread has not been started (the runtime was constructed but compilation
    ///   was never enabled), nothing drains the channel. Queued commands would only accumulate
    ///   until the channel fills and `send` blocks the caller forever, so the send is skipped
    ///   entirely — there is no helper to pause anyway.
    /// - In blocking mode the caller waits on the helper, so stopping it would hang lookups until
    ///   resume; the command is skipped.
    /// - If the channel is full, the command is dropped and recorded in
    ///   [`commands_dropped`](RuntimeStatsSnapshot::commands_dropped). Pause/resume signals are
    ///   idempotent and re-issued on the next pause cycle, so a dropped command self-heals.
    fn try_send_control(&self, cmd: Command) {
        if self.blocking() || !self.inner.started.load(Ordering::Relaxed) {
            return;
        }
        if self.inner.tx.try_send(cmd).is_err() {
            self.inner.shared.stats.commands_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Sets whether the runtime is enabled, spawning the backend thread on first enable.
    ///
    /// When `enabled` is `true` and the backend thread has not been spawned yet, this
    /// lazily starts it using the config provided at construction time.
    pub(crate) fn set_enabled(&self, enabled: bool) -> eyre::Result<()> {
        debug!(enabled, "set_enabled");
        if enabled {
            self.ensure_started()?;
        }
        self.inner.enabled.store(enabled, Ordering::Relaxed);
        Ok(())
    }

    /// Returns a point-in-time snapshot of runtime statistics.
    pub fn stats(&self) -> RuntimeStatsSnapshot {
        self.inner.stats()
    }

    /// Spawns the backend thread if it hasn't been started yet.
    fn ensure_started(&self) -> eyre::Result<()> {
        self.ensure_started_with(std::thread::Builder::new())
    }

    fn ensure_started_with(&self, builder: std::thread::Builder) -> eyre::Result<()> {
        let mut guard = self.inner.lazy_spawn.lock().unwrap();
        let Some(lazy) = guard.take() else {
            return Ok(());
        };

        let LazySpawnState { rx, config } = lazy;

        debug!(
            blocking = config.limits.blocking(),
            workers = config.limits.workers(),
            jit_mode = ?config.jit_mode,
            channel_capacity = config.tuning.channel_capacity,
            "spawning backend thread",
        );

        // Preload AOT artifacts into the already-allocated resident map.
        match Self::preload_aot(&config) {
            Ok(entries) => {
                for (key, prog) in entries {
                    self.inner.shared.resident.insert(key, prog);
                }
            }
            Err(e) => {
                // Restore lazy_spawn so a subsequent attempt can retry.
                *guard = Some(LazySpawnState { rx, config });
                return Err(e);
            }
        }

        let (done_tx, done_rx) = chan::bounded::<()>(1);
        let shared = Arc::clone(&self.inner.shared);
        let backend_rx = rx.clone();
        let backend_config = config.clone();

        let thread = match builder
            .name(config.thread_name.clone())
            .spawn(move || {
                let result = backend::run(shared, backend_rx, backend_config);
                let _ = done_tx.send(());
                result
            })
            .wrap_err("failed to spawn backend thread")
        {
            Ok(thread) => thread,
            Err(error) => {
                *guard = Some(LazySpawnState { rx, config });
                return Err(error);
            }
        };

        *self.inner.thread.lock().unwrap() = Some(BackendThread { handle: thread, done_rx });
        self.inner.started.store(true, Ordering::Relaxed);
        drop(guard);
        Ok(())
    }

    /// Preloads AOT artifacts from the store as `Arc<CompiledProgram>`s ready to insert.
    ///
    /// Skips entries that do not match the key this backend would persist and probe for their
    /// runtime key. They stay in the store, since another configuration may still use them.
    fn preload_aot(
        config: &BackendConfig,
    ) -> eyre::Result<Vec<(RuntimeCacheKey, Arc<CompiledProgram>)>> {
        let Some(store) = config.store.as_deref() else {
            debug!("no artifact store configured, skipping AOT preload");
            return Ok(Vec::new());
        };

        let span = info_span!("aot_preload");
        let _enter = span.enter();

        let artifacts = store.load_all()?;
        info!(count = artifacts.len(), "loading AOT artifacts");

        let config_hash = storage::compile_config_hash(config);
        let mut linker = JitObjectLinker::new(config.host.resolver);
        let mut out: Vec<(RuntimeCacheKey, Arc<CompiledProgram>)> =
            Vec::with_capacity(artifacts.len());
        let mut loaded = 0u64;
        let mut failed = 0u64;
        let mut skipped = 0u64;

        for (artifact_key, stored) in artifacts {
            let key = artifact_key.runtime;
            let expected = ArtifactKey::llvm(key, config.tuning.aot_opt_level, config_hash);
            if artifact_key != expected || stored.manifest.artifact_key != artifact_key {
                debug!(
                    ?artifact_key,
                    manifest_key = ?stored.manifest.artifact_key,
                    ?expected,
                    "artifact key mismatch, skipping",
                );
                skipped += 1;
                continue;
            }

            match linker.link_stored(key, &stored, 0) {
                Ok(program) => {
                    out.push((key, Arc::new(program)));
                    loaded += 1;
                }
                Err(e) => {
                    warn!(
                        code_hash = %artifact_key.runtime.code_hash,
                        error = %e,
                        "failed to load artifact, skipping",
                    );
                    failed += 1;
                }
            }
        }

        info!(loaded, failed, skipped, "AOT preload complete");
        Ok(out)
    }

    /// Applies a clear before startup, or queues it after the backend takes ownership.
    /// The startup lock serializes this decision with AOT preload and thread creation.
    #[cfg(test)]
    fn send_clear(&self, command: Command) {
        let guard = self.inner.lazy_spawn.lock().unwrap();
        let Some(lazy) = guard.as_ref() else {
            drop(guard);
            let _ = self.inner.tx.send(command);
            return;
        };

        if matches!(command, Command::ClearResident | Command::ClearAll) {
            self.inner.shared.resident.clear();
        }
        if matches!(command, Command::ClearPersisted | Command::ClearAll)
            && let Some(store) = lazy.config.store.as_deref()
            && let Err(error) = store.clear()
        {
            warn!(%error, "failed to clear artifact store");
        }
    }

    /// Starts the backend before enqueueing a command, logging startup failures.
    /// Failed startup retains an undrained receiver, so callers must not send to the
    /// bounded command channel until startup succeeds.
    fn ensure_started_for_enqueue(&self) -> bool {
        if let Err(err) = self.ensure_started() {
            warn!(%err, "failed to start JIT backend, dropping command");
            return false;
        }
        true
    }
}

impl BackendShared {
    /// Returns a point-in-time snapshot of runtime statistics.
    ///
    /// `command_queue_len` is omitted because the command channel sender lives
    /// on [`BackendInner`], not [`BackendShared`].
    pub(crate) fn stats(&self) -> RuntimeStatsSnapshot {
        self.stats.snapshot(stats::RuntimeStatsGauges {
            resident_entries: self.resident.len() as u64,
            command_queue_len: 0,
        })
    }
}

impl BackendInner {
    /// Returns a point-in-time snapshot of runtime statistics.
    pub(crate) fn stats(&self) -> RuntimeStatsSnapshot {
        let mut snap = self.shared.stats();
        snap.command_queue_len = self.tx.len() as u64;
        snap.paused = self.shared.pause_depth.load(Ordering::Relaxed) != 0;
        snap
    }

    fn shutdown(&self) -> eyre::Result<()> {
        debug!("shutting down JIT backend");
        if let Some(ct) = self.thread.lock().unwrap().take() {
            // Ignoring send error — backend may already be gone.
            let _ = self.tx.send(Command::Shutdown);

            // Wait for the thread to signal completion, with a timeout.
            match ct.done_rx.recv_timeout(self.shutdown_timeout) {
                Ok(()) | Err(chan::RecvTimeoutError::Disconnected) => {}
                Err(chan::RecvTimeoutError::Timeout) => {
                    eyre::bail!(
                        "backend thread did not exit within timeout ({:?})",
                        self.shutdown_timeout
                    );
                }
            }

            // Thread signaled done, join should return immediately.
            ct.handle.join().map_err(|_| eyre::eyre!("backend thread panicked"))??;
        }
        Ok(())
    }
}

impl Drop for BackendInner {
    fn drop(&mut self) {
        if let Err(err) = self.shutdown() {
            warn!(%err, "failed to shutdown JIT backend");
        }
    }
}
