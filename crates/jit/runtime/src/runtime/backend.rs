use crate::{
    EvmCompilerFn,
    eyre::{self, WrapErr},
    runtime::{
        api::{CompiledProgram, ProgramKind},
        config::{BackendConfig, CompilationKind, Limits, Tuning},
        storage::{
            ArtifactKey, ArtifactManifest, ArtifactStore, RuntimeCacheKey, StoredArtifact,
            compile_config_hash,
        },
        worker::{
            AotSuccess, CompileJob, JitCodeBacking, JitObjectSuccess, SyncNotifier, WorkerPool,
            WorkerResult, WorkerSuccess, builtin_symbol_names,
        },
    },
};
use alloy_primitives::{
    B256, Bytes, keccak256,
    map::{DefaultHashBuilder, HashMap},
};
use crossbeam_channel as chan;
use dashmap::DashMap;
use evm2::tier::TierConfig;
use quanta::Instant;
#[cfg(feature = "llvm")]
use std::ffi::CString;
use std::{
    collections::VecDeque,
    fs, mem,
    ops::ControlFlow,
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "llvm")]
use crate::llvm::jit_memory_usage;
#[cfg(feature = "llvm")]
use evm2_jit_context::RawEvmCompilerFn;

/// The resident map type: code_hash+spec_id → compiled program.
pub(crate) type ResidentMap = DashMap<RuntimeCacheKey, Arc<CompiledProgram>, DefaultHashBuilder>;

/// Where the compilation of a key that has no resident program is, as runners see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JobPhase {
    /// A caller sent a request that the backend has not handled yet.
    Queued,
    /// A worker compiles the key.
    Working,
    /// Compiling the key failed, and the backend does not retry it until it forgets the failure.
    Failed,
}

/// The least time between two sweeps that only the memory budget causes.
const BUDGET_SWEEP_GAP: Duration = Duration::from_millis(50);

/// The map of keys that are not resident but have a compile request in some phase.
pub(crate) type JobMap = DashMap<RuntimeCacheKey, JobPhase, DefaultHashBuilder>;

/// Returns the total bytes of JIT-allocated memory via the memory plugin.
pub(crate) fn jit_total_bytes() -> usize {
    #[cfg(feature = "llvm")]
    {
        jit_memory_usage().map(|u| u.total_bytes()).unwrap_or(0)
    }
    #[cfg(not(feature = "llvm"))]
    {
        0
    }
}

#[cfg(feature = "llvm")]
pub(crate) struct JitObjectLinker {
    backend: Option<crate::EvmLlvmBackend>,
    /// Resolves the builtins of a custom host, which the helper leaves as symbols.
    resolver: Option<fn(evm2_jit_builtins::Builtin) -> usize>,
}

#[cfg(not(feature = "llvm"))]
pub(crate) struct JitObjectLinker;

#[cfg(feature = "llvm")]
impl JitObjectLinker {
    pub(crate) const fn new(resolver: Option<fn(evm2_jit_builtins::Builtin) -> usize>) -> Self {
        Self { backend: None, resolver }
    }

    fn link(
        &mut self,
        symbol_name: &str,
        object: &[u8],
        builtin_symbols: &[String],
    ) -> eyre::Result<(EvmCompilerFn, Arc<JitCodeBacking>)> {
        let backend = match &mut self.backend {
            Some(backend) => backend,
            None => self.backend.insert(crate::EvmLlvmBackend::new(false)?),
        };

        let symbol_name = CString::new(symbol_name)?;
        let builtin_symbols = builtin_symbols
            .iter()
            .map(|name| {
                // The helper suffixed the symbols with the resolver's address.
                let plain = self
                    .resolver
                    .and_then(|resolve| name.strip_suffix(&format!("_{:x}", resolve as usize)))
                    .unwrap_or(name);
                let builtin = evm2_jit_builtins::Builtin::parse(plain)
                    .ok_or_else(|| eyre::eyre!("unknown builtin symbol: {name}"))?;
                let addr = self.resolver.map_or_else(
                    || builtin.addr::<evm2::BaseEvmTypes>(),
                    |resolve| resolve(builtin),
                );
                Ok((CString::new(name.as_str())?, addr))
            })
            .collect::<eyre::Result<Vec<_>>>()?;
        let (addr, tracker, jd_guard) =
            backend.link_jit_object_in_fresh_dylib(&symbol_name, object, &builtin_symbols)?;
        let func =
            EvmCompilerFn::new(unsafe { std::mem::transmute::<usize, RawEvmCompilerFn>(addr) });
        Ok((func, Arc::new(JitCodeBacking::new(tracker, jd_guard))))
    }
}

#[cfg(not(feature = "llvm"))]
impl JitObjectLinker {
    pub(crate) const fn new(_resolver: Option<fn(evm2_jit_builtins::Builtin) -> usize>) -> Self {
        Self
    }

    fn link(
        &mut self,
        _symbol_name: &str,
        _object: &[u8],
        _builtin_symbols: &[String],
    ) -> eyre::Result<(EvmCompilerFn, Arc<JitCodeBacking>)> {
        eyre::bail!("LLVM backend not available");
    }
}

impl JitObjectLinker {
    /// Reads and links the object of a stored AOT artifact.
    pub(crate) fn link_stored(
        &mut self,
        key: RuntimeCacheKey,
        stored: &StoredArtifact,
        epoch: u32,
    ) -> eyre::Result<CompiledProgram> {
        let object = fs::read(&stored.object_path)
            .wrap_err_with(|| format!("read {:?}", stored.object_path))?;
        // The object may reference any builtin of the base host.
        let (func, backing) =
            self.link(&stored.manifest.symbol_name, &object, &builtin_symbol_names(None))?;
        Ok(CompiledProgram::new_aot(key, func, backing, epoch))
    }
}

/// Commands sent to the backend thread on the bounded command channel.
pub(crate) enum Command {
    /// Explicit request to JIT-compile a bytecode.
    CompileJit(CompileJitRequest),
    /// Explicit request to prepare AOT artifacts.
    #[cfg(test)]
    PrepareAot(Vec<PrepareAotRequest>),
    /// Clear the resident compiled map.
    #[cfg(test)]
    ClearResident,
    /// Clear persisted artifacts from the artifact store.
    #[cfg(test)]
    ClearPersisted,
    /// Clear both resident and persisted.
    #[cfg(test)]
    ClearAll,
    /// Pause out-of-process helper execution.
    Pause,
    /// Resume out-of-process helper execution.
    Resume,
    /// Shut down the backend.
    Shutdown,
}

/// An explicit JIT compilation request.
pub(crate) struct CompileJitRequest {
    /// The key to compile for.
    pub(crate) key: RuntimeCacheKey,
    /// The raw bytecode.
    pub(crate) bytecode: Bytes,
    /// Optional notifier for synchronous callers.
    pub(crate) sync_notifier: SyncNotifier,
}

/// An explicit AOT preparation request.
#[cfg(test)]
pub(crate) struct PrepareAotRequest {
    /// The key to compile for.
    pub(crate) key: RuntimeCacheKey,
    /// The raw bytecode.
    pub(crate) bytecode: Bytes,
    /// Optional notifier for synchronous callers.
    pub(crate) sync_notifier: SyncNotifier,
}

/// Per-key state tracked by the backend, for keys that have no resident program.
struct EntryState {
    /// Whether a compile of this key failed only because the helper went away under it.
    transient_failed: bool,
    /// Current phase.
    phase: EntryPhase,
    /// Sync notifiers waiting for this entry to finish compiling.
    pending_notifiers: Vec<SyncNotifier>,
}

/// Phase of a backend entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryPhase {
    /// A worker compiles the key.
    Working,
    /// A compile failed because the helper went away, which a job that crashes its helper looks
    /// like too: the next request compiles again, and a second such failure is final.
    Retry(Instant),
    /// Compilation of this kind failed at this time; the key is not retried for that kind until
    /// the entry is swept.
    Failed(Instant, CompilationKind),
}

/// All backend-thread-owned mutable state.
struct BackendState {
    /// Shared state (resident map, jobs, epoch, stats).
    inner: Arc<super::BackendShared>,
    /// Per-key tracking state (backend-only).
    entries: HashMap<RuntimeCacheKey, EntryState>,
    /// Worker pool for JIT compilation.
    workers: WorkerPool,
    /// Backend-thread-owned linker for out-of-process JIT objects.
    jit_object_linker: JitObjectLinker,
    /// Receiver for worker results.
    result_rx: chan::Receiver<WorkerResult>,
    /// Artifact store for persisted artifacts.
    store: Option<Arc<dyn ArtifactStore>>,
    /// Tuning knobs.
    tuning: Tuning,
    /// The tier config the runtime was built with.
    tier: TierConfig,
    /// The compile pool and cache settings.
    limits: Limits,
    /// Digest of the compile-time configuration, see [`compile_config_hash`].
    config_hash: B256,
    /// Whether requests compile AOT artifacts instead of JIT code.
    aot: bool,
    /// Number of keys currently in Working phase.
    pending_jobs: usize,
    /// The keys whose compile failed, oldest first, which bound the records of failures.
    failed: VecDeque<(RuntimeCacheKey, Instant)>,
    /// Whether the helper process is stopped.
    paused: bool,
    /// The last time that a sweep ran while the code was over its budget.
    last_budget_sweep: Instant,
    /// Monotonically increasing generation counter, bumped on clear/invalidation.
    generation: u64,
    /// Last time an eviction sweep was run.
    last_sweep: Instant,
}

impl BackendState {
    fn handle(&mut self, cmd: Command) -> ControlFlow<()> {
        match cmd {
            Command::CompileJit(req) => self.handle_compile_jit(req),
            #[cfg(test)]
            Command::PrepareAot(reqs) => self.handle_prepare_aot(reqs),
            #[cfg(test)]
            Command::ClearResident => self.handle_clear_resident(),
            #[cfg(test)]
            Command::ClearPersisted => self.handle_clear_persisted(),
            #[cfg(test)]
            Command::ClearAll => self.handle_clear_all(),
            Command::Pause | Command::Resume => self.apply_pause(),
            Command::Shutdown => return ControlFlow::Break(()),
        }
        ControlFlow::Continue(())
    }

    fn tick(&mut self) {
        // A pause or resume signal may have been dropped on a full channel, so the pause depth,
        // which counts the guards, is what decides.
        self.apply_pause();
        self.run_eviction_sweep();
    }

    /// Stops or continues the helper process to match the pause depth.
    ///
    /// A caller that waits on compilation, as in blocking mode, never pauses the helper.
    fn apply_pause(&mut self) {
        let paused = !self.limits.blocking() && self.inner.pause_depth.load(Ordering::Relaxed) != 0;
        if paused == self.paused {
            return;
        }
        self.paused = paused;
        if paused {
            self.workers.pause();
        } else {
            self.workers.resume();
        }
    }

    fn handle_compile_jit(&mut self, req: CompileJitRequest) {
        let kind = if self.aot { CompilationKind::Aot } else { CompilationKind::Jit };
        self.admit(kind, req.key, req.bytecode, req.sync_notifier);
    }

    #[cfg(test)]
    fn handle_prepare_aot(&mut self, reqs: Vec<PrepareAotRequest>) {
        for req in reqs {
            self.admit(CompilationKind::Aot, req.key, req.bytecode, req.sync_notifier);
        }
    }

    /// Common path of requests for JIT and AOT compilation.
    ///
    /// Handles in-flight dedup, persisted AOT probing, and worker dispatch. The request has
    /// already passed the tier policy: the caller decided that the code is hot.
    fn admit(
        &mut self,
        kind: CompilationKind,
        key: RuntimeCacheKey,
        bytecode: Bytes,
        sync_notifier: SyncNotifier,
    ) {
        // A resident JIT program still needs an AOT artifact to be persisted.
        if self
            .inner
            .resident
            .get(&key)
            .is_some_and(|p| p.kind == ProgramKind::Aot || kind == CompilationKind::Jit)
        {
            self.inner.jobs.remove(&key);
            sync_notifier.notify();
            return;
        }

        if !self.tier.compile_fits(bytecode.len()) {
            self.inner.jobs.remove(&key);
            sync_notifier.notify();
            return;
        }

        if kind == CompilationKind::Aot && self.try_load_persisted_aot(&key) {
            self.inner.jobs.remove(&key);
            sync_notifier.notify();
            return;
        }

        if let Some(entry) = self.entries.get_mut(&key) {
            match entry.phase {
                EntryPhase::Working => {
                    sync_notifier.retain_waiter(&mut entry.pending_notifiers);
                    return;
                }
                EntryPhase::Failed(_, failed_kind) if failed_kind == kind => {
                    self.inner.jobs.insert(key, JobPhase::Failed);
                    sync_notifier.notify();
                    return;
                }
                // The other kind may still succeed, and a transient failure is tried once more.
                EntryPhase::Failed(..) | EntryPhase::Retry(_) => {}
            }
        }

        if self.pending_jobs >= self.limits.max_pending_jobs {
            self.inner.jobs.remove(&key);
            sync_notifier.notify();
            return;
        }

        let prefix = match kind {
            CompilationKind::Jit => "jit",
            CompilationKind::Aot => "aot",
        };
        let opt_level = match kind {
            CompilationKind::Jit => self.tuning.jit_opt_level,
            CompilationKind::Aot => self.tuning.aot_opt_level,
        };
        let symbol = format!("{prefix}_{:x}_{:?}", key.code_hash, key.spec_id);
        let job = CompileJob {
            kind,
            key,
            bytecode,
            symbol_name: symbol,
            opt_level,
            sync_notifier,
            generation: self.generation,
        };

        match self.workers.try_send(job) {
            Ok(()) => {
                debug!(
                    code_hash = %key.code_hash,
                    spec_id = ?key.spec_id,
                    ?kind,
                    pending_jobs = self.pending_jobs + 1,
                    "dispatched compilation",
                );
                self.entries
                    .entry(key)
                    .and_modify(|entry| entry.phase = EntryPhase::Working)
                    .or_insert_with(|| EntryState {
                        transient_failed: false,
                        phase: EntryPhase::Working,
                        pending_notifiers: Vec::new(),
                    });
                self.inner.jobs.insert(key, JobPhase::Working);
                self.pending_jobs += 1;
                self.inner.stats.compilations_dispatched.fetch_add(1, Ordering::Relaxed);
            }
            Err(job) => {
                warn!(code_hash = %key.code_hash, "worker pool saturated, dropping request");
                self.inner.jobs.remove(&key);
                job.sync_notifier.notify();
            }
        }
    }

    /// Tries to load an already-persisted AOT artifact from the store into the resident map.
    /// Returns `true` if the artifact was loaded successfully.
    fn try_load_persisted_aot(&mut self, key: &RuntimeCacheKey) -> bool {
        let store = match &self.store {
            Some(s) => s,
            None => return false,
        };

        let artifact_key = self.artifact_key(*key);
        let epoch = self.epoch();

        match store.load(&artifact_key) {
            Ok(Some(stored)) if stored.manifest.artifact_key != artifact_key => {
                debug!(
                    ?artifact_key,
                    manifest_key = ?stored.manifest.artifact_key,
                    "artifact manifest key mismatch, will recompile",
                );
                false
            }
            Ok(Some(stored)) => match self.jit_object_linker.link_stored(*key, &stored, epoch) {
                Ok(program) => {
                    debug!(
                        code_hash = %key.code_hash,
                        spec_id = ?key.spec_id,
                        "loaded existing AOT artifact from store, skipping recompilation",
                    );
                    self.insert_resident(*key, Arc::new(program));
                    true
                }
                Err(e) => {
                    warn!(
                        code_hash = %key.code_hash,
                        error = %e,
                        "failed to load persisted AOT artifact, will recompile",
                    );
                    false
                }
            },
            Ok(None) => false,
            Err(e) => {
                warn!(
                    code_hash = %key.code_hash,
                    error = %e,
                    "failed to probe artifact store",
                );
                false
            }
        }
    }

    #[cfg(test)]
    fn handle_clear_resident(&mut self) {
        self.workers.cancel_in_flight();
        self.inner.resident.clear();
        self.inner.jobs.clear();
        self.failed.clear();
        // Notify any pending sync callers before clearing entries.
        for (_, entry) in self.entries.drain() {
            for n in entry.pending_notifiers {
                n.notify();
            }
        }
        // Bump generation so in-flight worker results from before the clear are discarded.
        self.generation += 1;
        debug!(generation = self.generation, "resident map cleared");
    }

    #[cfg(test)]
    fn handle_clear_persisted(&mut self) {
        if let Some(store) = &self.store {
            if let Err(e) = store.clear() {
                warn!(error = %e, "failed to clear artifact store");
            } else {
                debug!("artifact store cleared");
            }
        }
    }

    #[cfg(test)]
    fn handle_clear_all(&mut self) {
        self.handle_clear_resident();
        self.handle_clear_persisted();
    }

    fn insert_resident(&mut self, key: RuntimeCacheKey, program: Arc<CompiledProgram>) {
        self.inner.resident.insert(key, program);
    }

    fn remove_resident(&mut self, key: &RuntimeCacheKey) {
        self.inner.resident.remove(key);
    }

    /// Returns the current eviction epoch.
    fn epoch(&self) -> u32 {
        self.inner.epoch.load(Ordering::Relaxed)
    }

    fn handle_worker_result(&mut self, result: WorkerResult) {
        self.pending_jobs = self.pending_jobs.saturating_sub(1);

        // Discard stale results from a previous generation (e.g. after clear). Any entry for the
        // key belongs to the current generation, because clearing drains every entry, so leave it
        // and its waiters alone: it is the dedup for a job that is still running.
        if result.generation != self.generation {
            debug!(
                code_hash = %result.key.code_hash,
                result_gen = result.generation,
                current_gen = self.generation,
                "discarding stale worker result",
            );
            self.inner.stats.compilations_discarded.fetch_add(1, Ordering::Relaxed);
            result.sync_notifier.notify();
            return;
        }

        // Drain pending notifiers from the entry before processing.
        let pending_notifiers = self
            .entries
            .get_mut(&result.key)
            .map(|e| mem::take(&mut e.pending_notifiers))
            .unwrap_or_default();

        let notify = || {
            result.sync_notifier.notify();
            for n in pending_notifiers {
                n.notify();
            }
        };

        let kind = result.kind;

        self.inner
            .stats
            .compile_nanos
            .fetch_add(result.compile_duration.as_nanos() as u64, Ordering::Relaxed);

        match result.outcome {
            Ok(WorkerSuccess::Jit(success)) => {
                let program = Arc::new(CompiledProgram::new_jit(
                    result.key,
                    success.func,
                    success.backing,
                    self.epoch(),
                ));
                self.insert_resident(result.key, program);
                self.remove_entry(&result.key);
                self.inner.stats.compilations_succeeded.fetch_add(1, Ordering::Relaxed);

                debug!(
                    code_hash = %result.key.code_hash,
                    spec_id = ?result.key.spec_id,
                    compile_time = ?result.compile_duration,
                    "JIT program published to resident map",
                );
            }
            Ok(WorkerSuccess::Aot(success)) => {
                self.handle_aot_success(result.key, success);
            }
            Ok(WorkerSuccess::JitObject(success)) => {
                self.handle_jit_object_success(result.key, success, result.compile_duration);
            }
            Err(err) => {
                self.fail_entry(&result.key, kind, result.transient);
                self.inner.stats.compilations_failed.fetch_add(1, Ordering::Relaxed);

                warn!(
                    code_hash = %result.key.code_hash,
                    error = %err,
                    compile_time = ?result.compile_duration,
                    "compilation failed",
                );
            }
        }

        notify();
    }

    fn handle_jit_object_success(
        &mut self,
        key: RuntimeCacheKey,
        success: JitObjectSuccess,
        compile_duration: std::time::Duration,
    ) {
        match self.jit_object_linker.link(
            &success.symbol_name,
            &success.object_bytes,
            &success.builtin_symbols,
        ) {
            Ok((func, backing)) => {
                let program = Arc::new(CompiledProgram::new_jit(key, func, backing, self.epoch()));
                self.insert_resident(key, program);
                self.remove_entry(&key);
                self.inner.stats.compilations_succeeded.fetch_add(1, Ordering::Relaxed);

                debug!(
                    code_hash = %key.code_hash,
                    spec_id = ?key.spec_id,
                    compile_time = ?compile_duration,
                    object_len = success.object_bytes.len(),
                    "JIT object linked and published to resident map",
                );
            }
            Err(err) => {
                self.fail_entry(&key, CompilationKind::Jit, false);
                self.inner.stats.compilations_failed.fetch_add(1, Ordering::Relaxed);

                warn!(
                    code_hash = %key.code_hash,
                    error = %err,
                    compile_time = ?compile_duration,
                    "failed to link JIT object",
                );
            }
        }
    }

    fn handle_aot_success(&mut self, key: RuntimeCacheKey, success: AotSuccess) {
        let artifact_key = self.artifact_key(key);
        let epoch = self.epoch();

        let content_hash = keccak256(&success.object_bytes).0;

        let manifest = ArtifactManifest {
            artifact_key,
            symbol_name: success.symbol_name.clone(),
            bytecode_len: success.bytecode_len,
            artifact_len: success.object_bytes.len(),
            created_at_unix_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            content_hash,
        };

        // Persist to store if available.
        if let Some(store) = &self.store {
            if let Err(e) = store.store(&artifact_key, &manifest, &success.object_bytes) {
                warn!(
                    code_hash = %key.code_hash,
                    error = %e,
                    "failed to persist AOT artifact",
                );
                self.fail_entry(&key, CompilationKind::Aot, false);
                self.inner.stats.compilations_failed.fetch_add(1, Ordering::Relaxed);
                return;
            }

            debug!(
                code_hash = %key.code_hash,
                spec_id = ?key.spec_id,
                object_len = success.object_bytes.len(),
                "AOT artifact persisted to store",
            );

            // Load from store to get the canonical path, then link.
            match store.load(&artifact_key) {
                Ok(Some(stored)) => match self.jit_object_linker.link_stored(key, &stored, epoch) {
                    Ok(program) => {
                        self.insert_resident(key, Arc::new(program));
                        self.remove_entry(&key);
                        self.inner.stats.compilations_succeeded.fetch_add(1, Ordering::Relaxed);

                        debug!(
                            code_hash = %key.code_hash,
                            spec_id = ?key.spec_id,
                            "AOT program linked into resident map",
                        );
                    }
                    Err(e) => {
                        warn!(
                            code_hash = %key.code_hash,
                            error = %e,
                            "failed to link persisted AOT artifact",
                        );
                        // Back off AOT attempts; admission still allows a JIT request to retry.
                        self.fail_entry(&key, CompilationKind::Aot, false);
                        self.inner.stats.compilations_failed.fetch_add(1, Ordering::Relaxed);
                    }
                },
                Ok(None) => {
                    warn!(
                        code_hash = %key.code_hash,
                        "stored AOT artifact not found on reload",
                    );
                    self.fail_entry(&key, CompilationKind::Aot, false);
                    self.inner.stats.compilations_failed.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    warn!(
                        code_hash = %key.code_hash,
                        error = %e,
                        "failed to reload persisted AOT artifact",
                    );
                    self.fail_entry(&key, CompilationKind::Aot, false);
                    self.inner.stats.compilations_failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        } else {
            // Only reachable through explicit `prepare_aot` requests; AOT mode requires a store.
            warn!(
                code_hash = %key.code_hash,
                "AOT compilation completed but no artifact store configured",
            );
            self.fail_entry(&key, CompilationKind::Aot, false);
            self.inner.stats.compilations_failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Runs an eviction sweep: advances the epoch, removes idle programs and failure records, and
    /// enforces the memory budget.
    fn run_eviction_sweep(&mut self) {
        let interval_elapsed = self.last_sweep.elapsed() >= self.limits.eviction_sweep_interval;
        let budget = self.limits.code_cache_bytes;
        let over_budget = budget > 0 && jit_total_bytes() > budget;
        // Programs that a slot holds stay over the budget when evicted, so a sweep for the budget
        // alone waits, instead of scanning the maps after every command.
        let budget_due = over_budget && self.last_budget_sweep.elapsed() >= BUDGET_SWEEP_GAP;
        if !interval_elapsed && !budget_due {
            return;
        }

        let now = Instant::now();
        if over_budget {
            self.last_budget_sweep = now;
        }
        if interval_elapsed {
            self.last_sweep = now;
            // Runners store the epoch into the programs they run, so a program that no frame ran
            // since the last sweep stays one epoch behind.
            self.inner.epoch.fetch_add(1, Ordering::Relaxed);
        }
        let epoch = self.epoch();

        // Phase 1: evict programs that no frame ran for the idle time, at the resolution of the
        // sweep interval.
        if let Some(idle) = self.limits.idle_evict {
            let interval = self.limits.eviction_sweep_interval.as_nanos().max(1);
            let idle_epochs = idle.as_nanos().div_ceil(interval);
            let idle_keys = self
                .inner
                .resident
                .iter()
                .filter(|entry| {
                    let unused = epoch.wrapping_sub(entry.last_used.load(Ordering::Relaxed));
                    u128::from(unused) > idle_epochs
                })
                .map(|entry| *entry.key())
                .collect::<Vec<_>>();

            for key in &idle_keys {
                debug!(
                    code_hash = %key.code_hash,
                    spec_id = ?key.spec_id,
                    "evicting idle entry",
                );
                self.remove_resident(key);
                self.remove_evicted_entry(key);
                self.inner.stats.evictions.fetch_add(1, Ordering::Relaxed);
            }

            // Phase 2: forget failures once the idle time has passed, so the code may be asked
            // for again.
            let stale_keys = self
                .entries
                .iter()
                .filter(|(_, entry)| match entry.phase {
                    EntryPhase::Working => false,
                    EntryPhase::Retry(at) | EntryPhase::Failed(at, _) => {
                        now.duration_since(at) > idle
                    }
                })
                .map(|(key, _)| *key)
                .collect::<Vec<_>>();
            for key in stale_keys {
                self.remove_entry(&key);
            }
        }

        // Phase 3: enforce memory budget by evicting the least recently used programs that no slot
        // holds.
        if budget > 0 && jit_total_bytes() > budget {
            // AOT entries count too: their linked objects are part of `jit_total_bytes()`, and an
            // evicted one reloads from the store.
            let mut entries = self
                .inner
                .resident
                .iter()
                // A program that a slot of some bytecode holds stays in memory after eviction, so
                // evicting it frees nothing.
                .filter(|entry| Arc::strong_count(entry.value()) == 1)
                .map(|entry| {
                    let unused = epoch.wrapping_sub(entry.last_used.load(Ordering::Relaxed));
                    (*entry.key(), unused, entry.serial)
                })
                .collect::<Vec<_>>();
            // The longest unused first, and the oldest of those.
            entries.sort_by_key(|&(_, unused, serial)| (std::cmp::Reverse(unused), serial));

            for (key, ..) in entries {
                if jit_total_bytes() <= budget {
                    break;
                }
                debug!(
                    code_hash = %key.code_hash,
                    spec_id = ?key.spec_id,
                    "evicting entry to stay within memory budget",
                );
                self.remove_resident(&key);
                self.remove_evicted_entry(&key);
                self.inner.stats.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Records a failed compile of a working entry.
    ///
    /// The first failure that only looks like the helper going away leaves the key to be tried
    /// again: a job that crashes its helper looks the same as one that lost its helper.
    fn fail_entry(&mut self, key: &RuntimeCacheKey, kind: CompilationKind, transient: bool) {
        let Some(entry) = self.entries.get_mut(key) else { return };
        let at = Instant::now();
        if transient && !mem::replace(&mut entry.transient_failed, true) {
            entry.phase = EntryPhase::Retry(at);
            self.inner.jobs.remove(key);
        } else {
            entry.phase = EntryPhase::Failed(at, kind);
            self.inner.jobs.insert(*key, JobPhase::Failed);
        }
        self.forget_old_failures(*key, at);
    }

    /// Records a key that failed, or awaits its retry, at `at`, and forgets the oldest above ten
    /// times the pending-job cap, so that failures of many distinct programs cannot grow the
    /// records without bound before the idle sweep forgets them.
    ///
    /// A queued record names the time of its failure, so one that the key outlived, by a retry
    /// that failed again, does not forget the newer record.
    fn forget_old_failures(&mut self, key: RuntimeCacheKey, at: Instant) {
        self.failed.push_back((key, at));
        let cap = self.limits.max_pending_jobs.saturating_mul(10).max(1);
        while self.failed.len() > cap {
            let Some((oldest, failed_at)) = self.failed.pop_front() else { break };
            if self.entries.get(&oldest).is_some_and(|entry| {
                matches!(entry.phase, EntryPhase::Failed(at, _) | EntryPhase::Retry(at) if at == failed_at)
            }) {
                self.remove_entry(&oldest);
            }
        }
    }

    /// Removes tracking state of a key.
    fn remove_entry(&mut self, key: &RuntimeCacheKey) {
        self.entries.remove(key);
        self.inner.jobs.remove(key);
    }

    /// Removes the entry of an evicted resident key unless a job is still in flight for it.
    ///
    /// A working entry is the only deduplication for a job that cannot be cancelled, such as an
    /// AOT job for a JIT-resident key.
    fn remove_evicted_entry(&mut self, key: &RuntimeCacheKey) {
        if self.entries.get(key).is_none_or(|entry| entry.phase != EntryPhase::Working) {
            self.remove_entry(key);
        }
    }

    /// Returns the full key under which this backend persists and probes AOT artifacts.
    const fn artifact_key(&self, key: RuntimeCacheKey) -> ArtifactKey {
        ArtifactKey::llvm(key, self.tuning.aot_opt_level, self.config_hash)
    }
}

/// Runs the backend event loop. Called on the backend thread.
pub(crate) fn run(
    inner: Arc<super::BackendShared>,
    cmd_rx: chan::Receiver<Command>,
    config: BackendConfig,
) -> eyre::Result<()> {
    debug!("backend thread started");

    let (result_tx, result_rx) = chan::unbounded::<WorkerResult>();

    let workers = WorkerPool::new(
        result_tx,
        config.clone(),
        Arc::clone(&inner.stats),
        config.limits.workers(),
    );

    let sweep_interval = config.limits.eviction_sweep_interval;
    let config_hash = compile_config_hash(&config);
    let now = Instant::now();

    let mut state = BackendState {
        inner,
        entries: HashMap::default(),
        workers,
        jit_object_linker: JitObjectLinker::new(config.host.resolver),
        result_rx,
        store: config.store,
        tuning: config.tuning,
        tier: config.tier,
        limits: config.limits,
        config_hash,
        aot: config.aot,
        pending_jobs: 0,
        failed: VecDeque::new(),
        paused: false,
        last_budget_sweep: now,
        generation: 0,
        last_sweep: now,
    };

    // Sleep no longer than a sweep interval, which a sweep is due after, nor a second, which a
    // dropped pause signal waits for.
    let tick = sweep_interval.min(Duration::from_secs(1)).max(Duration::from_millis(1));
    let shutdown_reason;

    loop {
        chan::select! {
            recv(cmd_rx) -> msg => {
                let Ok(cmd) = msg else {
                    shutdown_reason = "channel closed";
                    break;
                };
                if state.handle(cmd).is_break() {
                    shutdown_reason = "shutdown command";
                    break;
                }
            }
            recv(state.result_rx) -> msg => {
                match msg {
                    Ok(result) => state.handle_worker_result(result),
                    Err(_) => warn!("worker unexpectedly closed"),
                }
            }
            default(tick) => {}
        }
        state.tick();
    }

    debug!(?shutdown_reason, stats = ?state.inner.stats(), "backend task shutting down");

    let shutdown = state.workers.shutdown();
    while state.result_rx.try_recv().is_ok() {}
    shutdown
}

#[cfg(test)]
mod notifier_tests {
    use super::*;
    use crate::runtime::{BackendShared, CompileMode, stats::RuntimeStats};
    use evm2::SpecId;
    use std::sync::atomic::{AtomicU32, AtomicUsize};

    /// Creates backend state without starting compiler workers.
    fn new_state(tier: TierConfig, limits: Limits) -> BackendState {
        let config = BackendConfig { tier, limits, ..BackendConfig::default() };
        let inner = Arc::new(BackendShared {
            resident: ResidentMap::default(),
            jobs: JobMap::default(),
            epoch: AtomicU32::new(0),
            pause_depth: AtomicUsize::new(0),
            stats: Arc::new(RuntimeStats::default()),
        });
        let (result_tx, result_rx) = chan::unbounded();
        let workers = WorkerPool::new(result_tx, config.clone(), Arc::clone(&inner.stats), 0);
        BackendState {
            inner,
            entries: HashMap::default(),
            workers,
            jit_object_linker: JitObjectLinker::new(config.host.resolver),
            result_rx,
            config_hash: compile_config_hash(&config),
            store: config.store,
            tuning: config.tuning,
            tier: config.tier,
            limits: config.limits,
            aot: false,
            pending_jobs: 0,
            failed: VecDeque::new(),
            paused: false,
            last_budget_sweep: Instant::now(),
            generation: 0,
            last_sweep: Instant::now(),
        }
    }

    fn key_of(bytecode: &Bytes) -> RuntimeCacheKey {
        RuntimeCacheKey { code_hash: keccak256(bytecode), spec_id: SpecId::CANCUN }
    }

    /// Seeds the entry of a job that a worker would compile.
    fn seed_working(state: &mut BackendState, key: RuntimeCacheKey) {
        state.entries.insert(
            key,
            EntryState {
                transient_failed: false,
                phase: EntryPhase::Working,
                pending_notifiers: Vec::new(),
            },
        );
        state.inner.jobs.insert(key, JobPhase::Working);
        state.pending_jobs += 1;
    }

    fn failure(key: RuntimeCacheKey, notifier: SyncNotifier, transient: bool) -> WorkerResult {
        WorkerResult {
            key,
            outcome: Err("test compilation failure".to_owned()),
            kind: CompilationKind::Jit,
            sync_notifier: notifier,
            generation: 0,
            compile_duration: Duration::ZERO,
            timings: crate::CompileTimings::default(),
            transient,
        }
    }

    #[test]
    fn working_entry_retains_only_real_waiters_and_notifies_on_completion() {
        // Seed an in-flight entry without starting a compiler: its completion must
        // not race the repeated requests or require an LLVM backend.
        let mut state = new_state(TierConfig::reth(), Limits::default());
        let bytecode = Bytes::from_static(&[0x00]);
        let key = key_of(&bytecode);
        seed_working(&mut state, key);
        for _ in 0..10_000 {
            state.handle_compile_jit(CompileJitRequest {
                key,
                bytecode: bytecode.clone(),
                sync_notifier: SyncNotifier::none(),
            });
        }
        assert_eq!(state.entries[&key].pending_notifiers.len(), 0);
        assert_eq!(state.entries[&key].pending_notifiers.capacity(), 0);

        let (first, first_rx) = chan::bounded(1);
        let (second, second_rx) = chan::bounded(1);
        for sender in [first, second] {
            state.handle_compile_jit(CompileJitRequest {
                key,
                bytecode: bytecode.clone(),
                sync_notifier: SyncNotifier::new(sender),
            });
        }
        for _ in 0..10_000 {
            state.handle_compile_jit(CompileJitRequest {
                key,
                bytecode: bytecode.clone(),
                sync_notifier: SyncNotifier::none(),
            });
        }
        assert_eq!(state.entries[&key].pending_notifiers.len(), 2);
        assert_eq!(first_rx.try_recv(), Err(chan::TryRecvError::Empty));
        assert_eq!(second_rx.try_recv(), Err(chan::TryRecvError::Empty));
        assert_eq!(state.inner.stats.compilations_dispatched.load(Ordering::Relaxed), 0);

        // Failure still completes both the original request and the later waiters.
        let (original, original_rx) = chan::bounded(1);
        state.handle_worker_result(failure(key, SyncNotifier::new(original), false));
        assert_eq!(state.pending_jobs, 0);
        assert!(matches!(state.entries[&key].phase, EntryPhase::Failed(..)));
        assert_eq!(state.inner.jobs.get(&key).as_deref(), Some(&JobPhase::Failed));
        for receiver in [original_rx, first_rx, second_rx] {
            assert_eq!(receiver.try_recv(), Ok(()));
            assert_eq!(receiver.try_recv(), Err(chan::TryRecvError::Disconnected));
        }
    }

    #[test]
    fn stale_result_leaves_current_generation_working_entry() {
        let mut state = new_state(TierConfig::reth(), Limits::default());
        let key = key_of(&Bytes::from_static(&[0x00]));
        let (waiter, waiter_rx) = chan::bounded(1);
        state.generation = 1;
        seed_working(&mut state, key);
        state.entries.get_mut(&key).unwrap().pending_notifiers.push(SyncNotifier::new(waiter));
        state.pending_jobs = 2;

        let (stale, stale_rx) = chan::bounded(1);
        let mut result = failure(key, SyncNotifier::new(stale), false);
        result.kind = CompilationKind::Aot;
        state.handle_worker_result(result);

        assert_eq!(state.pending_jobs, 1);
        assert_eq!(state.entries[&key].phase, EntryPhase::Working);
        assert_eq!(state.entries[&key].pending_notifiers.len(), 1);
        assert_eq!(state.inner.jobs.get(&key).as_deref(), Some(&JobPhase::Working));
        assert_eq!(stale_rx.try_recv(), Ok(()));
        assert_eq!(waiter_rx.try_recv(), Err(chan::TryRecvError::Empty));
    }

    #[test]
    fn the_pause_depth_decides_when_a_signal_is_lost() {
        let mut state = new_state(TierConfig::reth(), Limits::default());
        assert!(!state.paused);
        // A guard exists, and its pause signal never arrived.
        state.inner.pause_depth.store(1, Ordering::Relaxed);
        state.tick();
        assert!(state.paused);
        // The last guard dropped, and its resume signal never arrived.
        state.inner.pause_depth.store(0, Ordering::Relaxed);
        state.tick();
        assert!(!state.paused);

        // A caller that waits on compilation never pauses the helper.
        let mut blocking = new_state(
            TierConfig::reth(),
            Limits { compile_mode: CompileMode::Blocking, ..Limits::default() },
        );
        blocking.inner.pause_depth.store(1, Ordering::Relaxed);
        blocking.tick();
        assert!(!blocking.paused);
    }

    #[test]
    fn failure_records_are_capped_and_the_oldest_go_first() {
        let mut state = new_state(
            TierConfig::reth(),
            Limits { max_pending_jobs: 1, idle_evict: None, ..Limits::default() },
        );
        let keys = (0..25u8).map(|i| key_of(&Bytes::from(vec![0x60, i]))).collect::<Vec<_>>();
        for &key in &keys {
            seed_working(&mut state, key);
            state.handle_worker_result(failure(key, SyncNotifier::none(), false));
        }

        // Ten times one pending job.
        assert_eq!(state.entries.len(), 10);
        assert_eq!(state.inner.jobs.len(), 10);
        assert_eq!(state.failed.len(), 10);
        assert!(!state.entries.contains_key(&keys[14]));
        assert!(state.entries.contains_key(&keys[15]));
        assert!(state.entries.contains_key(&keys[24]));
    }

    #[test]
    fn a_stale_record_does_not_forget_the_newer_failure_of_its_key() {
        let mut state = new_state(
            TierConfig::reth(),
            Limits { max_pending_jobs: 1, idle_evict: None, ..Limits::default() },
        );
        // The first key fails transiently, is dispatched again, and fails for good.
        let first = key_of(&Bytes::from_static(&[0x60, 0xff]));
        seed_working(&mut state, first);
        state.handle_worker_result(failure(first, SyncNotifier::none(), true));
        state.entries.get_mut(&first).unwrap().phase = EntryPhase::Working;
        state.handle_worker_result(failure(first, SyncNotifier::none(), true));
        assert!(matches!(state.entries[&first].phase, EntryPhase::Failed(..)));
        // Other failures push the stale record out of the queue, and not the final one.
        for i in 0..9u8 {
            let key = key_of(&Bytes::from(vec![0x60, i]));
            seed_working(&mut state, key);
            state.handle_worker_result(failure(key, SyncNotifier::none(), false));
        }
        assert!(matches!(state.entries[&first].phase, EntryPhase::Failed(..)));
        assert_eq!(state.entries.len(), 10);
        assert_eq!(state.failed.len(), 10);
    }

    #[test]
    fn records_of_retries_count_against_the_cap() {
        let mut state = new_state(
            TierConfig::reth(),
            Limits { max_pending_jobs: 1, idle_evict: None, ..Limits::default() },
        );
        for i in 0..25u8 {
            let key = key_of(&Bytes::from(vec![0x60, i]));
            seed_working(&mut state, key);
            state.handle_worker_result(failure(key, SyncNotifier::none(), true));
        }
        assert_eq!(state.entries.len(), 10);
        assert_eq!(state.failed.len(), 10);
    }

    #[test]
    fn failed_key_is_not_requested_again_until_the_sweep_forgets_it() {
        let mut state = new_state(
            TierConfig::reth(),
            Limits {
                idle_evict: Some(Duration::ZERO),
                eviction_sweep_interval: Duration::ZERO,
                ..Limits::default()
            },
        );
        let bytecode = Bytes::from_static(&[0x00]);
        let key = key_of(&bytecode);
        seed_working(&mut state, key);
        state.handle_worker_result(failure(key, SyncNotifier::none(), false));

        // A request is answered at once, without a job, and the key stays failed.
        state.inner.jobs.remove(&key);
        let (sender, receiver) = chan::bounded(1);
        state.handle_compile_jit(CompileJitRequest {
            key,
            bytecode,
            sync_notifier: SyncNotifier::new(sender),
        });
        assert_eq!(receiver.try_recv(), Ok(()));
        assert_eq!(state.pending_jobs, 0);
        assert_eq!(state.inner.jobs.get(&key).as_deref(), Some(&JobPhase::Failed));

        std::thread::sleep(Duration::from_millis(1));
        state.run_eviction_sweep();
        assert!(state.entries.is_empty());
        assert!(state.inner.jobs.is_empty());
    }

    #[test]
    fn a_transient_failure_is_tried_once_more() {
        let mut state = new_state(TierConfig::reth(), Limits::default());
        let key = key_of(&Bytes::from_static(&[0x00]));
        seed_working(&mut state, key);
        state.handle_worker_result(failure(key, SyncNotifier::none(), true));
        assert!(matches!(state.entries[&key].phase, EntryPhase::Retry(_)));
        assert!(state.inner.jobs.is_empty());

        // The retry fails the same way, which is final.
        state.entries.get_mut(&key).unwrap().phase = EntryPhase::Working;
        state.inner.jobs.insert(key, JobPhase::Working);
        state.pending_jobs += 1;
        state.handle_worker_result(failure(key, SyncNotifier::none(), true));
        assert!(matches!(state.entries[&key].phase, EntryPhase::Failed(..)));
        assert_eq!(state.inner.jobs.get(&key).as_deref(), Some(&JobPhase::Failed));
    }

    #[test]
    fn requests_over_the_limits_leave_no_job() {
        let bytecode = Bytes::from_static(&[0x00, 0x00]);
        let key = key_of(&bytecode);
        for (tier, limits) in [
            (TierConfig::reth(), Limits { max_pending_jobs: 0, ..Limits::default() }),
            (TierConfig { compile_max_bytecode_len: 1, ..TierConfig::reth() }, Limits::default()),
            // No worker has room: the pool has none.
            (TierConfig::reth(), Limits::default()),
        ] {
            let mut state = new_state(tier, limits);
            state.inner.jobs.insert(key, JobPhase::Queued);
            let (sender, receiver) = chan::bounded(1);
            state.handle_compile_jit(CompileJitRequest {
                key,
                bytecode: bytecode.clone(),
                sync_notifier: SyncNotifier::new(sender),
            });
            assert_eq!(receiver.try_recv(), Ok(()));
            assert!(state.inner.jobs.is_empty());
            assert!(state.entries.is_empty());
            assert_eq!(state.pending_jobs, 0);
            assert_eq!(state.inner.stats.compilations_dispatched.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn each_sweep_advances_the_epoch() {
        let mut state = new_state(
            TierConfig::reth(),
            Limits { eviction_sweep_interval: Duration::ZERO, ..Limits::default() },
        );
        for epoch in 1..=3 {
            state.run_eviction_sweep();
            assert_eq!(state.epoch(), epoch);
        }
        // Not due: the epoch stays.
        let mut state = new_state(TierConfig::reth(), Limits::default());
        state.run_eviction_sweep();
        assert_eq!(state.epoch(), 0);
    }

    #[test]
    fn clear_forgets_jobs_and_wakes_waiters() {
        let mut state = new_state(TierConfig::reth(), Limits::default());
        let key = key_of(&Bytes::from_static(&[0x00]));
        seed_working(&mut state, key);
        let (waiter, receiver) = chan::bounded(1);
        state.entries.get_mut(&key).unwrap().pending_notifiers.push(SyncNotifier::new(waiter));
        state.handle_clear_resident();
        assert!(state.entries.is_empty());
        assert!(state.inner.jobs.is_empty());
        assert_eq!(receiver.try_recv(), Ok(()));
    }
}
