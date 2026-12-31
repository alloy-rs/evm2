//! Optimistic speculative parallel block executor (`ParallelExecutor`), persistent
//! `ParallelWorkerPool` with reusable per-worker `Evm` instances across blocks, and lazy
//! beneficiary settlement hooks.

use super::{
    mv_memory::{
        Incarnation, MemoryLocation, MvMemory, MvMemoryScratch, MvReadTracker, MvView,
        MvWorkerView, ReadSet, RebindGuard, RebindState, RebindableMvDb, StorageDelta, TxIdx,
        WriteSet, apply_beneficiary_reward,
    },
    predictor::{
        AccessPredictor, BlockAccessFeedback, BlockExecutionPlan, EthereumStaticInferrer,
        PrefetchPlan, StaticAccessInferrer, TxAccessFeedback,
    },
    scheduler::{Scheduler, Task, WorkerLocalQueue},
};
use crate::{
    BaseEvmTypes, BlockStateAccumulator, Evm, EvmFeatures, EvmTypes, ExecutionConfig, PendingState,
    Precompiles, SpecId, TxResult,
    env::BlockEnv,
    ethereum::{TxEnvelope, eip1559, eip2930, eip4844, eip7702, finalize_gas, legacy},
    evm::{
        AccountChangeRef, AccountFlags, AccountInfo, DatabaseRef, StateChangeSink,
        StateChangeSource,
    },
    handler::{GasSettlement, TxHandlerHooks},
    registry::{HandlerError, HandlerResult, TxRegistry, handler},
    storage_key::StorageKey,
};
use alloy_consensus::transaction::Recovered;
use alloy_eips::eip2718::Typed2718;
use alloy_primitives::{Address, U256};
use core::{cell::Cell, fmt};
use derive_where::derive_where;
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
};

thread_local! {
    /// Side channel carrying the deferred beneficiary fee credit produced by
    /// [`LazyBeneficiaryHooks`] during a speculative transaction execution.
    static DEFERRED_BENEFICIARY_REWARD: Cell<Option<U256>> = const { Cell::new(None) };
}

/// [`TxHandlerHooks`] that defers crediting `block.beneficiary` when the transaction did not
/// touch `beneficiary` during execution, eliminating artificial coinbase write conflicts across
/// independent parallel transactions while preserving 100% bit-exact results.
#[derive(Clone, Copy, Debug, Default)]
pub struct LazyBeneficiaryHooks;

impl<T: EvmTypes> TxHandlerHooks<T> for LazyBeneficiaryHooks {
    fn settle_transaction(
        host: &mut Evm<'_, T>,
        _envelope: &T::Tx,
        gas: GasSettlement<T>,
    ) -> HandlerResult<TxResult<T>> {
        let caller = gas.caller;
        let gas_price = gas.gas_price;
        let gas_limit = gas.gas_limit;
        let result = finalize_gas(host, gas)?;
        if host.feature(EvmFeatures::FEE_CHARGE) {
            let gas_used = result.tx_gas_used();
            let gas_remaining = gas_limit.saturating_sub(gas_used);
            let caller_refund = U256::from(gas_remaining) * gas_price;
            host.state.account(&caller)?.add_balance(caller_refund);

            let beneficiary_gas_price = if host.spec_id().enables(SpecId::LONDON) {
                gas_price.saturating_sub(host.block.basefee)
            } else {
                gas_price
            };
            let beneficiary = host.block.beneficiary;
            let beneficiary_reward = U256::from(gas_used) * beneficiary_gas_price;

            if host.state.is_account_loaded(&beneficiary) {
                // Transaction already interacted with beneficiary (e.g. caller/to/BALANCE/CALL/
                // SELFDESTRUCT), so apply the reward inline for exact selfdestruct/revert ordering.
                host.state.account(&beneficiary)?.add_balance(beneficiary_reward);
                DEFERRED_BENEFICIARY_REWARD.set(None);
            } else {
                DEFERRED_BENEFICIARY_REWARD.set(Some(beneficiary_reward));
            }
        } else {
            DEFERRED_BENEFICIARY_REWARD.set(None);
        }
        Ok(result)
    }
}

/// Returns an Ethereum [`TxRegistry`] wired with [`LazyBeneficiaryHooks`] for `spec_id`.
pub fn lazy_beneficiary_tx_registry<T: EvmTypes<Tx = TxEnvelope>>(
    spec_id: SpecId,
) -> TxRegistry<T, TxResult<T>> {
    let mut registry = TxRegistry::new().with_handler(
        0,
        TxEnvelope::as_legacy,
        handler(
            legacy::prepare_with_hooks::<T, LazyBeneficiaryHooks>,
            legacy::execute_prepared::<T, LazyBeneficiaryHooks>,
        ),
    );

    if spec_id.enables(SpecId::BERLIN) {
        registry.register(
            1,
            TxEnvelope::as_eip2930,
            handler(
                eip2930::prepare_with_hooks::<T, LazyBeneficiaryHooks>,
                eip2930::execute_prepared::<T, LazyBeneficiaryHooks>,
            ),
        );
    }
    if spec_id.enables(SpecId::LONDON) {
        registry.register(
            2,
            TxEnvelope::as_eip1559,
            handler(
                eip1559::prepare_with_hooks::<T, LazyBeneficiaryHooks>,
                eip1559::execute_prepared::<T, LazyBeneficiaryHooks>,
            ),
        );
    }
    if spec_id.enables(SpecId::CANCUN) {
        registry.register(
            3,
            TxEnvelope::as_eip4844,
            handler(
                eip4844::prepare_with_hooks::<T, LazyBeneficiaryHooks>,
                eip4844::execute_prepared::<T, LazyBeneficiaryHooks>,
            ),
        );
    }
    if spec_id.enables(SpecId::PRAGUE) {
        registry.register(
            4,
            TxEnvelope::as_eip7702,
            handler(
                eip7702::prepare_with_hooks::<T, LazyBeneficiaryHooks>,
                eip7702::execute_prepared::<T, LazyBeneficiaryHooks>,
            ),
        );
    }

    registry
}

/// Configuration for [`ParallelExecutor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParallelConfig {
    /// Number of worker threads. `0` uses `std::thread::available_parallelism()`.
    pub threads: usize,
    /// Defer beneficiary (coinbase) fee credits out of the speculative hot path when using
    /// [`ParallelExecutor::execute_ethereum_block`].
    pub lazy_beneficiary: bool,
    /// Group predicted-conflicting transactions into serialized dependency lanes before launching
    /// speculative workers.
    pub use_predicted_lanes: bool,
}

impl Default for ParallelConfig {
    #[inline]
    fn default() -> Self {
        Self { threads: 0, lazy_beneficiary: true, use_predicted_lanes: true }
    }
}

impl ParallelConfig {
    /// Creates a configuration using `threads` worker threads.
    #[inline]
    pub const fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads;
        self
    }

    /// Enables or disables lazy beneficiary fee settlement.
    #[inline]
    pub const fn with_lazy_beneficiary(mut self, lazy: bool) -> Self {
        self.lazy_beneficiary = lazy;
        self
    }

    /// Enables or disables predicted dependency lanes.
    #[inline]
    pub const fn with_predicted_lanes(mut self, enabled: bool) -> Self {
        self.use_predicted_lanes = enabled;
        self
    }

    #[inline]
    fn resolved_threads(&self, tx_count: usize) -> usize {
        if tx_count <= 1 {
            return 1;
        }
        let requested = if self.threads == 0 {
            thread::available_parallelism().map(usize::from).unwrap_or(1)
        } else {
            self.threads
        };
        requested.max(1).min(tx_count)
    }
}

/// Telemetry returned from a parallel block execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParallelStats {
    /// Number of transactions in the block.
    pub tx_count: usize,
    /// Total speculative execution incarnations run across all transactions.
    pub total_executions: usize,
    /// Total read-set validations performed.
    pub total_validations: usize,
    /// Total conflict aborts (`estimate_aborts + validation_aborts`).
    pub conflict_aborts: usize,
    /// Aborts caused by reading an `Estimate` marker from an earlier transaction.
    pub estimate_aborts: usize,
    /// Aborts caused by read-set validation mismatch.
    pub validation_aborts: usize,
    /// Number of multi-transaction dependency lanes created by [`AccessPredictor`].
    pub predicted_lanes: usize,
    /// Number of unique accounts emitted in the unified [`PrefetchPlan`].
    pub prefetch_accounts: usize,
    /// Number of unique storage slots emitted in the unified [`PrefetchPlan`].
    pub prefetch_storage: usize,
}

/// Error returned by [`ParallelExecutor`].
#[derive(Debug, thiserror::Error)]
pub enum ParallelError {
    /// A transaction deterministically failed validation or execution.
    #[error("transaction {tx_idx} failed: {error}")]
    Transaction {
        /// Index of the failing transaction in the block.
        tx_idx: TxIdx,
        /// Underlying handler error.
        #[source]
        error: HandlerError,
    },
    /// The backing database returned an error during parallel execution or commit.
    #[error("backing database error: {0}")]
    Database(#[from] crate::DatabaseError),
}

/// Deterministic output of executing a block in parallel.
#[derive_where(Debug)]
pub struct ParallelBlockOutput<T: EvmTypes = BaseEvmTypes> {
    /// Per-transaction execution results in exact block order `0..txs.len()`.
    pub results: Vec<TxResult<T>>,
    /// Per-transaction detached state overlays in exact block order `0..txs.len()`.
    pub pending_states: Vec<PendingState>,
    /// Merged block-level state diff, bit-exact with sequential `ExecutedTx::commit_to`.
    pub state: BlockStateAccumulator,
    /// Execution and conflict telemetry.
    pub stats: ParallelStats,
    /// Unified block prefetch plan computed prior to execution.
    pub prefetch_plan: PrefetchPlan,
    /// Observed per-transaction access and conflict feedback for [`AccessPredictor`].
    pub feedback: BlockAccessFeedback,
}

enum TxExecutionResult<T: EvmTypes> {
    Ok { result: TxResult<T>, pending: PendingState, deferred_beneficiary_reward: Option<U256> },
    Err(HandlerError),
}

struct TxSlot<T: EvmTypes> {
    incarnation: Incarnation,
    read_set: ReadSet,
    write_set: WriteSet,
    outcome: Option<TxExecutionResult<T>>,
    conflict_accounts: Vec<Address>,
    conflict_slots: Vec<StorageKey>,
}

impl<T: EvmTypes> Default for TxSlot<T> {
    fn default() -> Self {
        Self {
            incarnation: 0,
            read_set: ReadSet::default(),
            write_set: WriteSet::default(),
            outcome: None,
            conflict_accounts: Vec::new(),
            conflict_slots: Vec::new(),
        }
    }
}

/// Optimistic speculative parallel block executor (Block-STM + MVCC).
#[derive(Clone, Copy, Debug, Default)]
pub struct ParallelExecutor {
    config: ParallelConfig,
}

impl ParallelExecutor {
    /// Creates a new [`ParallelExecutor`] with `config`.
    #[inline]
    pub const fn new(config: ParallelConfig) -> Self {
        Self { config }
    }

    /// Returns the executor configuration.
    #[inline]
    pub const fn config(&self) -> &ParallelConfig {
        &self.config
    }

    /// Executes a standard Ethereum block in parallel with optional [`AccessPredictor`] guidance
    /// and optional lazy beneficiary settlement.
    pub fn execute_ethereum_block<DB: DatabaseRef + Sync>(
        &self,
        spec_id: SpecId,
        execution_config: ExecutionConfig<BaseEvmTypes>,
        block: BlockEnv<BaseEvmTypes>,
        base_db: &DB,
        txs: &[Recovered<TxEnvelope>],
        predictor: Option<&AccessPredictor>,
    ) -> Result<ParallelBlockOutput<BaseEvmTypes>, ParallelError> {
        let beneficiary = block.beneficiary;
        let eip161 = execution_config.version().feature(EvmFeatures::EIP161);
        let lazy = self.config.lazy_beneficiary;

        let lazy_cfg = lazy.then_some((beneficiary, eip161));
        self.execute_block_inner(
            base_db,
            txs,
            &EthereumStaticInferrer,
            predictor,
            lazy_cfg,
            move |view| {
                let registry = if lazy {
                    lazy_beneficiary_tx_registry::<BaseEvmTypes>(spec_id)
                } else {
                    crate::ethereum::ethereum_tx_registry::<BaseEvmTypes>(spec_id)
                };
                Evm::new_with_execution_config(
                    execution_config.clone(),
                    spec_id,
                    block,
                    registry,
                    view,
                    Precompiles::base(spec_id),
                )
            },
        )
    }

    /// Executes an arbitrary [`EvmTypes`] block in parallel using caller-supplied EVM construction
    /// and static access inference hooks.
    pub fn execute_block<T, DB, F, I>(
        &self,
        base_db: &DB,
        txs: &[Recovered<T::Tx>],
        inferrer: &I,
        predictor: Option<&AccessPredictor>,
        make_evm: F,
    ) -> Result<ParallelBlockOutput<T>, ParallelError>
    where
        T: EvmTypes,
        T::Tx: Typed2718 + Sync,
        T::SpecId: Send + Sync,
        T::TxResultExt: Send,
        DB: DatabaseRef + Sync,
        F: for<'db> Fn(MvView<'db, DB>) -> Evm<'db, T> + Sync,
        I: StaticAccessInferrer<T::Tx>,
    {
        self.execute_block_inner(base_db, txs, inferrer, predictor, None, make_evm)
    }

    fn execute_block_inner<T, DB, F, I>(
        &self,
        base_db: &DB,
        txs: &[Recovered<T::Tx>],
        inferrer: &I,
        predictor: Option<&AccessPredictor>,
        lazy_beneficiary: Option<(Address, bool)>,
        make_evm: F,
    ) -> Result<ParallelBlockOutput<T>, ParallelError>
    where
        T: EvmTypes,
        T::Tx: Typed2718 + Sync,
        T::SpecId: Send + Sync,
        T::TxResultExt: Send,
        DB: DatabaseRef + Sync,
        F: for<'db> Fn(MvView<'db, DB>) -> Evm<'db, T> + Sync,
        I: StaticAccessInferrer<T::Tx>,
    {
        let tx_count = txs.len();
        let default_predictor = AccessPredictor::default();
        let active_predictor = predictor.unwrap_or(&default_predictor);
        let plan = active_predictor.plan_block(txs, inferrer);

        if tx_count == 0 {
            return Ok(ParallelBlockOutput {
                results: Vec::new(),
                pending_states: Vec::new(),
                state: BlockStateAccumulator::new(),
                stats: ParallelStats::default(),
                prefetch_plan: plan.prefetch,
                feedback: BlockAccessFeedback::default(),
            });
        }

        let lane_preds: &[Vec<TxIdx>] =
            if self.config.use_predicted_lanes { &plan.lane_predecessors } else { &[] };

        let mv_memory = match lazy_beneficiary {
            Some((beneficiary, eip161)) => {
                MvMemory::with_lazy_beneficiary(base_db, tx_count, beneficiary, eip161)
            }
            None => MvMemory::new(base_db, tx_count),
        };
        let num_threads = self.config.resolved_threads(tx_count);
        let scheduler = Scheduler::new(tx_count, num_threads, lane_preds);
        let slots: Vec<Mutex<TxSlot<T>>> =
            (0..tx_count).map(|_| Mutex::new(TxSlot::default())).collect();
        let fatal_db_err: Mutex<Option<crate::DatabaseError>> = Mutex::new(None);

        let worker_loop = || {
            let mut local = WorkerLocalQueue::default();
            loop {
                let task = scheduler.next_task(&mut local);
                match task {
                    Task::Done => break,
                    Task::Execute { tx_idx, incarnation } => {
                        let mut tracker = MvReadTracker::default();
                        DEFERRED_BENEFICIARY_REWARD.set(None);

                        let raw_outcome = {
                            let view = MvView::new(tx_idx, &mv_memory, &mut tracker);
                            let mut evm = make_evm(view);
                            match evm.transact(&txs[tx_idx]) {
                                Ok(executed) => {
                                    let detached = executed.detach();
                                    Ok((detached.result, detached.pending_state))
                                }
                                Err(err) => Err(err),
                            }
                        };
                        let deferred_reward = DEFERRED_BENEFICIARY_REWARD.take();

                        if let Some(dep_tx) = tracker.dependency_abort {
                            mv_memory.mark_estimate(tx_idx);
                            scheduler.suspend_on_estimate(tx_idx, incarnation, dep_tx);
                            continue;
                        }

                        if tracker.base_db_error
                            && let Err(HandlerError::Database(err)) = raw_outcome
                        {
                            let mut guard = fatal_db_err.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(err);
                            }
                            scheduler.abort_all();
                            break;
                        }

                        let (write_set, deferred, outcome) = match raw_outcome {
                            Ok((result, pending)) => {
                                let ws = WriteSet::from_pending_state(&pending);
                                let deferred =
                                    if lazy_beneficiary.is_some() { deferred_reward } else { None };
                                (
                                    ws,
                                    deferred,
                                    TxExecutionResult::Ok {
                                        result,
                                        pending,
                                        deferred_beneficiary_reward: deferred,
                                    },
                                )
                            }
                            Err(err) => (WriteSet::default(), None, TxExecutionResult::Err(err)),
                        };

                        let writes_changed =
                            mv_memory.write_tx(tx_idx, incarnation, &write_set, deferred);

                        {
                            let mut slot = slots[tx_idx].lock().unwrap();
                            slot.incarnation = incarnation;
                            slot.read_set = tracker.read_set;
                            slot.write_set = write_set;
                            slot.outcome = Some(outcome);
                        }

                        scheduler.finish_execution(
                            tx_idx,
                            incarnation,
                            writes_changed,
                            &mut local,
                        );
                    }
                    Task::Validate { tx_idx, incarnation, epoch } => {
                        let is_valid = {
                            let mut slot = slots[tx_idx].lock().unwrap();
                            if slot.incarnation != incarnation {
                                true
                            } else {
                                let validation =
                                    mv_memory.validate_read_set(tx_idx, &slot.read_set);
                                if let Err(Some(conflict_loc)) = validation {
                                    match conflict_loc {
                                        MemoryLocation::Account(addr)
                                        | MemoryLocation::StorageWipe(addr) => {
                                            if !slot.conflict_accounts.contains(&addr) {
                                                slot.conflict_accounts.push(addr);
                                            }
                                        }
                                        MemoryLocation::Storage(addr, key) => {
                                            let sk = StorageKey::new(addr, key);
                                            if !slot.conflict_slots.contains(&sk) {
                                                slot.conflict_slots.push(sk);
                                            }
                                        }
                                        MemoryLocation::Code(_) | MemoryLocation::BlockHash(_) => {}
                                    }
                                }
                                validation.is_ok()
                            }
                        };

                        if scheduler.finish_validation(tx_idx, incarnation, epoch, is_valid) {
                            mv_memory.mark_estimate(tx_idx);
                            scheduler.finish_abort(tx_idx, incarnation);
                        }
                    }
                }
            }
        };

        if num_threads == 1 {
            worker_loop();
        } else {
            thread::scope(|scope| {
                for _ in 0..(num_threads - 1) {
                    scope.spawn(worker_loop);
                }
                worker_loop();
            });
        }

        if let Some(err) = fatal_db_err.into_inner().unwrap() {
            return Err(ParallelError::Database(err));
        }

        // Deterministic sequential commit pass in exact block order 0..tx_count.
        let mut results = Vec::with_capacity(tx_count);
        let mut pending_states = Vec::with_capacity(tx_count);
        let mut accumulator = BlockStateAccumulator::new();
        let mut feedback_txs = Vec::with_capacity(tx_count);

        let mut lazy_ben_state: Option<(Address, bool, Option<Option<AccountInfo>>)> =
            lazy_beneficiary.map(|(addr, eip161)| (addr, eip161, None));

        for (tx_idx, slot_mutex) in slots.into_iter().enumerate() {
            let slot = slot_mutex.into_inner().unwrap();
            let outcome = slot.outcome.expect("validated tx must have an execution outcome");

            match outcome {
                TxExecutionResult::Err(error) => {
                    return Err(ParallelError::Transaction { tx_idx, error });
                }
                TxExecutionResult::Ok { result, mut pending, deferred_beneficiary_reward } => {
                    let Ok(()) = pending.visit(&mut accumulator);

                    if let Some((ben_addr, eip161, cached_ben)) = &mut lazy_ben_state {
                        if let Some(acc) = pending.accounts.get(ben_addr) {
                            *cached_ben =
                                Some(acc.present.as_ref().map(AccountInfo::clone_no_code));
                        } else if let Some(reward) = deferred_beneficiary_reward {
                            let cur = match cached_ben {
                                Some(existing) => existing.clone(),
                                None => {
                                    let loaded = mv_memory.load_base_account(ben_addr)?;
                                    *cached_ben = Some(loaded.clone());
                                    loaded
                                }
                            };
                            let next = apply_beneficiary_reward(cur.clone(), reward, *eip161);
                            if cur != next {
                                let Ok(()) = accumulator.account(AccountChangeRef {
                                    address: *ben_addr,
                                    original: cur.as_ref(),
                                    current: next.as_ref(),
                                    created: false,
                                    selfdestructed: false,
                                });
                            }
                            pending.insert_account(*ben_addr, cur, next.clone());
                            if let Some(acc) = pending.accounts.get_mut(ben_addr) {
                                acc.flags.insert(AccountFlags::TOUCHED);
                            }
                            *cached_ben = Some(next);
                        }
                    }

                    feedback_txs.push(build_tx_feedback(
                        plan.call_signatures.get(tx_idx).copied().flatten(),
                        plan.calldata_samples.get(tx_idx).copied().unwrap_or_default(),
                        &slot.read_set,
                        &slot.write_set,
                        slot.conflict_accounts,
                        slot.conflict_slots,
                    ));

                    results.push(result);
                    pending_states.push(pending);
                }
            }
        }

        let (total_executions, total_validations, estimate_aborts, validation_aborts) =
            scheduler.counters();

        let stats = ParallelStats {
            tx_count,
            total_executions,
            total_validations,
            conflict_aborts: estimate_aborts + validation_aborts,
            estimate_aborts,
            validation_aborts,
            predicted_lanes: plan.lanes.len(),
            prefetch_accounts: plan.prefetch.accounts.len(),
            prefetch_storage: plan.prefetch.storage.len(),
        };

        Ok(ParallelBlockOutput {
            results,
            pending_states,
            state: accumulator,
            stats,
            prefetch_plan: plan.prefetch,
            feedback: BlockAccessFeedback { txs: feedback_txs },
        })
    }

    /// Executes a block in parallel using a precomputed [`BlockExecutionPlan`], reusing one
    /// [`Evm`] per worker thread, and invoking `post_exec` after each transaction to extract
    /// chain-specific commutative [`StorageDelta`]s and deferred metadata for deterministic
    /// sequential commit.
    pub fn execute_block_with_hooks<T, DB, Meta, MakeEvm, PreExec, PostExec>(
        &self,
        base_db: &DB,
        txs: &[Recovered<T::Tx>],
        plan: BlockExecutionPlan,
        make_evm: MakeEvm,
        pre_exec: PreExec,
        post_exec: PostExec,
    ) -> Result<ParallelRawBlockOutput<T, Meta>, ParallelError>
    where
        T: EvmTypes,
        T::Tx: Typed2718 + Sync,
        T::SpecId: Send + Sync,
        T::TxResultExt: Send,
        DB: DatabaseRef + Sync,
        Meta: Send,
        MakeEvm: for<'db> Fn(MvWorkerView<'db, DB>) -> Evm<'db, T> + Sync,
        PreExec: Fn(&mut Evm<'_, T>) + Sync,
        PostExec: Fn(
                TxIdx,
                &Recovered<T::Tx>,
                &TxResult<T>,
                &mut PendingState,
                &mut Evm<'_, T>,
                &mut ReadSet,
            ) -> PostExecResult<Meta>
            + Sync,
    {
        let tx_count = txs.len();
        if tx_count == 0 {
            return Ok(ParallelRawBlockOutput {
                outcomes: Vec::new(),
                stats: ParallelStats::default(),
                prefetch_plan: plan.prefetch,
                feedback: BlockAccessFeedback::default(),
            });
        }

        let lane_preds: &[Vec<TxIdx>] =
            if self.config.use_predicted_lanes { &plan.lane_predecessors } else { &[] };

        let num_threads = self.config.resolved_threads(tx_count);
        let mv_memory = MvMemory::new(base_db, tx_count);
        let scheduler = Scheduler::new(tx_count, num_threads, lane_preds);
        let slots: Vec<Mutex<HookTxSlot<T, Meta>>> =
            (0..tx_count).map(|_| Mutex::new(HookTxSlot::default())).collect();
        let fatal_db_err: Mutex<Option<crate::DatabaseError>> = Mutex::new(None);

        let worker_loop = || {
            let worker_state = Rc::new(RefCell::new((0usize, MvReadTracker::default())));
            let view = MvWorkerView::new(&mv_memory, Rc::clone(&worker_state));
            let mut evm = make_evm(view);
            let mut local = WorkerLocalQueue::default();

            loop {
                let task = scheduler.next_task(&mut local);
                match task {
                    Task::Done => break,
                    Task::Execute { tx_idx, incarnation } => {
                        {
                            let mut guard = worker_state.borrow_mut();
                            guard.0 = tx_idx;
                            guard.1.reset();
                        }
                        clear_evm_overlay_cache(&mut evm);
                        pre_exec(&mut evm);

                        let raw_outcome = match evm.transact(&txs[tx_idx]) {
                            Ok(executed) => {
                                let detached = executed.detach();
                                Ok((detached.result, detached.pending_state))
                            }
                            Err(err) => Err(err),
                        };

                        let (dep_abort, base_db_error) = {
                            let guard = worker_state.borrow();
                            (guard.1.dependency_abort, guard.1.base_db_error)
                        };

                        if let Some(dep_tx) = dep_abort {
                            mv_memory.mark_estimate(tx_idx);
                            scheduler.suspend_on_estimate(tx_idx, incarnation, dep_tx);
                            continue;
                        }

                        if base_db_error
                            && let Err(HandlerError::Database(err)) = raw_outcome
                        {
                            let mut guard = fatal_db_err.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(err);
                            }
                            scheduler.abort_all();
                            break;
                        }

                        let mut read_set = {
                            let mut guard = worker_state.borrow_mut();
                            core::mem::take(&mut guard.1.read_set)
                        };

                        let (write_set, storage_deltas, outcome) = match raw_outcome {
                            Ok((result, mut pending)) => {
                                let hook = post_exec(
                                    tx_idx,
                                    &txs[tx_idx],
                                    &result,
                                    &mut pending,
                                    &mut evm,
                                    &mut read_set,
                                );
                                let mut accepted_deltas = hook.storage_deltas;
                                accepted_deltas.retain(|(sk, _)| {
                                    if read_set.convert_to_delta_check(*sk) {
                                        pending.remove_storage(&sk.address(), &sk.key());
                                        true
                                    } else {
                                        false
                                    }
                                });
                                let ws = WriteSet::from_pending_state(&pending);
                                (ws, accepted_deltas, Ok((result, pending, hook.meta)))
                            }
                            Err(err) => (WriteSet::default(), Vec::new(), Err(err)),
                        };

                        let writes_changed =
                            mv_memory.write_tx(tx_idx, incarnation, &write_set, None);

                        {
                            let mut slot = slots[tx_idx].lock().unwrap();
                            slot.incarnation = incarnation;
                            slot.read_set = read_set;
                            slot.write_set = write_set;
                            slot.storage_deltas = storage_deltas;
                            slot.outcome = Some(outcome);
                        }

                        scheduler.finish_execution(
                            tx_idx,
                            incarnation,
                            writes_changed,
                            &mut local,
                        );
                    }
                    Task::Validate { tx_idx, incarnation, epoch } => {
                        let is_valid = {
                            let mut slot = slots[tx_idx].lock().unwrap();
                            if slot.incarnation != incarnation {
                                true
                            } else {
                                let validation =
                                    mv_memory.validate_read_set(tx_idx, &slot.read_set);
                                if let Err(Some(conflict_loc)) = validation {
                                    match conflict_loc {
                                        MemoryLocation::Account(addr)
                                        | MemoryLocation::StorageWipe(addr) => {
                                            if !slot.conflict_accounts.contains(&addr) {
                                                slot.conflict_accounts.push(addr);
                                            }
                                        }
                                        MemoryLocation::Storage(addr, key) => {
                                            let sk = StorageKey::new(addr, key);
                                            if !slot.conflict_slots.contains(&sk) {
                                                slot.conflict_slots.push(sk);
                                            }
                                        }
                                        MemoryLocation::Code(_) | MemoryLocation::BlockHash(_) => {}
                                    }
                                }
                                validation.is_ok()
                            }
                        };

                        if scheduler.finish_validation(tx_idx, incarnation, epoch, is_valid) {
                            mv_memory.mark_estimate(tx_idx);
                            scheduler.finish_abort(tx_idx, incarnation);
                        }
                    }
                }
            }
        };

        if num_threads == 1 {
            worker_loop();
        } else {
            thread::scope(|scope| {
                for _ in 0..(num_threads - 1) {
                    scope.spawn(worker_loop);
                }
                worker_loop();
            });
        }

        finalize_hook_outputs(tx_count, slots, fatal_db_err, plan, &scheduler, true)
    }
}

const MAX_CACHED_CONTRACTS: usize = 4096;

#[inline]
fn clear_evm_overlay_cache<T: EvmTypes>(evm: &mut Evm<'_, T>) {
    let cache = &mut evm.overlay_db_mut().cache;
    if !cache.accounts.is_empty() {
        cache.accounts.clear();
    }
    if !cache.storage.is_empty() {
        cache.storage.clear();
    }
    if !cache.deleted.is_empty() {
        cache.deleted.clear();
    }
    // Contract bytecode keyed by keccak256 code_hash is immutable across transactions and blocks.
    // Keep it warm across executions and only clear if it grows past MAX_CACHED_CONTRACTS so
    // persistent worker RSS stays bounded.
    if cache.contracts.len() > MAX_CACHED_CONTRACTS {
        cache.contracts.clear();
    }
    if cache.contracts.is_empty() {
        cache
            .contracts
            .insert(alloy_primitives::KECCAK256_EMPTY, crate::bytecode::Bytecode::default());
    }
    // Block hashes (< block.number) are immutable within a block and are cleared once per block
    // before reusing a persistent worker's Evm.
}

#[inline]
fn build_tx_feedback(
    call_signature: Option<super::predictor::CallSignature>,
    calldata: super::predictor::CalldataSample,
    read_set: &ReadSet,
    write_set: &WriteSet,
    conflict_accounts: Vec<Address>,
    conflict_slots: Vec<StorageKey>,
) -> TxAccessFeedback {
    if call_signature.is_none() {
        return TxAccessFeedback {
            call_signature: None,
            calldata,
            read_accounts: Vec::new(),
            write_accounts: Vec::new(),
            read_storage: Vec::new(),
            write_storage: Vec::new(),
            conflict_accounts,
            conflict_slots,
        };
    }
    let mut read_accounts = Vec::new();
    let mut read_storage = Vec::new();
    for &(loc, _) in &read_set.reads {
        match loc {
            MemoryLocation::Account(addr) => read_accounts.push(addr),
            MemoryLocation::Storage(addr, key) => {
                read_storage.push(StorageKey::new(addr, key));
            }
            MemoryLocation::StorageWipe(_)
            | MemoryLocation::Code(_)
            | MemoryLocation::BlockHash(_) => {}
        }
    }
    let mut write_accounts = Vec::new();
    let mut write_storage = Vec::new();
    for (loc, _) in &write_set.writes {
        match *loc {
            MemoryLocation::Account(addr) => write_accounts.push(addr),
            MemoryLocation::Storage(addr, key) => {
                write_storage.push(StorageKey::new(addr, key));
            }
            MemoryLocation::StorageWipe(_)
            | MemoryLocation::Code(_)
            | MemoryLocation::BlockHash(_) => {}
        }
    }
    TxAccessFeedback {
        call_signature,
        calldata,
        read_accounts,
        write_accounts,
        read_storage,
        write_storage,
        conflict_accounts,
        conflict_slots,
    }
}

fn finalize_hook_outputs<T: EvmTypes, Meta>(
    tx_count: usize,
    slots: Vec<Mutex<HookTxSlot<T, Meta>>>,
    fatal_db_err: Mutex<Option<crate::DatabaseError>>,
    plan: BlockExecutionPlan,
    scheduler: &Scheduler,
    collect_feedback: bool,
) -> Result<ParallelRawBlockOutput<T, Meta>, ParallelError> {
    if let Some(err) = fatal_db_err.into_inner().unwrap() {
        return Err(ParallelError::Database(err));
    }

    let mut outcomes = Vec::with_capacity(tx_count);
    let feedback = if collect_feedback {
        let mut feedback_txs = Vec::with_capacity(tx_count);
        for (tx_idx, slot_mutex) in slots.into_iter().enumerate() {
            let slot = slot_mutex.into_inner().unwrap();
            let outcome = slot.outcome.expect("validated tx must have an execution outcome");
            match outcome {
                Err(error) => return Err(ParallelError::Transaction { tx_idx, error }),
                Ok((result, pending_state, meta)) => {
                    feedback_txs.push(build_tx_feedback(
                        plan.call_signatures.get(tx_idx).copied().flatten(),
                        plan.calldata_samples.get(tx_idx).copied().unwrap_or_default(),
                        &slot.read_set,
                        &slot.write_set,
                        slot.conflict_accounts,
                        slot.conflict_slots,
                    ));
                    outcomes.push(TxParallelOutcome {
                        result,
                        pending_state,
                        read_set: slot.read_set,
                        write_set: slot.write_set,
                        storage_deltas: slot.storage_deltas,
                        meta,
                    });
                }
            }
        }
        BlockAccessFeedback { txs: feedback_txs }
    } else {
        for (tx_idx, slot_mutex) in slots.into_iter().enumerate() {
            let slot = slot_mutex.into_inner().unwrap();
            let outcome = slot.outcome.expect("validated tx must have an execution outcome");
            match outcome {
                Err(error) => return Err(ParallelError::Transaction { tx_idx, error }),
                Ok((result, pending_state, meta)) => {
                    outcomes.push(TxParallelOutcome {
                        result,
                        pending_state,
                        read_set: slot.read_set,
                        write_set: slot.write_set,
                        storage_deltas: slot.storage_deltas,
                        meta,
                    });
                }
            }
        }
        BlockAccessFeedback::default()
    };

    let (total_executions, total_validations, estimate_aborts, validation_aborts) =
        scheduler.counters();

    let stats = ParallelStats {
        tx_count,
        total_executions,
        total_validations,
        conflict_aborts: estimate_aborts + validation_aborts,
        estimate_aborts,
        validation_aborts,
        predicted_lanes: plan.lanes.len(),
        prefetch_accounts: plan.prefetch.accounts.len(),
        prefetch_storage: plan.prefetch.storage.len(),
    };

    Ok(ParallelRawBlockOutput {
        outcomes,
        stats,
        prefetch_plan: plan.prefetch,
        feedback,
    })
}

// ============================================================================
// Persistent Worker Thread Pool + Cross-Block Reusable Per-Worker Evm Pool
// ============================================================================

struct WorkerEvmSlot<T: EvmTypes> {
    evm: Evm<'static, T>,
    state: Rc<RefCell<RebindState>>,
}

type WorkerRunFn<T> = unsafe fn(*const (), &mut Option<WorkerEvmSlot<T>>);

#[repr(C)]
struct JobHeader<T: EvmTypes> {
    run_fn: WorkerRunFn<T>,
}

struct PoolShared<T: EvmTypes> {
    num_threads: usize,
    job_gen: AtomicU64,
    shutdown: AtomicBool,
    job_ctx: AtomicPtr<()>,
    workers_remaining: AtomicUsize,
    park_lock: Mutex<()>,
    worker_cv: Condvar,
    done_cv: Condvar,
    _marker: core::marker::PhantomData<fn() -> T>,
}

/// Persistent worker thread pool that keeps OS worker threads, per-worker [`Evm<'static, T>`]
/// instances, and reusable [`MvMemoryScratch`] shard allocations alive across blocks.
///
/// Eliminates per-block `std::thread::scope` thread spawn/join overhead, preserves thread-local
/// pinned `io_uring` rings across blocks, and avoids rebuilding `Evm` / `TxRegistry` /
/// `Precompiles` / `InterpreterPool` on every block.
pub struct ParallelWorkerPool<T: EvmTypes> {
    shared: Arc<PoolShared<T>>,
    dispatch_lock: Mutex<()>,
    mv_scratch: Mutex<Option<MvMemoryScratch>>,
    handles: Vec<JoinHandle<()>>,
}

impl<T: EvmTypes> fmt::Debug for ParallelWorkerPool<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParallelWorkerPool")
            .field("threads", &self.shared.num_threads)
            .finish_non_exhaustive()
    }
}

impl<T: EvmTypes + 'static> ParallelWorkerPool<T> {
    /// Creates a persistent worker pool with `threads` OS worker threads (clamped to >= 1).
    pub fn new(threads: usize) -> Self {
        let num_threads = threads.max(1);
        let shared = Arc::new(PoolShared::<T> {
            num_threads,
            job_gen: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            job_ctx: AtomicPtr::new(core::ptr::null_mut()),
            workers_remaining: AtomicUsize::new(0),
            park_lock: Mutex::new(()),
            worker_cv: Condvar::new(),
            done_cv: Condvar::new(),
            _marker: core::marker::PhantomData,
        });

        let mut handles = Vec::with_capacity(num_threads);
        for wid in 0..num_threads {
            let shared_w = Arc::clone(&shared);
            let handle = thread::Builder::new()
                .name(format!("evm2-par-{wid}"))
                .spawn(move || worker_thread_main(shared_w))
                .expect("spawn persistent evm2 parallel worker");
            handles.push(handle);
        }

        Self {
            shared,
            dispatch_lock: Mutex::new(()),
            mv_scratch: Mutex::new(Some(MvMemoryScratch::new())),
            handles,
        }
    }

    /// Returns the number of persistent worker threads in this pool.
    #[inline]
    pub fn threads(&self) -> usize {
        self.shared.num_threads
    }

    /// Executes a block in parallel across the persistent worker pool, reusing each worker's
    /// [`Evm<'static, T>`] instance and [`MvMemoryScratch`] shards across blocks.
    ///
    /// Always collects per-transaction [`BlockAccessFeedback`]; see
    /// [`Self::execute_block_with_hooks_with_feedback`] to opt out once [`AccessPredictor`] has
    /// converged.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_block_with_hooks<DB, Meta, MakeEvm, ReconfigEvm, PreExec, PostExec>(
        &self,
        base_db: &DB,
        txs: &[Recovered<T::Tx>],
        plan: BlockExecutionPlan,
        use_predicted_lanes: bool,
        make_evm: MakeEvm,
        reconfig_evm: ReconfigEvm,
        pre_exec: PreExec,
        post_exec: PostExec,
    ) -> Result<ParallelRawBlockOutput<T, Meta>, ParallelError>
    where
        T::Tx: Typed2718 + Sync,
        T::SpecId: Send + Sync,
        T::TxResultExt: Send,
        DB: DatabaseRef + Sync,
        Meta: Send,
        MakeEvm: Fn(RebindableMvDb) -> Evm<'static, T> + Sync,
        ReconfigEvm: Fn(&mut Evm<'static, T>) + Sync,
        PreExec: Fn(&mut Evm<'_, T>) + Sync,
        PostExec: Fn(
                TxIdx,
                &Recovered<T::Tx>,
                &TxResult<T>,
                &mut PendingState,
                &mut Evm<'_, T>,
                &mut ReadSet,
            ) -> PostExecResult<Meta>
            + Sync,
    {
        self.execute_block_with_hooks_with_feedback(
            base_db,
            txs,
            plan,
            use_predicted_lanes,
            true,
            make_evm,
            reconfig_evm,
            pre_exec,
            post_exec,
        )
    }

    /// Executes a block in parallel across the persistent worker pool, reusing each worker's
    /// [`Evm<'static, T>`] instance and [`MvMemoryScratch`] shards across blocks, with opt-in
    /// per-transaction [`BlockAccessFeedback`] collection.
    ///
    /// When `collect_feedback` is `false`, skips allocating and building per-transaction
    /// [`TxAccessFeedback`] entries during finalization and returns an empty
    /// [`BlockAccessFeedback`].
    #[allow(clippy::too_many_arguments)]
    pub fn execute_block_with_hooks_with_feedback<
        DB,
        Meta,
        MakeEvm,
        ReconfigEvm,
        PreExec,
        PostExec,
    >(
        &self,
        base_db: &DB,
        txs: &[Recovered<T::Tx>],
        plan: BlockExecutionPlan,
        use_predicted_lanes: bool,
        collect_feedback: bool,
        make_evm: MakeEvm,
        reconfig_evm: ReconfigEvm,
        pre_exec: PreExec,
        post_exec: PostExec,
    ) -> Result<ParallelRawBlockOutput<T, Meta>, ParallelError>
    where
        T::Tx: Typed2718 + Sync,
        T::SpecId: Send + Sync,
        T::TxResultExt: Send,
        DB: DatabaseRef + Sync,
        Meta: Send,
        MakeEvm: Fn(RebindableMvDb) -> Evm<'static, T> + Sync,
        ReconfigEvm: Fn(&mut Evm<'static, T>) + Sync,
        PreExec: Fn(&mut Evm<'_, T>) + Sync,
        PostExec: Fn(
                TxIdx,
                &Recovered<T::Tx>,
                &TxResult<T>,
                &mut PendingState,
                &mut Evm<'_, T>,
                &mut ReadSet,
            ) -> PostExecResult<Meta>
            + Sync,
    {
        let tx_count = txs.len();
        if tx_count == 0 {
            return Ok(ParallelRawBlockOutput {
                outcomes: Vec::new(),
                stats: ParallelStats::default(),
                prefetch_plan: plan.prefetch,
                feedback: BlockAccessFeedback::default(),
            });
        }

        let _dispatch_guard = self.dispatch_lock.lock().unwrap();

        let lane_preds: &[Vec<TxIdx>] =
            if use_predicted_lanes { &plan.lane_predecessors } else { &[] };

        let scratch = self.mv_scratch.lock().unwrap().take().unwrap_or_else(MvMemoryScratch::new);
        let mv_memory = MvMemory::with_scratch(base_db, tx_count, scratch);
        let scheduler = Scheduler::new(tx_count, self.shared.num_threads, lane_preds);
        let slots: Vec<Mutex<HookTxSlot<T, Meta>>> =
            (0..tx_count).map(|_| Mutex::new(HookTxSlot::default())).collect();
        let fatal_db_err: Mutex<Option<crate::DatabaseError>> = Mutex::new(None);

        #[repr(C)]
        struct JobCtx<'a, T, DB, Meta, MakeEvm, ReconfigEvm, PreExec, PostExec>
        where
            T: EvmTypes,
            DB: DatabaseRef + Sync,
        {
            header: JobHeader<T>,
            mv_memory: &'a MvMemory<'a, DB>,
            scheduler: &'a Scheduler,
            txs: &'a [Recovered<T::Tx>],
            slots: &'a [Mutex<HookTxSlot<T, Meta>>],
            fatal_db_err: &'a Mutex<Option<crate::DatabaseError>>,
            make_evm: &'a MakeEvm,
            reconfig_evm: &'a ReconfigEvm,
            pre_exec: &'a PreExec,
            post_exec: &'a PostExec,
        }

        unsafe fn run_job<T, DB, Meta, MakeEvm, ReconfigEvm, PreExec, PostExec>(
            ctx_ptr: *const (),
            evm_slot: &mut Option<WorkerEvmSlot<T>>,
        ) where
            T: EvmTypes,
            T::Tx: Typed2718 + Sync,
            T::SpecId: Send + Sync,
            T::TxResultExt: Send,
            DB: DatabaseRef + Sync,
            Meta: Send,
            MakeEvm: Fn(RebindableMvDb) -> Evm<'static, T> + Sync,
            ReconfigEvm: Fn(&mut Evm<'static, T>) + Sync,
            PreExec: Fn(&mut Evm<'_, T>) + Sync,
            PostExec: Fn(
                    TxIdx,
                    &Recovered<T::Tx>,
                    &TxResult<T>,
                    &mut PendingState,
                    &mut Evm<'_, T>,
                    &mut ReadSet,
                ) -> PostExecResult<Meta>
                + Sync,
        {
            let ctx = unsafe {
                &*(ctx_ptr as *const JobCtx<'_, T, DB, Meta, MakeEvm, ReconfigEvm, PreExec, PostExec>)
            };

            let slot_ref = match evm_slot {
                Some(existing) => {
                    let block_hashes = &mut existing.evm.overlay_db_mut().cache.block_hashes;
                    if !block_hashes.is_empty() {
                        block_hashes.clear();
                    }
                    (ctx.reconfig_evm)(&mut existing.evm);
                    existing
                }
                None => {
                    let state = Rc::new(RefCell::new(RebindState::default()));
                    let db = RebindableMvDb::new(Rc::clone(&state));
                    let evm = (ctx.make_evm)(db);
                    evm_slot.insert(WorkerEvmSlot { evm, state })
                }
            };

            // SAFETY: ctx.mv_memory stays live until all workers finish run_job and signal done.
            let _bind_guard =
                unsafe { RebindGuard::bind(Rc::clone(&slot_ref.state), ctx.mv_memory) };

            let mut local = WorkerLocalQueue::default();
            loop {
                let task = ctx.scheduler.next_task(&mut local);
                match task {
                    Task::Done => break,
                    Task::Execute { tx_idx, incarnation } => {
                        {
                            let mut guard = slot_ref.state.borrow_mut();
                            guard.tx_idx = tx_idx;
                            guard.tracker.reset();
                        }
                        clear_evm_overlay_cache(&mut slot_ref.evm);
                        (ctx.pre_exec)(&mut slot_ref.evm);

                        let raw_outcome = match slot_ref.evm.transact(&ctx.txs[tx_idx]) {
                            Ok(executed) => {
                                let detached = executed.detach();
                                Ok((detached.result, detached.pending_state))
                            }
                            Err(err) => Err(err),
                        };

                        let (dep_abort, base_db_error) = {
                            let guard = slot_ref.state.borrow();
                            (guard.tracker.dependency_abort, guard.tracker.base_db_error)
                        };

                        if let Some(dep_tx) = dep_abort {
                            ctx.mv_memory.mark_estimate(tx_idx);
                            ctx.scheduler.suspend_on_estimate(tx_idx, incarnation, dep_tx);
                            continue;
                        }

                        if base_db_error
                            && let Err(HandlerError::Database(err)) = raw_outcome
                        {
                            let mut guard = ctx.fatal_db_err.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(err);
                            }
                            ctx.scheduler.abort_all();
                            break;
                        }

                        let mut read_set = {
                            let mut guard = slot_ref.state.borrow_mut();
                            core::mem::take(&mut guard.tracker.read_set)
                        };

                        let (write_set, storage_deltas, outcome) = match raw_outcome {
                            Ok((result, mut pending)) => {
                                let hook = (ctx.post_exec)(
                                    tx_idx,
                                    &ctx.txs[tx_idx],
                                    &result,
                                    &mut pending,
                                    &mut slot_ref.evm,
                                    &mut read_set,
                                );
                                let mut accepted_deltas = hook.storage_deltas;
                                accepted_deltas.retain(|(sk, _)| {
                                    if read_set.convert_to_delta_check(*sk) {
                                        pending.remove_storage(&sk.address(), &sk.key());
                                        true
                                    } else {
                                        false
                                    }
                                });
                                let ws = WriteSet::from_pending_state(&pending);
                                (ws, accepted_deltas, Ok((result, pending, hook.meta)))
                            }
                            Err(err) => (WriteSet::default(), Vec::new(), Err(err)),
                        };

                        let writes_changed =
                            ctx.mv_memory.write_tx(tx_idx, incarnation, &write_set, None);

                        {
                            let mut slot = ctx.slots[tx_idx].lock().unwrap();
                            slot.incarnation = incarnation;
                            slot.read_set = read_set;
                            slot.write_set = write_set;
                            slot.storage_deltas = storage_deltas;
                            slot.outcome = Some(outcome);
                        }

                        ctx.scheduler.finish_execution(
                            tx_idx,
                            incarnation,
                            writes_changed,
                            &mut local,
                        );
                    }
                    Task::Validate { tx_idx, incarnation, epoch } => {
                        let is_valid = {
                            let mut slot = ctx.slots[tx_idx].lock().unwrap();
                            if slot.incarnation != incarnation {
                                true
                            } else {
                                let validation =
                                    ctx.mv_memory.validate_read_set(tx_idx, &slot.read_set);
                                if let Err(Some(conflict_loc)) = validation {
                                    match conflict_loc {
                                        MemoryLocation::Account(addr)
                                        | MemoryLocation::StorageWipe(addr) => {
                                            if !slot.conflict_accounts.contains(&addr) {
                                                slot.conflict_accounts.push(addr);
                                            }
                                        }
                                        MemoryLocation::Storage(addr, key) => {
                                            let sk = StorageKey::new(addr, key);
                                            if !slot.conflict_slots.contains(&sk) {
                                                slot.conflict_slots.push(sk);
                                            }
                                        }
                                        MemoryLocation::Code(_) | MemoryLocation::BlockHash(_) => {}
                                    }
                                }
                                validation.is_ok()
                            }
                        };

                        if ctx.scheduler.finish_validation(tx_idx, incarnation, epoch, is_valid) {
                            ctx.mv_memory.mark_estimate(tx_idx);
                            ctx.scheduler.finish_abort(tx_idx, incarnation);
                        }
                    }
                }
            }
        }

        let job_ctx = JobCtx {
            header: JobHeader {
                run_fn: run_job::<T, DB, Meta, MakeEvm, ReconfigEvm, PreExec, PostExec>,
            },
            mv_memory: &mv_memory,
            scheduler: &scheduler,
            txs,
            slots: &slots,
            fatal_db_err: &fatal_db_err,
            make_evm: &make_evm,
            reconfig_evm: &reconfig_evm,
            pre_exec: &pre_exec,
            post_exec: &post_exec,
        };

        // Publish job to all persistent workers.
        {
            let _g = self.shared.park_lock.lock().unwrap();
            self.shared.job_ctx.store(core::ptr::from_ref(&job_ctx).cast_mut().cast(), Ordering::Release);
            self.shared.workers_remaining.store(self.shared.num_threads, Ordering::Release);
            self.shared.job_gen.fetch_add(1, Ordering::SeqCst);
            self.shared.worker_cv.notify_all();
        }

        // Spin briefly, then wait on done_cv until all persistent workers finish.
        let mut spins = 0u32;
        while self.shared.workers_remaining.load(Ordering::Acquire) > 0 {
            if spins < 256 {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            let mut g = self.shared.park_lock.lock().unwrap();
            while self.shared.workers_remaining.load(Ordering::Acquire) > 0 {
                g = self.shared.done_cv.wait(g).unwrap();
            }
        }

        self.shared.job_ctx.store(core::ptr::null_mut(), Ordering::Release);

        // Return cleared MvMemory shard buffers for zero-allocation reuse on the next block.
        *self.mv_scratch.lock().unwrap() = Some(mv_memory.into_scratch());

        finalize_hook_outputs(tx_count, slots, fatal_db_err, plan, &scheduler, collect_feedback)
    }
}

impl<T: EvmTypes> Drop for ParallelWorkerPool<T> {
    fn drop(&mut self) {
        {
            let _g = self.shared.park_lock.lock().unwrap();
            self.shared.shutdown.store(true, Ordering::SeqCst);
            self.shared.job_gen.fetch_add(1, Ordering::SeqCst);
            self.shared.worker_cv.notify_all();
        }
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

fn worker_thread_main<T: EvmTypes>(shared: Arc<PoolShared<T>>) {
    let mut evm_slot: Option<WorkerEvmSlot<T>> = None;
    let mut seen_gen = 0u64;

    loop {
        // Brief spin-wait for <5 us wake latency across consecutive blocks before sleeping on CV.
        let mut spins = 0u32;
        let cur_gen = loop {
            let g = shared.job_gen.load(Ordering::Acquire);
            if g != seen_gen {
                break g;
            }
            if shared.shutdown.load(Ordering::Acquire) {
                return;
            }
            if spins < 512 {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            let mut lock = shared.park_lock.lock().unwrap();
            while shared.job_gen.load(Ordering::Acquire) == seen_gen
                && !shared.shutdown.load(Ordering::Acquire)
            {
                lock = shared.worker_cv.wait(lock).unwrap();
            }
            spins = 0;
        };

        if shared.shutdown.load(Ordering::Acquire) {
            return;
        }
        seen_gen = cur_gen;

        let ctx_ptr = shared.job_ctx.load(Ordering::Acquire);
        if !ctx_ptr.is_null() {
            // SAFETY: caller blocks until workers_remaining drops to 0, and JobCtx is #[repr(C)]
            // with JobHeader<T> as its first field.
            unsafe {
                let f = (*(ctx_ptr as *const JobHeader<T>)).run_fn;
                f(ctx_ptr, &mut evm_slot);
            }
        }

        if shared.workers_remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
            let _g = shared.park_lock.lock().unwrap();
            shared.done_cv.notify_one();
        }
    }
}

/// Post-execution hook output returned for each speculatively executed transaction in
/// [`ParallelExecutor::execute_block_with_hooks`] and
/// [`ParallelWorkerPool::execute_block_with_hooks`].
#[derive(Clone, Debug)]
pub struct PostExecResult<Meta> {
    /// Storage slots modified exclusively via commutative deltas (removed from MVCC absolute
    /// write sets and verified during deterministic sequential commit).
    pub storage_deltas: Vec<(StorageKey, StorageDelta)>,
    /// Chain-specific per-transaction deferred metadata.
    pub meta: Meta,
}

/// Validated per-transaction speculative execution output returned by
/// [`ParallelExecutor::execute_block_with_hooks`].
#[derive_where(Debug; Meta)]
pub struct TxParallelOutcome<T: EvmTypes, Meta> {
    /// Transaction execution result.
    pub result: TxResult<T>,
    /// Detached pending state with accepted `storage_deltas` removed.
    pub pending_state: PendingState,
    /// Validated read set.
    pub read_set: ReadSet,
    /// Validated absolute write set.
    pub write_set: WriteSet,
    /// Accepted commutative storage deltas to fold in deterministic block order.
    pub storage_deltas: Vec<(StorageKey, StorageDelta)>,
    /// Chain-specific deferred metadata.
    pub meta: Meta,
}

/// Raw parallel block execution output returned by [`ParallelExecutor::execute_block_with_hooks`].
#[derive_where(Debug; Meta)]
pub struct ParallelRawBlockOutput<T: EvmTypes, Meta> {
    /// Validated per-transaction outcomes in exact block order `0..txs.len()`.
    pub outcomes: Vec<TxParallelOutcome<T, Meta>>,
    /// Execution and conflict telemetry.
    pub stats: ParallelStats,
    /// Unified block prefetch plan used for this block.
    pub prefetch_plan: PrefetchPlan,
    /// Observed per-transaction non-delta access and conflict feedback for [`AccessPredictor`].
    pub feedback: BlockAccessFeedback,
}

struct HookTxSlot<T: EvmTypes, Meta> {
    incarnation: Incarnation,
    read_set: ReadSet,
    write_set: WriteSet,
    storage_deltas: Vec<(StorageKey, StorageDelta)>,
    outcome: Option<Result<(TxResult<T>, PendingState, Meta), HandlerError>>,
    conflict_accounts: Vec<Address>,
    conflict_slots: Vec<StorageKey>,
}

impl<T: EvmTypes, Meta> Default for HookTxSlot<T, Meta> {
    fn default() -> Self {
        Self {
            incarnation: 0,
            read_set: ReadSet::default(),
            write_set: WriteSet::default(),
            storage_deltas: Vec::new(),
            outcome: None,
            conflict_accounts: Vec::new(),
            conflict_slots: Vec::new(),
        }
    }
}
