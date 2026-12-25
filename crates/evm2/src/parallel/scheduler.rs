//! Lock-free atomic Block-STM cooperative task scheduler with static/stats-guided dependency lanes,
//! direct local lane-successor handoff, batched monotonic execution claiming, and linearizable
//! validation epochs.

use super::mv_memory::{Incarnation, TxIdx};
use std::{
    collections::VecDeque,
    sync::{
        Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

/// Number of contiguous indices claimed per atomic `fetch_add` on the monotonic execution cursor.
const EXEC_BATCH: usize = 2;

/// Worker-local batch of claimed execution indices keeping cursor contention low without tail
/// straggler stalls.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WorkerLocalQueue {
    next_idx: usize,
    end_idx: usize,
    handoff: Option<Task>,
}

/// Next unit of work assigned to a parallel worker thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Task {
    /// Speculatively execute `tx_idx` at `incarnation`.
    Execute { tx_idx: TxIdx, incarnation: Incarnation },
    /// Validate `tx_idx`'s read set from `incarnation` against `MvMemory`.
    Validate { tx_idx: TxIdx, incarnation: Incarnation, epoch: u64 },
    /// All transactions in the block are executed and validated.
    Done,
}

#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

// TxStatus encoding in AtomicU64: (incarnation << 3) | tag
const TAG_MASK: u64 = 0b111;
const TAG_WAITING_LANE: u64 = 0;
const TAG_READY: u64 = 1;
const TAG_EXECUTING: u64 = 2;
const TAG_EXECUTED: u64 = 3;
const TAG_SUSPENDED: u64 = 4;
const TAG_ABORTING: u64 = 5;

#[inline]
const fn pack_state(tag: u64, inc: Incarnation) -> u64 {
    ((inc as u64) << 3) | (tag & TAG_MASK)
}

#[inline]
const fn state_tag(v: u64) -> u64 {
    v & TAG_MASK
}

#[inline]
const fn state_inc(v: u64) -> Incarnation {
    (v >> 3) as Incarnation
}

// Validation state encoding in AtomicU64: (gen << 2) | (validating << 1) | validated
const VAL_VALIDATED: u64 = 0b01;
const VAL_VALIDATING: u64 = 0b10;
const VAL_FLAGS_MASK: u64 = 0b11;
const VAL_GEN_STEP: u64 = 4;

/// Lock-free atomic Block-STM scheduler supporting predicted dependency lanes, direct local lane
/// handoffs, and zero per-tx global `active_tasks` contention (tracks `idle_workers` only when
/// workers actually run out of work).
pub(crate) struct Scheduler {
    tx_count: usize,
    num_workers: usize,
    tx_state: Box<[AtomicU64]>,
    val_state: Box<[AtomicU64]>,
    remaining_lane_preds: Box<[AtomicUsize]>,
    lane_successors: Vec<Vec<TxIdx>>,
    /// Root transactions (`remaining_lane_preds == 0`) with `chain_depth >= 2`, sorted descending
    /// by `(chain_depth, Reverse(tx_idx))` so critical-path lanes start before independent txs.
    priority_roots: Box<[TxIdx]>,
    ever_executed: Box<[AtomicBool]>,
    dep_txs: Box<[AtomicUsize]>,
    has_estimate_waiters: Box<[AtomicBool]>,
    estimate_waiters: Vec<Mutex<Vec<TxIdx>>>,

    /// Monotonic lock-free cursor claiming `priority_roots` 1-by-1 before `execution_idx`.
    priority_cursor: CachePadded<AtomicUsize>,
    /// Monotonic lock-free cursor claiming initial `Ready(0)` batches via `fetch_add(EXEC_BATCH)`.
    execution_idx: CachePadded<AtomicUsize>,
    /// Lock-free cursor advancing across `Executed` transactions for parallel validation.
    validation_idx: CachePadded<AtomicUsize>,
    /// Upper bound (exclusive) on transactions that have ever started validating.
    max_val_touched: CachePadded<AtomicUsize>,
    /// Number of workers currently idle/checking termination (0 during the busy hot path!).
    idle_workers: CachePadded<AtomicUsize>,
    /// Bumped whenever new work is enqueued or validation_idx is lowered while workers may be idle.
    wake_epoch: CachePadded<AtomicUsize>,
    /// Set once all transactions are executed and validated, or on fatal abort.
    done: CachePadded<AtomicBool>,

    /// Side ready queue ONLY for unblocked lane successors, resumed estimate waiters, and aborted
    /// re-executions. Checked lock-free via `ready_len == 0` on the common happy path.
    ready_len: CachePadded<AtomicUsize>,
    ready_queue: Mutex<VecDeque<TxIdx>>,

    /// Sleep/wake coordination used ONLY when no tasks are available after brief spinning.
    parked_waiters: CachePadded<AtomicUsize>,
    park_lock: Mutex<()>,
    park_cv: Condvar,

    /// Relaxed telemetry counters.
    total_executions: CachePadded<AtomicUsize>,
    total_validations: CachePadded<AtomicUsize>,
    estimate_aborts: CachePadded<AtomicUsize>,
    validation_aborts: CachePadded<AtomicUsize>,
}

impl Scheduler {
    /// Creates a scheduler for `tx_count` transactions across `num_workers` worker threads with
    /// optional predicted dependency lanes.
    ///
    /// Every predecessor `p` in `lane_predecessors[i]` must satisfy `p < i`.
    pub(crate) fn new(
        tx_count: usize,
        num_workers: usize,
        lane_predecessors: &[Vec<TxIdx>],
    ) -> Self {
        let mut tx_state = Vec::with_capacity(tx_count);
        let mut remaining_lane_preds = Vec::with_capacity(tx_count);
        let mut lane_successors = vec![Vec::new(); tx_count];
        let mut any_lane_edge = false;

        for i in 0..tx_count {
            let preds = lane_predecessors.get(i).map(Vec::as_slice).unwrap_or(&[]);
            let mut valid_preds = 0usize;
            for &p in preds {
                debug_assert!(p < i, "lane predecessor must precede transaction");
                if p < i {
                    lane_successors[p].push(i);
                    valid_preds += 1;
                    any_lane_edge = true;
                }
            }
            remaining_lane_preds.push(AtomicUsize::new(valid_preds));
            if valid_preds == 0 {
                tx_state.push(AtomicU64::new(pack_state(TAG_READY, 0)));
            } else {
                tx_state.push(AtomicU64::new(pack_state(TAG_WAITING_LANE, 0)));
            }
        }

        let priority_roots = if any_lane_edge {
            let mut chain_depth = vec![1usize; tx_count];
            for i in (0..tx_count).rev() {
                let succs = &mut lane_successors[i];
                if !succs.is_empty() {
                    let mut max_succ_depth = 0usize;
                    for &s in succs.iter() {
                        max_succ_depth = max_succ_depth.max(chain_depth[s]);
                    }
                    chain_depth[i] = 1 + max_succ_depth;
                    if succs.len() > 1 {
                        // Deepest critical-path successor first so direct local handoff always
                        // stays on the longest remaining chain.
                        succs.sort_unstable_by(|&a, &b| {
                            chain_depth[b].cmp(&chain_depth[a]).then_with(|| a.cmp(&b))
                        });
                    }
                }
            }

            let mut roots: Vec<TxIdx> = (0..tx_count)
                .filter(|&i| *remaining_lane_preds[i].get_mut() == 0 && chain_depth[i] >= 2)
                .collect();
            roots.sort_unstable_by(|&a, &b| {
                chain_depth[b].cmp(&chain_depth[a]).then_with(|| a.cmp(&b))
            });
            roots.into_boxed_slice()
        } else {
            Box::default()
        };

        let val_state = (0..tx_count).map(|_| AtomicU64::new(0)).collect();
        let ever_executed = (0..tx_count).map(|_| AtomicBool::new(false)).collect();
        let dep_txs = (0..tx_count).map(|_| AtomicUsize::new(0)).collect();
        let has_estimate_waiters = (0..tx_count).map(|_| AtomicBool::new(false)).collect();
        let estimate_waiters = (0..tx_count).map(|_| Mutex::new(Vec::new())).collect();

        Self {
            tx_count,
            num_workers: num_workers.max(1),
            tx_state: tx_state.into_boxed_slice(),
            val_state,
            remaining_lane_preds: remaining_lane_preds.into_boxed_slice(),
            lane_successors,
            priority_roots,
            ever_executed,
            dep_txs,
            has_estimate_waiters,
            estimate_waiters,
            priority_cursor: CachePadded(AtomicUsize::new(0)),
            execution_idx: CachePadded(AtomicUsize::new(0)),
            validation_idx: CachePadded(AtomicUsize::new(0)),
            max_val_touched: CachePadded(AtomicUsize::new(0)),
            idle_workers: CachePadded(AtomicUsize::new(0)),
            wake_epoch: CachePadded(AtomicUsize::new(0)),
            done: CachePadded(AtomicBool::new(tx_count == 0)),
            ready_len: CachePadded(AtomicUsize::new(0)),
            ready_queue: Mutex::new(VecDeque::new()),
            parked_waiters: CachePadded(AtomicUsize::new(0)),
            park_lock: Mutex::new(()),
            park_cv: Condvar::new(),
            total_executions: CachePadded(AtomicUsize::new(0)),
            total_validations: CachePadded(AtomicUsize::new(0)),
            estimate_aborts: CachePadded(AtomicUsize::new(0)),
            validation_aborts: CachePadded(AtomicUsize::new(0)),
        }
    }

    #[inline]
    fn notify_work_available(&self) {
        if self.idle_workers.load(Ordering::SeqCst) > 0 {
            self.wake_epoch.fetch_add(1, Ordering::SeqCst);
            if self.parked_waiters.load(Ordering::SeqCst) > 0 {
                let _g = self.park_lock.lock().unwrap();
                self.park_cv.notify_all();
            }
        }
    }

    #[inline]
    fn push_ready(&self, tx_idx: TxIdx) {
        {
            let mut q = self.ready_queue.lock().unwrap();
            q.push_back(tx_idx);
            self.ready_len.fetch_add(1, Ordering::Release);
        }
        self.notify_work_available();
    }

    #[inline]
    fn try_claim_execute(&self, idx: TxIdx) -> Option<Task> {
        let st = self.tx_state[idx].load(Ordering::Acquire);
        if state_tag(st) != TAG_READY {
            return None;
        }
        let inc = state_inc(st);
        if self.tx_state[idx]
            .compare_exchange(
                st,
                pack_state(TAG_EXECUTING, inc),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            self.total_executions.fetch_add(1, Ordering::Relaxed);
            Some(Task::Execute { tx_idx: idx, incarnation: inc })
        } else {
            None
        }
    }

    #[inline]
    fn try_claim_ready_queue(&self) -> Option<Task> {
        while self.ready_len.load(Ordering::Acquire) > 0 {
            let popped = {
                let mut q = self.ready_queue.lock().unwrap();
                let item = q.pop_front();
                if item.is_some() {
                    self.ready_len.fetch_sub(1, Ordering::Release);
                }
                item
            };
            let Some(idx) = popped else {
                break;
            };
            if let Some(task) = self.try_claim_execute(idx) {
                return Some(task);
            }
        }
        None
    }

    #[inline]
    fn try_claim_monotonic_exec(&self, local: &mut WorkerLocalQueue) -> Option<Task> {
        loop {
            while local.next_idx < local.end_idx {
                let idx = local.next_idx;
                local.next_idx += 1;
                if let Some(task) = self.try_claim_execute(idx) {
                    return Some(task);
                }
            }
            let cur = self.execution_idx.load(Ordering::Relaxed);
            if cur >= self.tx_count {
                return None;
            }
            let start = self.execution_idx.fetch_add(EXEC_BATCH, Ordering::Relaxed);
            if start >= self.tx_count {
                return None;
            }
            local.next_idx = start;
            local.end_idx = (start + EXEC_BATCH).min(self.tx_count);
        }
    }

    #[inline]
    fn try_claim_validation(&self) -> Option<Task> {
        loop {
            let v = self.validation_idx.load(Ordering::Acquire);
            if v >= self.tx_count {
                return None;
            }
            let st = self.tx_state[v].load(Ordering::Acquire);
            if state_tag(st) != TAG_EXECUTED {
                // Never validate past the first non-Executed tx (prevents O(N^2) validation storms).
                return None;
            }
            let inc = state_inc(st);
            let vs = self.val_state[v].load(Ordering::Acquire);
            if (vs & (VAL_VALIDATED | VAL_VALIDATING)) != 0 {
                let _ = self.validation_idx.compare_exchange(
                    v,
                    v + 1,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
                continue;
            }

            if self.val_state[v]
                .compare_exchange(vs, vs | VAL_VALIDATING, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                if self.tx_state[v].load(Ordering::SeqCst) == st {
                    if v + 1 > self.max_val_touched.load(Ordering::Relaxed) {
                        self.max_val_touched.fetch_max(v + 1, Ordering::SeqCst);
                    }
                    let _ = self.validation_idx.compare_exchange(
                        v,
                        v + 1,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    );
                    self.total_validations.fetch_add(1, Ordering::Relaxed);
                    return Some(Task::Validate {
                        tx_idx: v,
                        incarnation: inc,
                        epoch: vs & !VAL_FLAGS_MASK,
                    });
                }
                self.val_state[v].fetch_and(!VAL_VALIDATING, Ordering::SeqCst);
                continue;
            }
        }
    }

    #[inline]
    fn try_claim_priority_root(&self) -> Option<Task> {
        let len = self.priority_roots.len();
        if len == 0 {
            return None;
        }
        loop {
            let cur = self.priority_cursor.load(Ordering::Relaxed);
            if cur >= len {
                return None;
            }
            let pos = self.priority_cursor.fetch_add(1, Ordering::Relaxed);
            if pos >= len {
                return None;
            }
            let idx = self.priority_roots[pos];
            if let Some(task) = self.try_claim_execute(idx) {
                return Some(task);
            }
        }
    }

    #[inline]
    fn try_claim_any(&self, local: &mut WorkerLocalQueue) -> Option<Task> {
        if let Some(task) = local.handoff.take() {
            return Some(task);
        }
        if let Some(task) = self.try_claim_priority_root() {
            return Some(task);
        }
        if let Some(task) = self.try_claim_ready_queue() {
            return Some(task);
        }
        if local.next_idx < local.end_idx
            && let Some(task) = self.try_claim_monotonic_exec(local)
        {
            return Some(task);
        }
        let e_idx = self.execution_idx.load(Ordering::Relaxed);
        let v_idx = self.validation_idx.load(Ordering::Relaxed);
        if e_idx < self.tx_count && e_idx <= v_idx {
            if let Some(task) = self.try_claim_monotonic_exec(local) {
                return Some(task);
            }
            if let Some(task) = self.try_claim_validation() {
                return Some(task);
            }
        } else {
            if let Some(task) = self.try_claim_validation() {
                return Some(task);
            }
            if e_idx < self.tx_count
                && let Some(task) = self.try_claim_monotonic_exec(local)
            {
                return Some(task);
            }
        }
        self.try_claim_ready_queue()
    }

    #[inline]
    fn invalidate_after(&self, tx_idx: TxIdx) {
        let end = self.max_val_touched.load(Ordering::SeqCst).min(self.tx_count);
        if tx_idx + 1 >= end {
            return;
        }
        for j in (tx_idx + 1)..end {
            let mut cur = self.val_state[j].load(Ordering::Acquire);
            loop {
                let next = (cur.wrapping_add(VAL_GEN_STEP)) & !VAL_VALIDATED;
                match self.val_state[j].compare_exchange_weak(
                    cur,
                    next,
                    Ordering::SeqCst,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
        self.validation_idx.fetch_min(tx_idx + 1, Ordering::SeqCst);
    }

    /// Claims the next execution or validation task, or blocks until work arrives or the block is
    /// complete. Zero global `active_tasks` / `idle_workers` atomics are touched on the busy path!
    #[inline]
    pub(crate) fn next_task(&self, local: &mut WorkerLocalQueue) -> Task {
        if self.done.load(Ordering::Acquire) {
            return Task::Done;
        }
        if let Some(task) = self.try_claim_any(local) {
            return task;
        }
        self.next_task_slow(local)
    }

    #[cold]
    fn next_task_slow(&self, local: &mut WorkerLocalQueue) -> Task {
        // Enter idle state so we can detect quiescence (idle_workers == num_workers) without
        // touching any global atomic counter on the busy fast path!
        self.idle_workers.fetch_add(1, Ordering::SeqCst);
        let mut empty_spins = 0u32;

        loop {
            if self.done.load(Ordering::Acquire) {
                self.idle_workers.fetch_sub(1, Ordering::SeqCst);
                return Task::Done;
            }

            let epoch = self.wake_epoch.load(Ordering::SeqCst);

            if let Some(task) = self.try_claim_any(local) {
                self.idle_workers.fetch_sub(1, Ordering::SeqCst);
                return task;
            }

            if self.idle_workers.load(Ordering::SeqCst) == self.num_workers {
                let _g = self.park_lock.lock().unwrap();
                if self.done.load(Ordering::Acquire) {
                    self.idle_workers.fetch_sub(1, Ordering::SeqCst);
                    return Task::Done;
                }
                if self.idle_workers.load(Ordering::SeqCst) == self.num_workers
                    && self.wake_epoch.load(Ordering::SeqCst) == epoch
                    && self.ready_len.load(Ordering::SeqCst) == 0
                {
                    let mut incomplete_ready = None;
                    let mut incomplete_val = None;
                    for i in 0..self.tx_count {
                        let st = self.tx_state[i].load(Ordering::SeqCst);
                        let tag = state_tag(st);
                        if tag != TAG_EXECUTED {
                            incomplete_ready = Some((i, tag));
                            break;
                        }
                        if (self.val_state[i].load(Ordering::SeqCst) & VAL_VALIDATED) == 0 {
                            incomplete_val = Some(i);
                            break;
                        }
                    }
                    match (incomplete_ready, incomplete_val) {
                        (None, None) => {
                            self.done.store(true, Ordering::Release);
                            self.park_cv.notify_all();
                            self.idle_workers.fetch_sub(1, Ordering::SeqCst);
                            return Task::Done;
                        }
                        (Some((i, TAG_READY)), _) => {
                            {
                                let mut q = self.ready_queue.lock().unwrap();
                                q.push_back(i);
                                self.ready_len.fetch_add(1, Ordering::Release);
                            }
                            self.wake_epoch.fetch_add(1, Ordering::SeqCst);
                            self.park_cv.notify_all();
                            continue;
                        }
                        (_, Some(i)) => {
                            self.validation_idx.fetch_min(i, Ordering::SeqCst);
                            self.wake_epoch.fetch_add(1, Ordering::SeqCst);
                            self.park_cv.notify_all();
                            continue;
                        }
                        _ => {}
                    }
                }
                continue;
            }

            if empty_spins < 64 {
                empty_spins += 1;
                core::hint::spin_loop();
                continue;
            }

            if self.wake_epoch.load(Ordering::SeqCst) != epoch {
                empty_spins = 0;
                continue;
            }

            self.parked_waiters.fetch_add(1, Ordering::SeqCst);
            let mut guard = self.park_lock.lock().unwrap();
            if !self.done.load(Ordering::Acquire)
                && self.wake_epoch.load(Ordering::SeqCst) == epoch
                && self.idle_workers.load(Ordering::SeqCst) < self.num_workers
                && self.ready_len.load(Ordering::SeqCst) == 0
            {
                guard = self.park_cv.wait(guard).unwrap();
            }
            drop(guard);
            self.parked_waiters.fetch_sub(1, Ordering::SeqCst);
            empty_spins = 0;
        }
    }

    /// Completes an execution task after its writes have been installed into `MvMemory`.
    ///
    /// Directly hands off the first unblocked static lane successor into `local.handoff` so
    /// serialized lanes stay L1-cache-hot on one core with zero wake latency.
    pub(crate) fn finish_execution(
        &self,
        tx_idx: TxIdx,
        incarnation: Incarnation,
        writes_changed: bool,
        local: &mut WorkerLocalQueue,
    ) {
        if self.done.load(Ordering::Acquire) {
            return;
        }

        if tx_idx == 0 {
            self.val_state[0].fetch_or(VAL_VALIDATED, Ordering::SeqCst);
        } else {
            self.val_state[tx_idx].fetch_and(!VAL_VALIDATED, Ordering::SeqCst);
        }

        self.tx_state[tx_idx].store(pack_state(TAG_EXECUTED, incarnation), Ordering::SeqCst);

        if tx_idx > 0 && self.validation_idx.load(Ordering::Relaxed) > tx_idx {
            self.validation_idx.fetch_min(tx_idx, Ordering::SeqCst);
        }

        if writes_changed {
            self.invalidate_after(tx_idx);
        }

        // Release static lane successors once this transaction completes its first execution.
        if !self.ever_executed[tx_idx].swap(true, Ordering::AcqRel) {
            for &succ in &self.lane_successors[tx_idx] {
                if self.remaining_lane_preds[succ].fetch_sub(1, Ordering::AcqRel) == 1 {
                    if local.handoff.is_none()
                        && self.tx_state[succ]
                            .compare_exchange(
                                pack_state(TAG_WAITING_LANE, 0),
                                pack_state(TAG_EXECUTING, 0),
                                Ordering::AcqRel,
                                Ordering::Relaxed,
                            )
                            .is_ok()
                    {
                        self.total_executions.fetch_add(1, Ordering::Relaxed);
                        local.handoff = Some(Task::Execute { tx_idx: succ, incarnation: 0 });
                    } else if self.tx_state[succ]
                        .compare_exchange(
                            pack_state(TAG_WAITING_LANE, 0),
                            pack_state(TAG_READY, 0),
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        self.push_ready(succ);
                    }
                }
            }
        }

        // Resume any transactions that were suspended on an Estimate from tx_idx (Dekker-ordered).
        if self.has_estimate_waiters[tx_idx].load(Ordering::SeqCst) {
            let waiters = {
                let mut g = self.estimate_waiters[tx_idx].lock().unwrap();
                self.has_estimate_waiters[tx_idx].store(false, Ordering::Release);
                core::mem::take(&mut *g)
            };
            for waiter in waiters {
                let wst = self.tx_state[waiter].load(Ordering::Acquire);
                if state_tag(wst) == TAG_SUSPENDED
                    && self.dep_txs[waiter].load(Ordering::Acquire) == tx_idx
                {
                    let w_inc = state_inc(wst);
                    if self.tx_state[waiter]
                        .compare_exchange(
                            wst,
                            pack_state(TAG_READY, w_inc),
                            Ordering::SeqCst,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        self.push_ready(waiter);
                    }
                }
            }
        }

        self.notify_work_available();
    }

    /// Suspends `tx_idx` after it aborted mid-execution upon hitting an `Estimate` from `dep_tx`.
    pub(crate) fn suspend_on_estimate(
        &self,
        tx_idx: TxIdx,
        incarnation: Incarnation,
        dep_tx: TxIdx,
    ) {
        self.estimate_aborts.fetch_add(1, Ordering::Relaxed);
        if self.done.load(Ordering::Acquire) {
            return;
        }

        let next_inc = incarnation + 1;
        self.validation_idx.fetch_min(tx_idx, Ordering::SeqCst);

        let mut immediate_ready = false;
        {
            let mut waiters = self.estimate_waiters[dep_tx].lock().unwrap();
            self.has_estimate_waiters[dep_tx].store(true, Ordering::SeqCst);
            if state_tag(self.tx_state[dep_tx].load(Ordering::SeqCst)) == TAG_EXECUTED {
                immediate_ready = true;
                if waiters.is_empty() {
                    self.has_estimate_waiters[dep_tx].store(false, Ordering::Release);
                }
            } else {
                self.dep_txs[tx_idx].store(dep_tx, Ordering::Release);
                self.tx_state[tx_idx]
                    .store(pack_state(TAG_SUSPENDED, next_inc), Ordering::SeqCst);
                waiters.push(tx_idx);
            }
        }

        if immediate_ready {
            self.tx_state[tx_idx].store(pack_state(TAG_READY, next_inc), Ordering::SeqCst);
            self.push_ready(tx_idx);
        }
    }

    /// Finishes a validation task.
    ///
    /// Returns `true` if the caller must now convert `tx_idx`'s writes in `MvMemory` to
    /// `Estimate` markers and call [`Self::finish_abort`].
    pub(crate) fn finish_validation(
        &self,
        tx_idx: TxIdx,
        incarnation: Incarnation,
        start_gen: u64,
        valid: bool,
    ) -> bool {
        if self.done.load(Ordering::Acquire) {
            self.val_state[tx_idx].fetch_and(!VAL_VALIDATING, Ordering::SeqCst);
            return false;
        }

        let expected_exec = pack_state(TAG_EXECUTED, incarnation);
        if self.tx_state[tx_idx].load(Ordering::SeqCst) != expected_exec {
            self.val_state[tx_idx].fetch_and(!VAL_VALIDATING, Ordering::SeqCst);
            return false;
        }

        if valid {
            let mut needs_reval;
            let mut cur = self.val_state[tx_idx].load(Ordering::Acquire);
            loop {
                let next = if (cur & !VAL_FLAGS_MASK) == start_gen {
                    needs_reval = false;
                    (cur & !VAL_VALIDATING) | VAL_VALIDATED
                } else {
                    needs_reval = true;
                    cur & !VAL_FLAGS_MASK
                };
                match self.val_state[tx_idx].compare_exchange_weak(
                    cur,
                    next,
                    Ordering::SeqCst,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            if needs_reval {
                self.validation_idx.fetch_min(tx_idx, Ordering::SeqCst);
                self.notify_work_available();
            }
            return false;
        }

        let won_abort = self.tx_state[tx_idx]
            .compare_exchange(
                expected_exec,
                pack_state(TAG_ABORTING, incarnation),
                Ordering::SeqCst,
                Ordering::Relaxed,
            )
            .is_ok();
        self.val_state[tx_idx].fetch_and(!VAL_FLAGS_MASK, Ordering::SeqCst);

        if won_abort {
            self.validation_aborts.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Completes an abort after `tx_idx`'s writes have been replaced with `Estimate` markers in
    /// `MvMemory`, re-queuing `tx_idx` at `incarnation + 1` and invalidating downstream txs.
    pub(crate) fn finish_abort(&self, tx_idx: TxIdx, aborted_incarnation: Incarnation) {
        if self.done.load(Ordering::Acquire) {
            return;
        }

        self.invalidate_after(tx_idx);
        self.validation_idx.fetch_min(tx_idx, Ordering::SeqCst);
        self.tx_state[tx_idx]
            .store(pack_state(TAG_READY, aborted_incarnation + 1), Ordering::SeqCst);
        self.push_ready(tx_idx);
    }

    /// Signals a fatal error so all worker threads exit promptly.
    pub(crate) fn abort_all(&self) {
        self.done.store(true, Ordering::Release);
        let _g = self.park_lock.lock().unwrap();
        self.park_cv.notify_all();
    }

    /// Returns telemetry counters accumulated during scheduling.
    pub(crate) fn counters(&self) -> (usize, usize, usize, usize) {
        (
            self.total_executions.load(Ordering::Relaxed),
            self.total_validations.load(Ordering::Relaxed),
            self.estimate_aborts.load(Ordering::Relaxed),
            self.validation_aborts.load(Ordering::Relaxed),
        )
    }

    #[cfg(test)]
    pub(crate) fn priority_roots(&self) -> &[TxIdx] {
        &self.priority_roots
    }

    #[cfg(test)]
    pub(crate) fn lane_successors(&self, tx_idx: TxIdx) -> &[TxIdx] {
        &self.lane_successors[tx_idx]
    }
}
