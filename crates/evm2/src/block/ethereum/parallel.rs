//! Optimistic parallel execution of a block's transactions.
//!
//! [`EthBlockExecutor::execute_transactions_parallel`] runs a block's transactions speculatively on
//! worker threads and commits them on the calling thread in block order, so the result is exactly
//! that of sequential execution:
//!
//! 1. Workers take transactions in block order and execute each on their own [`Evm`] over a
//!    multi-version view of the block's state: a read of transaction `i` sees the latest write any
//!    transaction `j < i` published, committed or still speculative, and otherwise the state before
//!    the first transaction. Every value read is recorded, and the transaction's writes are
//!    published to the view as soon as it finishes, so later transactions can read them before it
//!    commits.
//! 2. The calling thread commits transactions in order. Once every earlier transaction committed,
//!    transaction `i` is valid if each value it read still equals the committed value: execution is
//!    deterministic in its reads, so it then produced exactly the sequential result. A valid
//!    transaction is committed as executed; an invalid one is executed again on the executor's own
//!    EVM, which holds the sequential state, and its committed writes replace the speculative ones.
//!
//! Once every transaction has started, workers with nothing left to do execute again, ahead of the
//! committer, the results whose reads an earlier execution has since overwritten, so that it
//! commits them instead of executing them itself.
//!
//! Commits stream: each transaction's state update reaches the executor's state hook (see
//! [`BlockExecutor::set_state_hook`]) the moment its prefix of the block is committed, in block
//! order, rather than when the block finishes, so a state-root task can hash a transaction's
//! changes while later ones still execute. The `on_speculative` callback additionally sees every
//! speculative write-set as soon as a worker finishes it, before validation, for prefetching the
//! trie nodes the commit will need.
//!
//! Two hot keys would otherwise make most transactions conflict, and are treated specially:
//!
//! - The block beneficiary is written by nearly every transaction. Workers run with
//!   [`Evm::set_defer_beneficiary_reward`]: a transaction that does not read the beneficiary itself
//!   never loads it, and the reward is credited when the transaction commits. A transaction that
//!   does read it executes again sequentially.
//! - Contracts such as wrapped ether or a pool manager hold a balance that many transactions change
//!   but few read. A transaction that only credits an account, or debits it after checking that it
//!   covers the debit, does not depend on the exact balance: the state records which balances
//!   execution read exactly (see [`State::set_track_balance_reads`]), and an earlier change to any
//!   other balance leaves the execution valid. Its own change is then applied as a delta over the
//!   balance earlier transactions left.
//!
//! [`State::set_track_balance_reads`]: crate::evm::State::set_track_balance_reads

use super::{
    EthBlockExecutor, EthTransactionResultWithState,
    execution::{execute_transaction_without_commit, map_transaction_error},
};
use crate::{
    Evm, EvmFeatures, EvmTypes, TxResultWithState, TxStateChanges,
    block::{BlockExecutionError, BlockExecutor, ExecutableTx, ReceiptBuilder},
    bytecode::Bytecode,
    evm::{AccountFlags, AccountInfo, Cache, DbResult, DynDatabase, DynDatabaseRef, PendingState},
    interpreter::{Host, Word},
};
use alloc::{boxed::Box, collections::BTreeSet, vec::Vec};
use alloy_consensus::{
    Transaction,
    transaction::{Recovered, TransactionEnvelope, TxHashRef},
};
use alloy_eips::eip2718::Typed2718;
use alloy_primitives::{
    Address, B256, KECCAK256_EMPTY,
    map::{AddressMap, B256Map, HashMap, HashSet},
};
use core::{
    borrow::Borrow,
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    ops::Deref,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Mutex, RwLock},
    thread::Thread,
};

/// Number of lock shards of the multi-version account and storage maps.
const SHARDS: usize = 64;

/// Times an idle worker polls for results to execute again before parking.
const TAIL_SPINS: u32 = 1 << 8;

/// How long an idle worker parks between polls for results to execute again.
const TAIL_PARK: core::time::Duration = core::time::Duration::from_micros(20);

/// Counters of one parallel block execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParallelExecutionStats {
    /// Transactions committed.
    pub transactions: usize,
    /// Transactions committed from their speculative execution.
    pub speculative: usize,
    /// Transactions executed again on the executor because their speculative execution read
    /// stale state, failed, or read the beneficiary.
    pub reexecuted: usize,
}

impl<'a, T, R> EthBlockExecutor<'a, T, R>
where
    T: EvmTypes<Tx: Typed2718 + Send + Sync>,
    R: ReceiptBuilder<Transaction: Transaction + TxHashRef>,
    TxResultWithState<T>: Send,
{
    /// Executes and commits `transactions` in parallel, with exactly the result of executing
    /// them one by one with [`BlockExecutor::execute_transaction`].
    ///
    /// See the [module documentation](self) for how it works.
    ///
    /// - `base` is the state the executor's EVM reads beneath its overlay, shared with the workers:
    ///   it must hold the same state as the executor's backing database.
    /// - `make_evm` builds a worker EVM over the database it is given, with the executor's spec,
    ///   configuration and block environment. Its database is replaced before every transaction,
    ///   and beneficiary reward deferral and balance read tracking are turned on.
    /// - `threads` is the number of worker threads. With one thread, or fewer than two
    ///   transactions, transactions execute sequentially on the calling thread.
    /// - `on_speculative` observes each speculative execution's changes, by transaction index, as
    ///   soon as a worker finishes it and before it is validated: hints for prefetching, not
    ///   committed state. Committed changes stream through the executor's state hook.
    ///
    /// On failure the transactions before the failing one are committed, and the executor must be
    /// discarded.
    ///
    /// Call it after [`BlockExecutor::apply_pre_execution_changes`] and before any transaction of
    /// the block. Do not attach a block access list for reads: workers would not enforce it.
    /// Building one works, because transactions commit in block order.
    pub fn execute_transactions_parallel<'s, Tx, B, F, H>(
        &mut self,
        transactions: impl IntoIterator<Item = Tx>,
        base: &'s B,
        make_evm: F,
        threads: NonZeroUsize,
        on_speculative: H,
    ) -> Result<ParallelExecutionStats, BlockExecutionError>
    where
        Tx: ExecutableTx<Self>,
        B: DynDatabaseRef + Sync + ?Sized,
        F: for<'x> Fn(Box<dyn DynDatabase + 'x>) -> Evm<'x, T> + Sync,
        H: Fn(usize, TxStateChanges<'_>) + Sync,
    {
        let (evm_txs, txs): (Vec<_>, Vec<_>) =
            transactions.into_iter().map(ExecutableTx::into_parts).unzip();
        let mut stats = ParallelExecutionStats { transactions: txs.len(), ..Default::default() };
        if threads.get() == 1 || txs.len() < 2 {
            for (evm_tx, tx) in evm_txs.into_iter().zip(txs) {
                self.execute_transaction((evm_tx, tx))?;
            }
            stats.reexecuted = stats.transactions;
            return Ok(stats);
        }

        let store = MvStore::new(self.evm.overlay_db().cache.clone(), base);
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let workers = threads.get().min(txs.len());
        let results = Results::new(workers, txs.len());
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let (store, next, abort, evm_txs, results) =
                    (&store, &next, &abort, &evm_txs, &results);
                let (make_evm, on_speculative) = (&make_evm, &on_speculative);
                scope.spawn(move || {
                    run_worker(store, next, abort, evm_txs, make_evm, on_speculative, results);
                });
            }
            let result = self.commit_in_order(&store, &evm_txs, &txs, &results, &mut stats);
            abort.store(true, Ordering::Relaxed);
            result
        })?;
        Ok(stats)
    }

    /// Validates and commits speculative executions in block order, executing invalid ones again.
    fn commit_in_order<X: Borrow<R::Transaction>>(
        &mut self,
        store: &MvStore<'_, impl DynDatabaseRef + Sync + ?Sized>,
        evm_txs: &[Recovered<T::Tx>],
        txs: &[X],
        results: &Results<Speculative<T>>,
        stats: &mut ParallelExecutionStats,
    ) -> Result<(), BlockExecutionError> {
        for (index, (evm_tx, tx)) in evm_txs.iter().zip(txs).enumerate() {
            let Speculative { outcome, reward, mut reads, writes } =
                results.take(index).expect("parallel execution workers exited without a result");
            let tx = tx.borrow();
            let version = version(index);

            self.set_transaction_block_access_index();
            self.validate_transaction_gas_limit(tx.gas_limit())?;
            let blob_gas_used = tx.blob_gas_used().unwrap_or_default();
            self.validate_transaction_blob_gas(blob_gas_used)?;

            match self.accept_speculative(outcome, reward, &mut reads, evm_tx.signer()) {
                Some(result) => {
                    // The worker published every write but the credited reward, which workers
                    // never read.
                    stats.speculative += 1;
                    // Commit as `commit_transaction` does.
                    let TxResultWithState { result, pending_state, .. } = result;
                    // Later transactions read the balances it changed as deltas over earlier
                    // ones at what it committed, not at what its execution saw.
                    for (address, ..) in &reads.rebase {
                        if let Some(account) = pending_state.accounts.get(address)
                            && account.is_changed()
                        {
                            store.republish_account(version, *address, account.present.as_ref());
                        }
                    }
                    self.commit_pending_state(&pending_state);
                    self.record_receipt(tx.tx_type(), blob_gas_used, result);
                }
                None => {
                    stats.reexecuted += 1;
                    let result = execute_transaction_without_commit(&mut self.evm, evm_tx)
                        .map_err(|error| map_transaction_error(error, *tx.tx_hash()))?;
                    // Overwrite the speculative writes before dropping stale ones: a worker
                    // reading in between must never fall through to an older version.
                    let mut committed = Vec::new();
                    store.publish(version, &result.pending_state, &mut committed);
                    // Later results may have read the stale writes: have idle workers check
                    // them again.
                    results.revalidate.fetch_min(index + 1, Ordering::AcqRel);
                    let committed = committed.into_iter().collect::<HashSet<_>>();
                    store.unpublish(
                        version,
                        writes.iter().filter(|write| !committed.contains(*write)),
                    );
                    self.commit_transaction(EthTransactionResultWithState::new(
                        result,
                        tx.tx_type(),
                        blob_gas_used,
                    ))?;
                }
            }
        }
        Ok(())
    }

    /// Returns a speculative result with its beneficiary `reward` credited, or `None` when it
    /// must execute again. Every earlier transaction has committed.
    fn accept_speculative(
        &mut self,
        outcome: Option<TxResultWithState<T>>,
        reward: Word,
        reads: &mut ReadSet,
        sender: Address,
    ) -> Option<TxResultWithState<T>> {
        let mut outcome = outcome?;
        if !reads.validate(&mut self.evm, &outcome.pending_state, &sender).unwrap_or(false) {
            return None;
        }
        if !rebase_balances(&mut outcome.pending_state, &reads.rebase) {
            return None;
        }
        if !self.evm.feature(EvmFeatures::FEE_CHARGE) {
            return Some(outcome);
        }
        // The transaction read or wrote the beneficiary itself, so the reward would land on
        // state it already changed: let the sequential EVM order the two.
        let beneficiary = self.evm.block_env().beneficiary;
        if outcome.pending_state.accounts.contains_key(&beneficiary)
            || reads.accounts.iter().any(|(address, _)| *address == beneficiary)
        {
            return None;
        }
        // Credit the reward as the default settlement would have: load, touch, add.
        let original = self.evm.read_account_info(&beneficiary).ok()?;
        let current =
            credit_reward(original.as_ref(), reward, self.evm.feature(EvmFeatures::EIP161))?;
        outcome.pending_state.insert_account(beneficiary, original, current);
        if let Some(account) = outcome.pending_state.accounts.get_mut(&beneficiary) {
            account.flags.insert(AccountFlags::TOUCHED);
        }
        Some(outcome)
    }
}

/// Applies the balance changes `pending` made without reading the balances exactly over the
/// balances earlier transactions left: `rebase` holds each account's balance read and the one
/// committed. Returns `false` when the transaction must execute again.
fn rebase_balances(pending: &mut PendingState, rebase: &[(Address, Word, Word)]) -> bool {
    for &(address, read, now) in rebase {
        let Some(account) = pending.accounts.get_mut(&address) else { continue };
        let (Some(original), Some(present)) = (&mut account.original, &mut account.present) else {
            return false;
        };
        if original.balance != read {
            return false;
        }
        original.balance = now;
        present.balance = present.balance.wrapping_sub(read).wrapping_add(now);
        // Emptiness decides EIP-161 deletion, which the execution settled on its balances.
        if present.is_empty() {
            return false;
        }
    }
    true
}

/// Returns the beneficiary `original` after the default settlement credits `reward` to it:
/// load, touch, add. Returns `None` when the sequential EVM must order the touch.
fn credit_reward(
    original: Option<&AccountInfo>,
    reward: Word,
    eip161: bool,
) -> Option<Option<AccountInfo>> {
    match original {
        Some(info) if reward.is_zero() => {
            // Touching an existing empty account deletes it under EIP-161.
            if info.is_empty() && eip161 {
                return None;
            }
            Some(Some(info.clone()))
        }
        // Before EIP-161, touching an absent account creates it empty: let the sequential EVM do
        // it.
        None if reward.is_zero() && !eip161 => None,
        None if reward.is_zero() => Some(None),
        Some(info) => {
            let mut info = info.clone();
            info.balance = info.balance.wrapping_add(reward);
            // A reward that wraps the balance to zero leaves an empty account, which EIP-161
            // deletes.
            if info.is_empty() && eip161 {
                return None;
            }
            Some(Some(info))
        }
        None => Some(Some(AccountInfo { balance: reward, ..AccountInfo::empty() })),
    }
}

/// Returns the multi-version store version holding the writes of the transaction at `index`.
/// Version 0 is the state before the first transaction.
#[inline]
fn version(index: usize) -> u32 {
    u32::try_from(index + 1).expect("block has fewer than 2^32 transactions")
}

/// Executes transactions speculatively until none are left or the committer stops.
fn run_worker<T, F, H>(
    store: &MvStore<'_, impl DynDatabaseRef + Sync + ?Sized>,
    next: &AtomicUsize,
    abort: &AtomicBool,
    queue: &[Recovered<T::Tx>],
    make_evm: &F,
    on_speculative: &H,
    results: &Results<Speculative<T>>,
) where
    T: EvmTypes<Tx: Typed2718>,
    F: for<'x> Fn(Box<dyn DynDatabase + 'x>) -> Evm<'x, T>,
    H: Fn(usize, TxStateChanges<'_>),
{
    let _exit = WorkerExit(results);
    // A panic outside the guarded execution, such as in `make_evm` or `on_speculative`, must not
    // leave transactions waiting on one this worker never finishes: stop the block instead.
    let _abort = AbortOnUnwind(abort);
    let view_version = Cell::new(0);
    let reads = RefCell::new(ReadSet::default());
    let mut evm = None;
    loop {
        let index = next.fetch_add(1, Ordering::Relaxed);
        if index >= queue.len() || abort.load(Ordering::Relaxed) {
            break;
        }
        let evm_tx = &queue[index];
        let version = version(index);
        let worker_evm = evm.get_or_insert_with(|| {
            let view = TxView { store, version: &view_version, reads: &reads };
            let mut evm = make_evm(Box::new(view));
            evm.set_defer_beneficiary_reward(true);
            evm.set_track_balance_reads(true);
            evm
        });
        // Values cached at the previous transaction's version are stale; code is
        // content-addressed and stays valid.
        let cache = &mut worker_evm.overlay_db_mut().cache;
        cache.accounts.clear();
        cache.storage.clear();
        view_version.set(version);
        // Reset the withheld reward, so that a transaction settled without the default settlement
        // reads none rather than the previous transaction's.
        worker_evm.set_defer_beneficiary_reward(true);
        worker_evm.state_mut().clear_transaction_state();
        let mut writes = Vec::new();
        // Speculative reads may mix versions into state no sequential execution could produce:
        // treat a panic like any other failed speculation and rebuild the EVM.
        let executed = catch_unwind(AssertUnwindSafe(|| {
            worker_evm.transact(evm_tx).ok().map(|executed| executed.detach())
        }));
        let (outcome, reward) = match executed {
            Ok(outcome) => (outcome, worker_evm.deferred_beneficiary_reward().unwrap_or_default()),
            Err(_) => {
                evm = None;
                (None, Default::default())
            }
        };
        if let Some(outcome) = &outcome {
            store.publish(version, &outcome.pending_state, &mut writes);
            on_speculative(index, outcome.pending_state.changes());
        }
        let reads = core::mem::take(&mut *reads.borrow_mut());
        results.put(index, Speculative { outcome, reward, reads, writes });
    }

    // Every transaction was handed out, and the committer is still behind: execute again, ahead
    // of it, the results whose reads earlier executions have since overwritten, so that it can
    // commit them instead of executing them itself.
    let Some(evm) = &mut evm else { return };
    let mut idle = 0;
    while !abort.load(Ordering::Relaxed) {
        let index = results.revalidate.load(Ordering::Acquire);
        if index >= queue.len() {
            // Wait for the committer to execute a transaction again, which can make later results
            // stale, or to finish, without taking a core it may need.
            idle += 1;
            if idle < TAIL_SPINS {
                core::hint::spin_loop();
            } else {
                std::thread::park_timeout(TAIL_PARK);
            }
            continue;
        }
        if results
            .revalidate
            .compare_exchange_weak(index, index + 1, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            continue;
        }
        idle = 0;
        if index <= results.committing.load(Ordering::Acquire) {
            continue;
        }
        let mut stop = false;
        results.update(index, |speculative| {
            let version = version(index);
            if let Some(outcome) = &speculative.outcome
                && speculative.reads.validate_at(
                    store,
                    version,
                    &outcome.pending_state,
                    &queue[index].signer(),
                )
            {
                return;
            }
            let evm_tx = &queue[index];
            let cache = &mut evm.overlay_db_mut().cache;
            cache.accounts.clear();
            cache.storage.clear();
            view_version.set(version);
            evm.set_defer_beneficiary_reward(true);
            evm.state_mut().clear_transaction_state();
            let mut writes = Vec::new();
            let executed = catch_unwind(AssertUnwindSafe(|| {
                evm.transact(evm_tx).ok().map(|executed| executed.detach())
            }));
            let Ok(outcome) = executed else {
                // The EVM may be left inconsistent: keep the stale result and stop.
                reads.borrow_mut().clear();
                stop = true;
                return;
            };
            let reward = evm.deferred_beneficiary_reward().unwrap_or_default();
            if let Some(outcome) = &outcome {
                store.publish(version, &outcome.pending_state, &mut writes);
                on_speculative(index, outcome.pending_state.changes());
            }
            store.unpublish(
                version,
                speculative.writes.iter().filter(|write| !writes.contains(write)),
            );
            let reads = core::mem::take(&mut *reads.borrow_mut());
            *speculative = Speculative { outcome, reward, reads, writes };
        });
        if stop {
            return;
        }
    }
}

/// One speculative execution sent from a worker to the committer.
struct Speculative<T: EvmTypes> {
    /// Detached result, or `None` when execution failed.
    outcome: Option<TxResultWithState<T>>,
    /// Beneficiary reward withheld from the result.
    reward: Word,
    /// Values the execution read from the multi-version store.
    reads: ReadSet,
    /// Keys the execution published to the multi-version store.
    writes: Vec<WriteKey>,
}

/// The values one speculative execution read.
#[derive(Debug, Default)]
struct ReadSet {
    accounts: Vec<(Address, Option<AccountInfo>)>,
    storage: Vec<(Address, Word, Word)>,
    /// Accounts whose committed balance differs from the one read, which the execution did not
    /// read exactly: the balance read and the committed one, filled by [`Self::validate`].
    rebase: Vec<(Address, Word, Word)>,
}

impl ReadSet {
    fn clear(&mut self) {
        self.accounts.clear();
        self.storage.clear();
        self.rebase.clear();
    }

    /// Returns whether every read sees the same value in the committed state of `evm`, the
    /// executor's EVM, which holds the sequential state, or only a balance the execution of
    /// `pending`, sent by `sender`, did not read exactly, which it records to rebase.
    fn validate<T: EvmTypes>(
        &mut self,
        evm: &mut Evm<'_, T>,
        pending: &PendingState,
        sender: &Address,
    ) -> DbResult<bool> {
        let Self { accounts, storage, rebase } = self;
        rebase.clear();
        for (address, value) in accounts.iter() {
            let now = evm.read_account_info(address)?;
            if now != *value {
                let Some(floor) = delta_floor(pending, sender, address) else { return Ok(false) };
                let (Some(read), Some(committed)) = (value, &now) else { return Ok(false) };
                if !balance_only_change(read, committed, floor) {
                    return Ok(false);
                }
                match rebase.iter().find(|(rebased, ..)| rebased == address) {
                    // Reads of one account at different versions cannot both be rebased.
                    Some(&(_, balance, _)) if balance != read.balance => return Ok(false),
                    Some(_) => {}
                    None => rebase.push((*address, read.balance, committed.balance)),
                }
            }
            // A worker reads every slot of an account it read as absent as zero, without asking
            // the store, while the executor still sees committed slots of such an account.
            if value.is_none()
                && evm
                    .overlay_db()
                    .cache
                    .storage
                    .get(address)
                    .is_some_and(|storage| !storage.slots.is_empty())
            {
                return Ok(false);
            }
        }
        for (address, key, value) in storage.iter() {
            if evm.read_storage(address, key)? != *value {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl ReadSet {
    /// Returns whether every read still sees the same value in `store` at `version`: the latest
    /// writes of earlier transactions, committed or speculative.
    fn validate_at<B: DynDatabaseRef + Sync + ?Sized>(
        &self,
        store: &MvStore<'_, B>,
        version: u32,
        pending: &PendingState,
        sender: &Address,
    ) -> bool {
        self.accounts.iter().all(|(address, value)| {
            store.account(address, version).is_ok_and(|info| {
                let info = info.as_ref().map(AccountInfo::clone_no_code);
                info == *value
                    || matches!((value, &info), (Some(read), Some(now))
                        if delta_floor(pending, sender, address)
                            .is_some_and(|floor| balance_only_change(read, now, floor)))
            })
        }) && self.storage.iter().all(|(address, key, value)| {
            store.storage(address, key, version).is_ok_and(|v| v == *value)
        })
    }
}

/// Returns the lowest balance of `address` the execution of `pending`, sent by `sender`, needs
/// when it did not read the balance exactly, or `None` when it did. The sender's balance pays
/// for gas, which the execution checks exactly.
fn delta_floor(pending: &PendingState, sender: &Address, address: &Address) -> Option<Word> {
    let reads = &pending.balance_reads;
    if address == sender || reads.observed.contains(address) {
        return None;
    }
    Some(reads.floors.get(address).copied().unwrap_or_default())
}

/// Returns whether an account read as `read` and now `now` differs at most in a balance that
/// still covers `floor`, with the same emptiness, which EIP-161 and new-account gas depend on.
fn balance_only_change(read: &AccountInfo, now: &AccountInfo, floor: Word) -> bool {
    if now.balance < floor || read.is_empty() != now.is_empty() {
        return false;
    }
    let mut rebased = read.clone();
    rebased.balance = now.balance;
    rebased == *now
}

/// A key a transaction published to the multi-version store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum WriteKey {
    Account(Address),
    Storage(Address, Word),
    Wipe(Address),
}

/// One lock shard of account versions.
type AccountShard = RwLock<AddressMap<Versions<Option<AccountInfo>>>>;

/// One lock shard of storage slot versions.
type StorageShard = RwLock<HashMap<(Address, Word), Versions<Word>>>;

/// Multi-version state of a block in execution.
///
/// Transaction `i` publishes its writes at version `i + 1`. Reading at version `v` returns the
/// latest write below `v`, then the state before the first transaction: the executor's overlay at
/// the start (pre-execution changes), then the base database. A storage wipe at a version shadows
/// every slot write of that account below it, as in [`CacheDB`](crate::evm::CacheDB).
struct MvStore<'s, B: ?Sized> {
    /// Executor overlay before the first transaction.
    initial: Cache,
    /// Backing database beneath the overlay.
    base: &'s B,
    accounts: Box<[CachePadded<AccountShard>]>,
    storage: Box<[CachePadded<StorageShard>]>,
    wipes: RwLock<AddressMap<BTreeSet<u32>>>,
    has_wipes: AtomicBool,
    contracts: RwLock<B256Map<Bytecode>>,
}

impl<'s, B: DynDatabaseRef + Sync + ?Sized> MvStore<'s, B> {
    fn new(initial: Cache, base: &'s B) -> Self {
        Self {
            initial,
            base,
            accounts: (0..SHARDS).map(|_| CachePadded::default()).collect(),
            storage: (0..SHARDS).map(|_| CachePadded::default()).collect(),
            wipes: RwLock::default(),
            has_wipes: AtomicBool::new(false),
            contracts: RwLock::default(),
        }
    }

    #[inline]
    fn account_shard(&self, address: &Address) -> &AccountShard {
        &self.accounts[address[19] as usize % SHARDS]
    }

    #[inline]
    fn storage_shard(&self, address: &Address, key: &Word) -> &StorageShard {
        &self.storage[(address[19] as usize ^ key.as_limbs()[0] as usize) % SHARDS]
    }

    /// Returns the latest account write below `version`.
    fn account_version(&self, address: &Address, version: u32) -> Option<Option<AccountInfo>> {
        let shard = self.account_shard(address).read().expect("lock poisoned");
        let (_, info) = shard.get(address)?.latest_below(version)?;
        Some(info.clone())
    }

    /// Returns the account before the first transaction.
    fn account_initial(&self, address: &Address) -> DbResult<Option<AccountInfo>> {
        match self.initial.accounts.get(address) {
            Some(info) => Ok(info.clone()),
            None => self.base.get_account(address),
        }
    }

    /// Reads an account at `version`.
    fn account(&self, address: &Address, version: u32) -> DbResult<Option<AccountInfo>> {
        match self.account_version(address, version) {
            Some(info) => Ok(info),
            None => self.account_initial(address),
        }
    }

    /// Reads a storage slot at `version`: the latest value written below it, or zero after a later
    /// wipe, then the state before the first transaction.
    fn storage(&self, address: &Address, key: &Word, version: u32) -> DbResult<Word> {
        let wipe = if self.has_wipes.load(Ordering::Acquire) {
            let wipes = self.wipes.read().expect("lock poisoned");
            wipes.get(address).and_then(|wipes| wipes.range(..version).next_back().copied())
        } else {
            None
        };
        let written = {
            let shard = self.storage_shard(address, key).read().expect("lock poisoned");
            shard
                .get(&(*address, *key))
                .and_then(|versions| versions.latest_below(version))
                .map(|(at, &value)| (at, value))
        };
        match (written, wipe) {
            // A transaction that wipes and then writes a slot publishes both at its version.
            (Some((_, value)), None) => Ok(value),
            (Some((at, value)), Some(wipe)) if at >= wipe => Ok(value),
            (_, Some(_)) => Ok(Word::ZERO),
            (None, None) => self.storage_initial(address, key),
        }
    }

    /// Returns a slot before the first transaction.
    fn storage_initial(&self, address: &Address, key: &Word) -> DbResult<Word> {
        if let Some(storage) = self.initial.storage.get(address) {
            if let Some(value) = storage.slots.get(key) {
                return Ok(*value);
            }
            if storage.wiped {
                return Ok(Word::ZERO);
            }
        }
        if let Some(None) = self.initial.accounts.get(address) {
            return Ok(Word::ZERO);
        }
        self.base.get_storage(address, key)
    }

    /// Reads bytecode by hash: deployed in this block, before it, or in the base database.
    fn code(&self, code_hash: &B256) -> DbResult<Bytecode> {
        if let Some(code) = self.contracts.read().expect("lock poisoned").get(code_hash) {
            return Ok(code.clone());
        }
        if let Some(code) = self.initial.contracts.get(code_hash) {
            return Ok(code.clone());
        }
        self.base.get_code_by_hash(code_hash)
    }

    /// Publishes a transaction's writes at `version`, as [`CacheDB`](crate::evm::CacheDB) commits
    /// them, and appends the keys written to `writes`.
    fn publish(&self, version: u32, pending: &PendingState, writes: &mut Vec<WriteKey>) {
        for (&address, account) in &pending.accounts {
            let storage = &account.storage;
            let mut wiped = storage.wiped || account.discards_storage();
            if account.is_changed() && account.present.is_none() {
                wiped = true;
            }
            if wiped {
                self.has_wipes.store(true, Ordering::Release);
                self.wipes
                    .write()
                    .expect("lock poisoned")
                    .entry(address)
                    .or_default()
                    .insert(version);
                writes.push(WriteKey::Wipe(address));
            }
            for (&key, slot) in storage.changed_slots() {
                let mut shard = self.storage_shard(&address, &key).write().expect("lock poisoned");
                shard.entry((address, key)).or_default().insert(version, slot.current);
                writes.push(WriteKey::Storage(address, key));
            }
            if let Some((code_hash, code)) = account.changed_code() {
                self.contracts
                    .write()
                    .expect("lock poisoned")
                    .entry(code_hash)
                    .or_insert_with(|| code.clone());
            }
            if account.is_changed() {
                let info = account.present.as_ref().map(AccountInfo::clone_no_code);
                let mut shard = self.account_shard(&address).write().expect("lock poisoned");
                shard.entry(address).or_default().insert(version, info);
                writes.push(WriteKey::Account(address));
            }
        }
    }

    /// Removes the writes a speculative execution published at `version`.
    fn unpublish<'w>(&self, version: u32, writes: impl IntoIterator<Item = &'w WriteKey>) {
        for write in writes {
            match write {
                WriteKey::Account(address) => {
                    let mut shard = self.account_shard(address).write().expect("lock poisoned");
                    if let Some(versions) = shard.get_mut(address) {
                        versions.remove(version);
                    }
                }
                WriteKey::Storage(address, key) => {
                    let mut shard =
                        self.storage_shard(address, key).write().expect("lock poisoned");
                    if let Some(versions) = shard.get_mut(&(*address, *key)) {
                        versions.remove(version);
                    }
                }
                WriteKey::Wipe(address) => {
                    if let Some(wipes) = self.wipes.write().expect("lock poisoned").get_mut(address)
                    {
                        wipes.remove(&version);
                    }
                }
            }
        }
    }

    /// Replaces the account a committed transaction published at `version` with the one it
    /// committed.
    fn republish_account(&self, version: u32, address: Address, info: Option<&AccountInfo>) {
        {
            let mut shard = self.account_shard(&address).write().expect("lock poisoned");
            shard.entry(address).or_default().insert(version, info.map(AccountInfo::clone_no_code));
        }
    }
}

/// A worker's database for one transaction: the multi-version store at the transaction's
/// version, recording every value served.
struct TxView<'m, 's, B: ?Sized> {
    store: &'m MvStore<'s, B>,
    /// The version of the worker's current transaction.
    version: &'m Cell<u32>,
    reads: &'m RefCell<ReadSet>,
}

impl<B: DynDatabaseRef + Sync + ?Sized> DynDatabase for TxView<'_, '_, B> {
    fn get_account(&mut self, address: &Address) -> DbResult<Option<AccountInfo>> {
        let mut info = self.store.account(address, self.version.get())?;
        // Record the account as the executor's database returns it, which maps a zero code hash
        // to the empty one.
        if let Some(info) = &mut info
            && info.code_hash.is_zero()
        {
            info.code_hash = KECCAK256_EMPTY;
        }
        let read = info.as_ref().map(AccountInfo::clone_no_code);
        self.reads.borrow_mut().accounts.push((*address, read));
        Ok(info)
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> DbResult<Bytecode> {
        // Code is content-addressed: a hash reads the same bytes at every version.
        self.store.code(code_hash)
    }

    fn get_storage(&mut self, address: &Address, key: &Word) -> DbResult<Word> {
        let value = self.store.storage(address, key, self.version.get())?;
        self.reads.borrow_mut().storage.push((*address, *key, value));
        Ok(value)
    }

    fn get_block_hash(&mut self, number: &Word) -> DbResult<B256> {
        match self.store.initial.block_hashes.get(number) {
            Some(hash) => Ok(*hash),
            None => self.store.base.get_block_hash(number),
        }
    }
}

/// Speculative results by transaction index, handed from the workers to the committer.
struct Results<S> {
    slots: Box<[ResultSlot<S>]>,
    /// The committing thread, unparked when the result it waits for arrives or a worker exits.
    committer: Thread,
    /// Index of the result the committer is about to park for, or `usize::MAX`.
    waiting: AtomicUsize,
    /// Workers still running.
    workers: AtomicUsize,
    /// Index of the transaction the committer is committing: workers leave it and every earlier
    /// result alone.
    committing: CachePadded<AtomicUsize>,
    /// Index of the next result for an idle worker to validate against the latest writes.
    revalidate: CachePadded<AtomicUsize>,
}

impl<S> Results<S> {
    /// Results produced by `workers` threads for the calling thread to take.
    fn new(workers: usize, len: usize) -> Self {
        Self {
            slots: (0..len).map(|_| ResultSlot::default()).collect(),
            committer: std::thread::current(),
            waiting: AtomicUsize::new(usize::MAX),
            workers: AtomicUsize::new(workers),
            committing: CachePadded(AtomicUsize::new(0)),
            revalidate: CachePadded(AtomicUsize::new(0)),
        }
    }

    /// Stores the result of the transaction at `index`, waking the committer if it waits for it.
    fn put(&self, index: usize, result: S) {
        let slot = &self.slots[index];
        *slot.value.lock().expect("lock poisoned") = Some(result);
        slot.ready.store(true, Ordering::Release);
        // Pairs with the fence in `take`: either it sees the result or this sees it waiting.
        fence(Ordering::SeqCst);
        if self.waiting.load(Ordering::Relaxed) == index {
            self.committer.unpark();
        }
    }

    /// Takes the result of the transaction at `index`, waiting for it, or returns `None` once
    /// every worker exited without producing it.
    fn take(&self, index: usize) -> Option<S> {
        self.committing.store(index, Ordering::Relaxed);
        let slot = &self.slots[index];
        while !slot.ready.load(Ordering::Acquire) {
            self.waiting.store(index, Ordering::Relaxed);
            fence(Ordering::SeqCst);
            if slot.ready.load(Ordering::Acquire) {
                break;
            }
            if self.workers.load(Ordering::Acquire) == 0 {
                // A worker stores its last result before it exits.
                if !slot.ready.load(Ordering::Acquire) {
                    self.waiting.store(usize::MAX, Ordering::Relaxed);
                    return None;
                }
                break;
            }
            std::thread::park();
        }
        self.waiting.store(usize::MAX, Ordering::Relaxed);
        slot.value.lock().expect("lock poisoned").take()
    }

    /// Runs `f` on the result at `index` while it holds the result's lock, if the result is
    /// stored, the committer has not taken it and no other worker holds it. The committer waits
    /// for `f` to finish before it takes the result.
    fn update(&self, index: usize, f: impl FnOnce(&mut S)) {
        let slot = &self.slots[index];
        if !slot.ready.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut value) = slot.value.try_lock() else { return };
        if let Some(result) = value.as_mut() {
            f(result);
        }
    }
}

/// One transaction's result in [`Results`].
struct ResultSlot<S> {
    /// Whether `value` was stored.
    ready: AtomicBool,
    value: Mutex<Option<S>>,
}

impl<S> Default for ResultSlot<S> {
    fn default() -> Self {
        Self { ready: AtomicBool::new(false), value: Mutex::new(None) }
    }
}

/// Stops the block when a worker unwinds.
struct AbortOnUnwind<'s>(&'s AtomicBool);

impl Drop for AbortOnUnwind<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(true, Ordering::Relaxed);
        }
    }
}

/// Counts a worker out of [`Results`] when it exits, even by unwinding.
struct WorkerExit<'r, S>(&'r Results<S>);

impl<S> Drop for WorkerExit<'_, S> {
    fn drop(&mut self) {
        self.0.workers.fetch_sub(1, Ordering::AcqRel);
        self.0.committer.unpark();
    }
}

/// Versions of one key: the value each writing transaction left, by ascending version. Most keys
/// have a single version, kept without allocating.
#[derive(Debug, Default)]
enum Versions<V> {
    #[default]
    Empty,
    One(u32, V),
    Many(Vec<(u32, V)>),
}

impl<V> Versions<V> {
    /// Sets the value at `version`.
    fn insert(&mut self, version: u32, value: V) {
        *self = match core::mem::take(self) {
            Self::Empty => Self::One(version, value),
            Self::One(at, _) if at == version => Self::One(version, value),
            Self::One(at, current) => {
                let mut versions = Vec::with_capacity(4);
                versions.push((at, current));
                insert_version(&mut versions, version, value);
                Self::Many(versions)
            }
            Self::Many(mut versions) => {
                insert_version(&mut versions, version, value);
                Self::Many(versions)
            }
        };
    }

    /// Removes the value at `version`, if any.
    fn remove(&mut self, version: u32) {
        match self {
            Self::One(at, _) if *at == version => *self = Self::Empty,
            Self::Many(versions) => {
                if let Ok(index) = versions.binary_search_by_key(&version, |&(at, _)| at) {
                    versions.remove(index);
                }
            }
            _ => {}
        }
    }

    /// Returns the latest version below `version` and its value.
    fn latest_below(&self, version: u32) -> Option<(u32, &V)> {
        match self {
            Self::Empty => None,
            Self::One(at, value) => (*at < version).then_some((*at, value)),
            Self::Many(versions) => {
                let index = versions.partition_point(|&(at, _)| at < version).checked_sub(1)?;
                let (at, value) = &versions[index];
                Some((*at, value))
            }
        }
    }
}

/// Sets the value at `version` in versions sorted by version.
fn insert_version<V>(versions: &mut Vec<(u32, V)>, version: u32, value: V) {
    match versions.binary_search_by_key(&version, |&(at, _)| at) {
        Ok(index) => versions[index].1 = value,
        Err(index) => versions.insert(index, (version, value)),
    }
}

/// A value aligned to its own cache lines, so threads using neighbouring values do not contend.
#[derive(Debug, Default)]
#[repr(align(128))]
struct CachePadded<T>(T);

impl<T> Deref for CachePadded<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

#[cfg(test)]
mod tests;
