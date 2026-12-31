//! Multi-version in-memory state (`MvMemory`), inline single-writer version storage, reusable
//! cross-block shard scratch (`MvMemoryScratch`), and per-transaction / rebindable database views.

use crate::{
    DatabaseError,
    bytecode::Bytecode,
    evm::{AccountInfo, DatabaseRef, DbResult, DynDatabase, PendingState},
    interpreter::Word,
    storage_key::StorageKey,
};
use alloy_primitives::{
    Address, B256, KECCAK256_EMPTY, U256,
    map::{B256Map, HashMap},
};
use core::fmt;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    rc::Rc,
    sync::{
        Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

/// Zero-based index of a transaction within a block.
pub type TxIdx = usize;

/// Execution attempt counter for a transaction (starts at 0, increments on each re-execution).
pub type Incarnation = u32;

const NUM_SHARDS: usize = 256;

#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn addr_u64(addr: &Address) -> u64 {
    let b = addr.as_slice();
    let lo = u64::from_le_bytes([b[12], b[13], b[14], b[15], b[16], b[17], b[18], b[19]]);
    let mid = u64::from_le_bytes([b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11]]);
    let hi = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
    lo ^ mid.rotate_left(17) ^ hi.rotate_left(37)
}

#[inline]
pub(crate) fn fast_shard_index(location: &MemoryLocation) -> usize {
    let h = match location {
        MemoryLocation::Account(addr) => mix64(addr_u64(addr) ^ 0x1111_1111_1111_1111),
        MemoryLocation::Storage(addr, key) => {
            let limbs = key.as_limbs();
            let k = limbs[0]
                ^ limbs[1].rotate_left(13)
                ^ limbs[2].rotate_left(29)
                ^ limbs[3].rotate_left(47);
            mix64(addr_u64(addr) ^ mix64(k) ^ 0x2222_2222_2222_2222)
        }
        MemoryLocation::StorageWipe(addr) => mix64(addr_u64(addr) ^ 0x3333_3333_3333_3333),
        MemoryLocation::Code(hash) => {
            let b = hash.as_slice();
            let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
            mix64(w0 ^ w3.rotate_left(23) ^ 0x4444_4444_4444_4444)
        }
        MemoryLocation::BlockHash(num) => {
            let limbs = num.as_limbs();
            mix64(limbs[0] ^ limbs[1].rotate_left(19) ^ 0x5555_5555_5555_5555)
        }
    };
    (h as usize) & (NUM_SHARDS - 1)
}

/// A versioned state key tracked by [`MvMemory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MemoryLocation {
    /// Account metadata (`Option<AccountInfo>`, without cached code bytes).
    Account(Address),
    /// Persistent storage slot `(address, slot)`.
    Storage(Address, Word),
    /// Account-wide storage wipe / deletion / storage-discarding creation barrier.
    StorageWipe(Address),
    /// Contract bytecode keyed by code hash.
    Code(B256),
    /// Historical block hash keyed by block number.
    BlockHash(Word),
}

/// A value stored in [`MvMemory`] at a specific [`MemoryLocation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemoryValue {
    /// Account metadata (`None` means absent or deleted).
    Account(Option<AccountInfo>),
    /// Persistent storage slot value.
    Storage(Word),
    /// Storage wipe barrier: every pre-existing slot of this account reads as zero unless written
    /// at or after this transaction index.
    StorageWipe,
    /// Contract bytecode.
    Code(Bytecode),
    /// Historical block hash.
    BlockHash(B256),
}

/// Version observed by a transaction when reading a [`MemoryLocation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReadVersion {
    /// Read from the pre-block base database.
    Base,
    /// Read from the write produced by `tx_idx` at `incarnation`.
    Tx {
        /// Producing transaction index (strictly less than the reader's index).
        tx_idx: TxIdx,
        /// Execution incarnation of `tx_idx` that produced the write.
        incarnation: Incarnation,
    },
}

/// Snapshot of deferred beneficiary fee credits observed when a transaction explicitly loads the
/// block beneficiary account under lazy beneficiary mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BeneficiaryReadSnapshot {
    pub(crate) rewards: Vec<(TxIdx, Option<(Incarnation, U256)>)>,
}

/// Commutative additive/subtractive storage delta captured for a single transaction on a slot
/// that was accessed exclusively via non-observing delta operations (e.g. TIP-20 `sinc`/`sdec`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageDelta {
    /// Deepest net dip below transaction-start value observed during execution (for underflow /
    /// zero-crossing verification at commit time).
    pub max_debit: U256,
    /// Highest net peak above transaction-start value observed during execution (for overflow
    /// verification at commit time).
    pub max_credit: U256,
    /// Sum of positive increments applied to the slot during this transaction.
    pub add: U256,
    /// Sum of negative decrements applied to the slot during this transaction.
    pub sub: U256,
}

/// Per-read lock-free validation metadata kept in lockstep with [`ReadSet::reads`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadSeqMeta {
    /// Cached shard index (`0..NUM_SHARDS`), or `u16::MAX` when unknown.
    pub(crate) shard_idx: u16,
    /// Observed shard `write_seq`, or `u64::MAX` when validation cannot skip via shard seq.
    pub(crate) write_seq: u64,
    /// Observed global `wipe_seq` for `Storage`/`StorageWipe` reads, or `u64::MAX` when unknown.
    pub(crate) wipe_seq: u64,
}

impl ReadSeqMeta {
    pub(crate) const UNKNOWN: Self =
        Self { shard_idx: u16::MAX, write_seq: u64::MAX, wipe_seq: u64::MAX };
}

/// Read set captured during a single speculative execution incarnation of a transaction.
#[derive(Clone, Debug, Default)]
pub struct ReadSet {
    /// Deduplicated `(location, version)` pairs observed by the transaction.
    pub reads: Vec<(MemoryLocation, ReadVersion)>,
    /// Storage slots converted to commutative deltas that require no earlier absolute writer or
    /// storage wipe to exist in `MvMemory`.
    pub delta_base_checks: Vec<StorageKey>,
    pub(crate) read_metas: Vec<ReadSeqMeta>,
    pub(crate) delta_base_metas: Vec<ReadSeqMeta>,
    pub(crate) beneficiary_snapshot: Option<BeneficiaryReadSnapshot>,
}

impl PartialEq for ReadSet {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.reads == other.reads
            && self.delta_base_checks == other.delta_base_checks
            && self.beneficiary_snapshot == other.beneficiary_snapshot
    }
}

impl Eq for ReadSet {}

impl ReadSet {
    /// Clears all recorded entries while retaining allocated buffer capacity for reuse.
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.reads.clear();
        self.delta_base_checks.clear();
        self.read_metas.clear();
        self.delta_base_metas.clear();
        self.beneficiary_snapshot = None;
    }

    /// Records a read along with its observed shard/wipe sequence metadata if `location` has not
    /// already been recorded in this read set.
    #[inline]
    pub(crate) fn record_with_meta(
        &mut self,
        location: MemoryLocation,
        version: ReadVersion,
        meta: ReadSeqMeta,
    ) {
        if !self.reads.iter().any(|(loc, _)| *loc == location) {
            if self.read_metas.len() < self.reads.len() {
                self.read_metas.resize(self.reads.len(), ReadSeqMeta::UNKNOWN);
            }
            self.reads.push((location, version));
            self.read_metas.push(meta);
        }
    }

    /// Returns the observed [`ReadVersion`] for `location`, if recorded in `reads`.
    #[inline]
    pub fn read_version_of(&self, location: &MemoryLocation) -> Option<ReadVersion> {
        self.reads.iter().find(|(loc, _)| loc == location).map(|(_, v)| *v)
    }

    /// Attempts to convert a base-version storage read on `sk` into a commutative delta base check.
    ///
    /// Returns `true` if `sk` (and its account's `StorageWipe` barrier) had no earlier absolute
    /// writer in `MvMemory`, removing `Storage(sk.address, sk.key)` from exact `reads` and
    /// recording `sk` in `delta_base_checks`.
    pub fn convert_to_delta_check(&mut self, sk: StorageKey) -> bool {
        let wipe_loc = MemoryLocation::StorageWipe(sk.address());
        if let Some(v) = self.read_version_of(&wipe_loc)
            && v != ReadVersion::Base
        {
            return false;
        }
        let slot_loc = MemoryLocation::Storage(sk.address(), sk.key());
        let Some(pos) = self.reads.iter().position(|(loc, _)| *loc == slot_loc) else {
            return false;
        };
        if self.reads[pos].1 != ReadVersion::Base {
            return false;
        }
        self.reads.swap_remove(pos);
        let meta = if pos < self.read_metas.len() {
            self.read_metas.swap_remove(pos)
        } else {
            ReadSeqMeta::UNKNOWN
        };
        if !self.delta_base_checks.contains(&sk) {
            if self.delta_base_metas.len() < self.delta_base_checks.len() {
                self.delta_base_metas.resize(self.delta_base_checks.len(), ReadSeqMeta::UNKNOWN);
            }
            self.delta_base_checks.push(sk);
            self.delta_base_metas.push(meta);
        }
        true
    }
}

/// Write set extracted from a transaction's finalized [`PendingState`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteSet {
    /// Concrete state mutations produced by the transaction.
    pub writes: Vec<(MemoryLocation, MemoryValue)>,
}

impl WriteSet {
    /// Extracts all multi-version state mutations from a transaction's detached [`PendingState`].
    ///
    /// Mirrors [`CacheDB::commit`](crate::evm::CacheDB) semantics exactly:
    /// - New non-empty bytecode is written to [`MemoryLocation::Code`].
    /// - Account deletion (`present.is_none() && is_changed()`) emits
    ///   [`MemoryLocation::StorageWipe`] with no slot writes (all slots read zero afterwards).
    /// - Storage wipes or storage-discarding creations emit [`MemoryLocation::StorageWipe`] plus
    ///   any nonzero post-wipe slot writes.
    /// - Ordinary changed slots emit [`MemoryLocation::Storage`].
    /// - Changed account metadata emits [`MemoryLocation::Account`] with code stripped.
    pub fn from_pending_state(pending: &PendingState) -> Self {
        let mut writes = Vec::with_capacity(pending.accounts.len().saturating_mul(2));
        for (&address, entry) in &pending.accounts {
            if let Some((code_hash, code)) = entry.changed_code() {
                writes.push((MemoryLocation::Code(code_hash), MemoryValue::Code(code.clone())));
            }

            let deleted = entry.present.is_none() && entry.is_changed();
            let wiped = entry.storage.wiped || entry.discards_storage() || deleted;
            if wiped {
                writes.push((MemoryLocation::StorageWipe(address), MemoryValue::StorageWipe));
            }
            if !deleted {
                for (&key, slot) in entry.storage.changed_slots() {
                    writes.push((
                        MemoryLocation::Storage(address, key),
                        MemoryValue::Storage(slot.current),
                    ));
                }
            }

            if entry.is_changed() {
                writes.push((
                    MemoryLocation::Account(address),
                    MemoryValue::Account(entry.present.as_ref().map(AccountInfo::clone_no_code)),
                ));
            }
        }
        Self { writes }
    }

    /// Returns whether this write set contains no mutations.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.writes.is_empty()
    }
}

#[derive(Clone, Debug)]
enum MvEntry {
    Data { incarnation: Incarnation, value: MemoryValue },
    Estimate,
}

/// Inline single-writer version container avoiding heap `BTreeMap` allocations for the 95%+ of
/// storage slots written by a single transaction in a block.
#[derive(Clone, Debug)]
enum MvVersions {
    Single(TxIdx, MvEntry),
    Multi(BTreeMap<TxIdx, MvEntry>),
}

impl MvVersions {
    #[inline]
    fn latest_before(&self, tx_idx: TxIdx) -> Option<(TxIdx, &MvEntry)> {
        match self {
            Self::Single(w_tx, entry) => (*w_tx < tx_idx).then_some((*w_tx, entry)),
            Self::Multi(map) => map.range(..tx_idx).next_back().map(|(&w_tx, e)| (w_tx, e)),
        }
    }

    #[inline]
    fn insert(&mut self, tx_idx: TxIdx, entry: MvEntry) -> Option<MvEntry> {
        match self {
            Self::Single(w_tx, existing) if *w_tx == tx_idx => {
                Some(core::mem::replace(existing, entry))
            }
            Self::Single(w_tx, _) => {
                let prev_tx = *w_tx;
                let placeholder = MvEntry::Estimate;
                let prev_entry = match self {
                    Self::Single(_, e) => core::mem::replace(e, placeholder),
                    Self::Multi(_) => unreachable!(),
                };
                let mut map = BTreeMap::new();
                map.insert(prev_tx, prev_entry);
                let prev = map.insert(tx_idx, entry);
                *self = Self::Multi(map);
                prev
            }
            Self::Multi(map) => map.insert(tx_idx, entry),
        }
    }

    #[inline]
    fn remove(&mut self, tx_idx: TxIdx) -> (bool, bool) {
        match self {
            Self::Single(w_tx, _) => {
                if *w_tx == tx_idx {
                    (true, true)
                } else {
                    (false, false)
                }
            }
            Self::Multi(map) => {
                let removed = map.remove(&tx_idx).is_some();
                (removed, map.is_empty())
            }
        }
    }

    #[inline]
    fn mark_estimate(&mut self, tx_idx: TxIdx) {
        match self {
            Self::Single(w_tx, entry) => {
                if *w_tx == tx_idx {
                    *entry = MvEntry::Estimate;
                }
            }
            Self::Multi(map) => {
                if let Some(entry) = map.get_mut(&tx_idx) {
                    *entry = MvEntry::Estimate;
                }
            }
        }
    }
}

type ShardMap = HashMap<MemoryLocation, MvVersions>;

#[repr(align(64))]
struct MvShard {
    write_seq: AtomicU64,
    map: RwLock<ShardMap>,
}

const _: () = assert!(core::mem::align_of::<MvShard>() >= 64);

impl MvShard {
    #[inline]
    fn new() -> Self {
        Self { write_seq: AtomicU64::new(0), map: RwLock::new(ShardMap::default()) }
    }
}

/// Reusable cross-block shard allocations for [`MvMemory`] to avoid allocating and freeing
/// hundreds of shard hash maps on every block.
pub struct MvMemoryScratch {
    shards: Box<[MvShard]>,
    embedded_base_code: RwLock<B256Map<Bytecode>>,
    tx_writes: Vec<Mutex<Vec<MemoryLocation>>>,
    used_tx_count: usize,
}

impl fmt::Debug for MvMemoryScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MvMemoryScratch").field("shards", &self.shards.len()).finish_non_exhaustive()
    }
}

impl Default for MvMemoryScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl MvMemoryScratch {
    /// Allocates fresh reusable shard buffers for [`MvMemory`].
    pub fn new() -> Self {
        let shards = (0..NUM_SHARDS).map(|_| MvShard::new()).collect();
        Self {
            shards,
            embedded_base_code: RwLock::new(B256Map::default()),
            tx_writes: Vec::new(),
            used_tx_count: 0,
        }
    }

    fn clear_dirty(&mut self) {
        for shard in self.shards.iter_mut() {
            if *shard.write_seq.get_mut() != 0 {
                shard.map.get_mut().unwrap().clear();
                *shard.write_seq.get_mut() = 0;
            }
        }
        let code_map = self.embedded_base_code.get_mut().unwrap();
        if !code_map.is_empty() {
            code_map.clear();
        }
        for slot in self.tx_writes.iter_mut().take(self.used_tx_count) {
            let keys = slot.get_mut().unwrap();
            if !keys.is_empty() {
                keys.clear();
            }
        }
        self.used_tx_count = 0;
    }
}

/// Lazy beneficiary reward tracking state shared across workers when lazy beneficiary mode is
/// enabled.
pub(crate) struct BeneficiaryState {
    pub(crate) address: Address,
    pub(crate) eip161: bool,
    /// Per-transaction deferred reward: `Some((incarnation, reward))` when the transaction did
    /// not touch `address` during execution and deferred its fee credit to commit time.
    pub(crate) deferred: Vec<RwLock<Option<(Incarnation, U256)>>>,
}

impl fmt::Debug for BeneficiaryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeneficiaryState")
            .field("address", &self.address)
            .field("eip161", &self.eip161)
            .field("tx_count", &self.deferred.len())
            .finish()
    }
}

/// Applies a single transaction's beneficiary fee credit to an account option, matching
/// `default_settle_gas` + transaction finalization (including EIP-161 empty-account cleanup).
#[inline]
pub(crate) fn apply_beneficiary_reward(
    account: Option<AccountInfo>,
    reward: U256,
    eip161: bool,
) -> Option<AccountInfo> {
    if reward.is_zero() {
        if eip161 {
            return match account {
                Some(info) if info.is_empty() => None,
                other => other,
            };
        }
        return Some(account.unwrap_or_else(AccountInfo::empty));
    }
    let mut info = account.unwrap_or_else(AccountInfo::empty);
    info.balance = info.balance.wrapping_add(reward);
    Some(info)
}

/// Multi-version in-memory state shared across speculative parallel workers for a single block.
pub struct MvMemory<'db, DB: DatabaseRef + Sync> {
    base_db: &'db DB,
    tx_count: usize,
    shards: Box<[MvShard]>,
    /// Global sequence counter incremented under the shard write lock on every `StorageWipe`
    /// mutation (write, stale-key removal, or `mark_estimate`), keeping `Storage` and
    /// `StorageWipe` lock-free fast paths 100% linearizable across different shards.
    wipe_seq: CachePadded<AtomicU64>,
    embedded_base_code: RwLock<B256Map<Bytecode>>,
    has_embedded_base_code: AtomicBool,
    tx_writes: Vec<Mutex<Vec<MemoryLocation>>>,
    beneficiary: Option<BeneficiaryState>,
}

impl<DB: DatabaseRef + Sync> fmt::Debug for MvMemory<'_, DB> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MvMemory")
            .field("tx_count", &self.tx_count)
            .field("shards", &self.shards.len())
            .field("beneficiary", &self.beneficiary)
            .finish_non_exhaustive()
    }
}

impl<'db, DB: DatabaseRef + Sync> MvMemory<'db, DB> {
    /// Creates a fresh [`MvMemory`] for a block of `tx_count` transactions over `base_db`.
    pub fn new(base_db: &'db DB, tx_count: usize) -> Self {
        Self::from_scratch(base_db, tx_count, MvMemoryScratch::new(), None)
    }

    /// Creates an [`MvMemory`] reusing previously allocated [`MvMemoryScratch`] shards.
    pub fn with_scratch(base_db: &'db DB, tx_count: usize, mut scratch: MvMemoryScratch) -> Self {
        scratch.clear_dirty();
        Self::from_scratch(base_db, tx_count, scratch, None)
    }

    /// Extracts cleared shard buffers into an [`MvMemoryScratch`] for reuse on the next block.
    pub fn into_scratch(self) -> MvMemoryScratch {
        let mut scratch = MvMemoryScratch {
            shards: self.shards,
            embedded_base_code: self.embedded_base_code,
            tx_writes: self.tx_writes,
            used_tx_count: self.tx_count,
        };
        scratch.clear_dirty();
        scratch
    }

    /// Creates a fresh [`MvMemory`] with lazy beneficiary tracking enabled for `beneficiary`.
    pub(crate) fn with_lazy_beneficiary(
        base_db: &'db DB,
        tx_count: usize,
        beneficiary: Address,
        eip161: bool,
    ) -> Self {
        let deferred = (0..tx_count).map(|_| RwLock::new(None)).collect();
        Self::from_scratch(
            base_db,
            tx_count,
            MvMemoryScratch::new(),
            Some(BeneficiaryState { address: beneficiary, eip161, deferred }),
        )
    }

    fn from_scratch(
        base_db: &'db DB,
        tx_count: usize,
        mut scratch: MvMemoryScratch,
        beneficiary: Option<BeneficiaryState>,
    ) -> Self {
        if scratch.tx_writes.len() < tx_count {
            scratch.tx_writes.resize_with(tx_count, || Mutex::new(Vec::new()));
        }
        Self {
            base_db,
            tx_count,
            shards: scratch.shards,
            wipe_seq: CachePadded(AtomicU64::new(0)),
            embedded_base_code: scratch.embedded_base_code,
            has_embedded_base_code: AtomicBool::new(false),
            tx_writes: scratch.tx_writes,
            beneficiary,
        }
    }

    /// Returns a reference to the underlying pre-block base database.
    #[inline]
    pub const fn base_db(&self) -> &'db DB {
        self.base_db
    }

    #[cfg(test)]
    pub(crate) fn shard_write_seq(&self, location: &MemoryLocation) -> u64 {
        self.shards[fast_shard_index(location)].write_seq.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn wipe_seq(&self) -> u64 {
        self.wipe_seq.load(Ordering::Acquire)
    }

    /// Installs `write_set` (and optional deferred beneficiary reward) for `(tx_idx, incarnation)`.
    ///
    /// Returns `true` if any written key was added, removed, or changed compared to `tx_idx`'s
    /// previous incarnation (which signals that later transactions must re-validate).
    pub fn write_tx(
        &self,
        tx_idx: TxIdx,
        incarnation: Incarnation,
        write_set: &WriteSet,
        deferred_beneficiary_reward: Option<U256>,
    ) -> bool {
        let mut prev_keys = self.tx_writes[tx_idx].lock().unwrap();
        let mut changed = false;

        // Remove any keys written by a previous incarnation that are no longer written.
        for old_loc in prev_keys.iter() {
            if !write_set.writes.iter().any(|(loc, _)| loc == old_loc) {
                let shard = &self.shards[fast_shard_index(old_loc)];
                let mut map = shard.map.write().unwrap();
                let mut remove_entry = false;
                if let Some(versions) = map.get_mut(old_loc) {
                    let (removed, empty) = versions.remove(tx_idx);
                    if removed {
                        changed = true;
                    }
                    remove_entry = empty;
                }
                if remove_entry {
                    map.remove(old_loc);
                }
                if matches!(old_loc, MemoryLocation::StorageWipe(_)) {
                    self.wipe_seq.fetch_add(1, Ordering::Release);
                }
                shard.write_seq.fetch_add(1, Ordering::Release);
            }
        }

        prev_keys.clear();
        prev_keys.reserve(write_set.writes.len());

        for (loc, val) in &write_set.writes {
            prev_keys.push(*loc);
            let shard = &self.shards[fast_shard_index(loc)];
            let mut map = shard.map.write().unwrap();
            let prev = match map.get_mut(loc) {
                Some(versions) => {
                    versions.insert(tx_idx, MvEntry::Data { incarnation, value: val.clone() })
                }
                None => {
                    map.insert(
                        *loc,
                        MvVersions::Single(
                            tx_idx,
                            MvEntry::Data { incarnation, value: val.clone() },
                        ),
                    );
                    None
                }
            };
            if matches!(loc, MemoryLocation::StorageWipe(_)) {
                self.wipe_seq.fetch_add(1, Ordering::Release);
            }
            shard.write_seq.fetch_add(1, Ordering::Release);
            match prev {
                Some(MvEntry::Data { incarnation: old_inc, value: old_val })
                    if old_inc == incarnation && old_val == *val => {}
                _ => changed = true,
            }
        }

        if let Some(ben) = &self.beneficiary {
            let new_entry = deferred_beneficiary_reward.map(|reward| (incarnation, reward));
            let mut slot = ben.deferred[tx_idx].write().unwrap();
            if *slot != new_entry {
                *slot = new_entry;
                changed = true;
            }
        }

        changed
    }

    /// Replaces all writes currently held by `tx_idx` with `Estimate` markers so
    /// downstream readers suspend on `tx_idx` rather than reading soon-to-be-overwritten data.
    pub fn mark_estimate(&self, tx_idx: TxIdx) {
        let prev_keys = self.tx_writes[tx_idx].lock().unwrap();
        for loc in prev_keys.iter() {
            let shard = &self.shards[fast_shard_index(loc)];
            let mut map = shard.map.write().unwrap();
            if let Some(versions) = map.get_mut(loc) {
                versions.mark_estimate(tx_idx);
            }
            if matches!(loc, MemoryLocation::StorageWipe(_)) {
                self.wipe_seq.fetch_add(1, Ordering::Release);
            }
            shard.write_seq.fetch_add(1, Ordering::Release);
        }
        if let Some(ben) = &self.beneficiary {
            *ben.deferred[tx_idx].write().unwrap() = None;
        }
    }

    /// Validates `read_set` for `tx_idx` against the current multi-version state.
    ///
    /// Returns `Ok(())` if every read version still matches the highest write strictly below
    /// `tx_idx`, or `Err(conflicting_location)` on the first mismatch or `Estimate`.
    pub fn validate_read_set(
        &self,
        tx_idx: TxIdx,
        read_set: &ReadSet,
    ) -> Result<(), Option<MemoryLocation>> {
        let cur_wipe_seq = self.wipe_seq.load(Ordering::Acquire);

        for (i, &(loc, expected)) in read_set.reads.iter().enumerate() {
            let meta = read_set.read_metas.get(i).copied().unwrap_or(ReadSeqMeta::UNKNOWN);

            match loc {
                MemoryLocation::StorageWipe(_) => {
                    if meta.wipe_seq != u64::MAX && cur_wipe_seq == meta.wipe_seq {
                        continue;
                    }
                    if meta.write_seq != u64::MAX
                        && (meta.shard_idx as usize) < NUM_SHARDS
                        && self.shards[meta.shard_idx as usize]
                            .write_seq
                            .load(Ordering::Acquire)
                            == meta.write_seq
                    {
                        continue;
                    }
                    if cur_wipe_seq == 0 {
                        if expected != ReadVersion::Base {
                            return Err(Some(loc));
                        }
                        continue;
                    }
                }
                MemoryLocation::Storage(_, _) => {
                    if meta.write_seq != u64::MAX
                        && meta.wipe_seq != u64::MAX
                        && (meta.shard_idx as usize) < NUM_SHARDS
                        && cur_wipe_seq == meta.wipe_seq
                        && self.shards[meta.shard_idx as usize]
                            .write_seq
                            .load(Ordering::Acquire)
                            == meta.write_seq
                    {
                        continue;
                    }
                }
                MemoryLocation::Account(_)
                | MemoryLocation::Code(_)
                | MemoryLocation::BlockHash(_) => {
                    if meta.write_seq != u64::MAX
                        && (meta.shard_idx as usize) < NUM_SHARDS
                        && self.shards[meta.shard_idx as usize]
                            .write_seq
                            .load(Ordering::Acquire)
                            == meta.write_seq
                    {
                        continue;
                    }
                }
            }

            let shard_idx = if (meta.shard_idx as usize) < NUM_SHARDS {
                meta.shard_idx as usize
            } else {
                fast_shard_index(&loc)
            };
            let shard = &self.shards[shard_idx];
            if shard.write_seq.load(Ordering::Acquire) == 0 {
                if expected != ReadVersion::Base {
                    return Err(Some(loc));
                }
                continue;
            }
            let map = shard.map.read().unwrap();
            let actual = match map.get(&loc).and_then(|v| v.latest_before(tx_idx)) {
                None => ReadVersion::Base,
                Some((_, MvEntry::Estimate)) => return Err(Some(loc)),
                Some((w_tx, MvEntry::Data { incarnation, .. })) => {
                    ReadVersion::Tx { tx_idx: w_tx, incarnation: *incarnation }
                }
            };
            if actual != expected {
                return Err(Some(loc));
            }
        }

        for (i, &sk) in read_set.delta_base_checks.iter().enumerate() {
            if let Some(meta) = read_set.delta_base_metas.get(i)
                && meta.write_seq != u64::MAX
                && meta.wipe_seq != u64::MAX
                && (meta.shard_idx as usize) < NUM_SHARDS
                && cur_wipe_seq == meta.wipe_seq
                && self.shards[meta.shard_idx as usize].write_seq.load(Ordering::Acquire)
                    == meta.write_seq
            {
                continue;
            }
            if cur_wipe_seq != 0 {
                let wipe_loc = MemoryLocation::StorageWipe(sk.address());
                let wipe_shard = &self.shards[fast_shard_index(&wipe_loc)];
                if wipe_shard.write_seq.load(Ordering::Acquire) != 0 {
                    let map = wipe_shard.map.read().unwrap();
                    if map.get(&wipe_loc).and_then(|v| v.latest_before(tx_idx)).is_some() {
                        return Err(Some(wipe_loc));
                    }
                }
            }
            let slot_loc = MemoryLocation::Storage(sk.address(), sk.key());
            let slot_shard = &self.shards[fast_shard_index(&slot_loc)];
            if slot_shard.write_seq.load(Ordering::Acquire) != 0 {
                let map = slot_shard.map.read().unwrap();
                if map.get(&slot_loc).and_then(|v| v.latest_before(tx_idx)).is_some() {
                    return Err(Some(slot_loc));
                }
            }
        }

        if let Some(snapshot) = &read_set.beneficiary_snapshot
            && let Some(ben) = &self.beneficiary
        {
            for &(j, expected) in &snapshot.rewards {
                if *ben.deferred[j].read().unwrap() != expected {
                    return Err(Some(MemoryLocation::Account(ben.address)));
                }
            }
        }

        Ok(())
    }

    /// Loads an account directly from the lock-free `base_db` (recording any inline code only
    /// when present on the returned `AccountInfo`).
    pub fn load_base_account(&self, address: &Address) -> DbResult<Option<AccountInfo>> {
        let mut loaded = self.base_db.get_account(address).map_err(|err| {
            let fatal = DB::is_fatal(&err);
            DatabaseError::new(err, fatal)
        })?;
        if let Some(info) = &mut loaded {
            if info.code_hash.is_zero() {
                info.code_hash = KECCAK256_EMPTY;
            }
            if let Some(code) = info.code.take()
                && !code.is_empty()
            {
                if info.is_empty_code_hash() {
                    info.code_hash = code.hash_slow();
                }
                if !self.has_embedded_base_code.load(Ordering::Acquire)
                    || !self.embedded_base_code.read().unwrap().contains_key(&info.code_hash)
                {
                    let mut guard = self.embedded_base_code.write().unwrap();
                    guard.entry(info.code_hash).or_insert(code);
                    self.has_embedded_base_code.store(true, Ordering::Release);
                }
            }
        }
        Ok(loaded)
    }

    /// Loads a storage slot directly from the lock-free `base_db`.
    #[inline]
    pub fn load_base_storage(&self, address: &Address, key: &Word) -> DbResult<Word> {
        self.base_db.get_storage(address, key).map_err(|err| {
            let fatal = DB::is_fatal(&err);
            DatabaseError::new(err, fatal)
        })
    }

    #[inline]
    fn load_base_code(&self, code_hash: &B256) -> DbResult<Bytecode> {
        if *code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(Bytecode::default());
        }
        if self.has_embedded_base_code.load(Ordering::Acquire)
            && let Some(cached) = self.embedded_base_code.read().unwrap().get(code_hash)
        {
            return Ok(cached.clone());
        }
        self.base_db.get_code_by_hash(code_hash).map_err(|err| {
            let fatal = DB::is_fatal(&err);
            DatabaseError::new(err, fatal)
        })
    }

    #[inline]
    fn load_base_block_hash(&self, number: &Word) -> DbResult<B256> {
        self.base_db.get_block_hash(number).map_err(|err| {
            let fatal = DB::is_fatal(&err);
            DatabaseError::new(err, fatal)
        })
    }

    #[inline]
    fn lookup_latest(&self, location: MemoryLocation, tx_idx: TxIdx) -> (LookupOutcome, ReadSeqMeta) {
        if tx_idx == 0 {
            return (LookupOutcome::Base, ReadSeqMeta::UNKNOWN);
        }
        let shard_idx = fast_shard_index(&location);
        let shard = &self.shards[shard_idx];
        let seq = shard.write_seq.load(Ordering::Acquire);
        if seq == 0 {
            return (
                LookupOutcome::Base,
                ReadSeqMeta { shard_idx: shard_idx as u16, write_seq: 0, wipe_seq: u64::MAX },
            );
        }
        let map = shard.map.read().unwrap();
        let seq_under_lock = shard.write_seq.load(Ordering::Relaxed);
        let meta = ReadSeqMeta {
            shard_idx: shard_idx as u16,
            write_seq: seq_under_lock,
            wipe_seq: u64::MAX,
        };
        let outcome = match map.get(&location).and_then(|v| v.latest_before(tx_idx)) {
            None => LookupOutcome::Base,
            Some((dep_tx, MvEntry::Estimate)) => LookupOutcome::Estimate(dep_tx),
            Some((w_tx, MvEntry::Data { incarnation, value })) => LookupOutcome::Value {
                version: ReadVersion::Tx { tx_idx: w_tx, incarnation: *incarnation },
                value: value.clone(),
            },
        };
        (outcome, meta)
    }

    #[inline]
    fn lookup_wipe(&self, address: Address, tx_idx: TxIdx) -> (LookupOutcome, ReadSeqMeta) {
        if tx_idx == 0 {
            return (LookupOutcome::Base, ReadSeqMeta::UNKNOWN);
        }
        let wseq = self.wipe_seq.load(Ordering::Acquire);
        if wseq == 0 {
            return (
                LookupOutcome::Base,
                ReadSeqMeta { shard_idx: u16::MAX, write_seq: u64::MAX, wipe_seq: 0 },
            );
        }
        let wipe_loc = MemoryLocation::StorageWipe(address);
        let shard_idx = fast_shard_index(&wipe_loc);
        let shard = &self.shards[shard_idx];
        let seq = shard.write_seq.load(Ordering::Acquire);
        if seq == 0 {
            return (
                LookupOutcome::Base,
                ReadSeqMeta { shard_idx: shard_idx as u16, write_seq: 0, wipe_seq: u64::MAX },
            );
        }
        let map = shard.map.read().unwrap();
        let seq_under_lock = shard.write_seq.load(Ordering::Relaxed);
        let wipe_seq_under_lock = self.wipe_seq.load(Ordering::Acquire);
        let meta = ReadSeqMeta {
            shard_idx: shard_idx as u16,
            write_seq: seq_under_lock,
            wipe_seq: wipe_seq_under_lock,
        };
        let outcome = match map.get(&wipe_loc).and_then(|v| v.latest_before(tx_idx)) {
            None => LookupOutcome::Base,
            Some((dep_tx, MvEntry::Estimate)) => LookupOutcome::Estimate(dep_tx),
            Some((w_tx, MvEntry::Data { incarnation, value })) => LookupOutcome::Value {
                version: ReadVersion::Tx { tx_idx: w_tx, incarnation: *incarnation },
                value: value.clone(),
            },
        };
        (outcome, meta)
    }
}

enum LookupOutcome {
    Base,
    Estimate(TxIdx),
    Value { version: ReadVersion, value: MemoryValue },
}

/// Internal sentinel error returned by [`MvView`] when a speculative read encounters an
/// [`MvEntry::Estimate`] written by an aborted earlier transaction.
#[derive(Clone, Copy, Debug)]
struct DependencyAbortError(TxIdx);

impl fmt::Display for DependencyAbortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "speculative read blocked on estimate from tx {}", self.0)
    }
}

impl std::error::Error for DependencyAbortError {}

/// Per-execution read tracker borrowed by [`MvView`] and inspected after the transaction finishes.
#[derive(Clone, Debug, Default)]
pub(crate) struct MvReadTracker {
    pub(crate) read_set: ReadSet,
    pub(crate) dependency_abort: Option<TxIdx>,
    pub(crate) base_db_error: bool,
}

impl MvReadTracker {
    /// Resets the tracker for the next transaction while retaining allocated read-set capacity.
    #[inline]
    pub(crate) fn reset(&mut self) {
        self.read_set.clear();
        self.dependency_abort = None;
        self.base_db_error = false;
    }
}

/// Per-transaction [`DynDatabase`] view backed by [`MvMemory`].
///
/// Records every read into its transaction's [`ReadSet`] and aborts cleanly if it encounters an
/// in-flight `Estimate` marker from an earlier transaction.
pub struct MvView<'a, DB: DatabaseRef + Sync> {
    tx_idx: TxIdx,
    memory: &'a MvMemory<'a, DB>,
    tracker: &'a mut MvReadTracker,
}

impl<DB: DatabaseRef + Sync> fmt::Debug for MvView<'_, DB> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MvView")
            .field("tx_idx", &self.tx_idx)
            .field("reads", &self.tracker.read_set.reads.len())
            .finish_non_exhaustive()
    }
}

impl<'a, DB: DatabaseRef + Sync> MvView<'a, DB> {
    /// Creates a new [`MvView`] for `tx_idx`.
    #[inline]
    pub(crate) const fn new(
        tx_idx: TxIdx,
        memory: &'a MvMemory<'a, DB>,
        tracker: &'a mut MvReadTracker,
    ) -> Self {
        Self { tx_idx, memory, tracker }
    }

    #[inline]
    fn abort_on_estimate<T>(&mut self, dep_tx: TxIdx) -> DbResult<T> {
        self.tracker.dependency_abort = Some(dep_tx);
        Err(DatabaseError::new(DependencyAbortError(dep_tx), false))
    }
}

impl<DB: DatabaseRef + Sync> DynDatabase for MvView<'_, DB> {
    fn get_account(&mut self, address: &Address) -> DbResult<Option<AccountInfo>> {
        let loc = MemoryLocation::Account(*address);
        let (outcome, meta) = self.memory.lookup_latest(loc, self.tx_idx);
        let (version, mut account, start_tx) = match outcome {
            LookupOutcome::Estimate(dep_tx) => return self.abort_on_estimate(dep_tx),
            LookupOutcome::Value {
                version: version @ ReadVersion::Tx { tx_idx: w_tx, .. },
                value: MemoryValue::Account(info),
            } => (version, info, w_tx + 1),
            LookupOutcome::Base => {
                let info = match self.memory.load_base_account(address) {
                    Ok(info) => info,
                    Err(err) => {
                        self.tracker.base_db_error = true;
                        return Err(err);
                    }
                };
                (ReadVersion::Base, info, 0)
            }
            LookupOutcome::Value { .. } => unreachable!("Account location always stores Account"),
        };

        self.tracker.read_set.record_with_meta(loc, version, meta);

        if let Some(ben) = &self.memory.beneficiary
            && *address == ben.address
        {
            let mut rewards = Vec::with_capacity(self.tx_idx.saturating_sub(start_tx));
            for j in start_tx..self.tx_idx {
                let entry = *ben.deferred[j].read().unwrap();
                rewards.push((j, entry));
                if let Some((_, reward)) = entry {
                    account = apply_beneficiary_reward(account, reward, ben.eip161);
                }
            }
            self.tracker.read_set.beneficiary_snapshot = Some(BeneficiaryReadSnapshot { rewards });
        }

        Ok(account)
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> DbResult<Bytecode> {
        let code_hash = if code_hash.is_zero() { KECCAK256_EMPTY } else { *code_hash };
        if code_hash == KECCAK256_EMPTY {
            return Ok(Bytecode::default());
        }
        let loc = MemoryLocation::Code(code_hash);
        let (outcome, meta) = self.memory.lookup_latest(loc, self.tx_idx);
        match outcome {
            LookupOutcome::Estimate(dep_tx) => self.abort_on_estimate(dep_tx),
            LookupOutcome::Value { version, value: MemoryValue::Code(code) } => {
                self.tracker.read_set.record_with_meta(loc, version, meta);
                Ok(code)
            }
            LookupOutcome::Base => {
                let code = match self.memory.load_base_code(&code_hash) {
                    Ok(code) => code,
                    Err(err) => {
                        self.tracker.base_db_error = true;
                        return Err(err);
                    }
                };
                self.tracker.read_set.record_with_meta(loc, ReadVersion::Base, meta);
                Ok(code)
            }
            LookupOutcome::Value { .. } => unreachable!("Code location always stores Code"),
        }
    }

    fn get_storage(&mut self, address: &Address, key: &Word) -> DbResult<Word> {
        let wipe_loc = MemoryLocation::StorageWipe(*address);
        let (wipe_outcome, wipe_meta) = self.memory.lookup_wipe(*address, self.tx_idx);
        let wipe_version = match wipe_outcome {
            LookupOutcome::Estimate(dep_tx) => return self.abort_on_estimate(dep_tx),
            LookupOutcome::Value { version, .. } => version,
            LookupOutcome::Base => ReadVersion::Base,
        };

        let slot_loc = MemoryLocation::Storage(*address, *key);
        let (slot_outcome, mut slot_meta) = self.memory.lookup_latest(slot_loc, self.tx_idx);
        slot_meta.wipe_seq = wipe_meta.wipe_seq;
        let (slot_version, slot_value) = match slot_outcome {
            LookupOutcome::Estimate(dep_tx) => return self.abort_on_estimate(dep_tx),
            LookupOutcome::Value { version, value: MemoryValue::Storage(val) } => {
                (version, Some(val))
            }
            LookupOutcome::Base => (ReadVersion::Base, None),
            LookupOutcome::Value { .. } => unreachable!("Storage location always stores Storage"),
        };

        self.tracker.read_set.record_with_meta(wipe_loc, wipe_version, wipe_meta);
        self.tracker.read_set.record_with_meta(slot_loc, slot_version, slot_meta);

        if let ReadVersion::Tx { tx_idx: w_tx, .. } = wipe_version {
            if let ReadVersion::Tx { tx_idx: s_tx, .. } = slot_version
                && s_tx >= w_tx
            {
                return Ok(slot_value.expect("slot_version Tx always has value"));
            }
            return Ok(Word::ZERO);
        }

        if let Some(val) = slot_value {
            return Ok(val);
        }

        match self.memory.load_base_storage(address, key) {
            Ok(val) => Ok(val),
            Err(err) => {
                self.tracker.base_db_error = true;
                Err(err)
            }
        }
    }

    fn get_block_hash(&mut self, number: &Word) -> DbResult<B256> {
        let loc = MemoryLocation::BlockHash(*number);
        let (outcome, meta) = self.memory.lookup_latest(loc, self.tx_idx);
        match outcome {
            LookupOutcome::Estimate(dep_tx) => return self.abort_on_estimate(dep_tx),
            LookupOutcome::Value { version, value: MemoryValue::BlockHash(hash) } => {
                self.tracker.read_set.record_with_meta(loc, version, meta);
                return Ok(hash);
            }
            LookupOutcome::Base => {}
            LookupOutcome::Value { .. } => {
                unreachable!("BlockHash location always stores BlockHash")
            }
        }
        let hash = match self.memory.load_base_block_hash(number) {
            Ok(hash) => hash,
            Err(err) => {
                self.tracker.base_db_error = true;
                return Err(err);
            }
        };
        self.tracker.read_set.record_with_meta(loc, ReadVersion::Base, meta);
        Ok(hash)
    }

    #[inline]
    fn has_storage_for_absent_accounts(&self) -> bool {
        self.memory.base_db.has_storage_for_absent_accounts()
    }
}

/// Reusable per-worker [`DynDatabase`] view backed by [`MvMemory`], allowing a single [`crate::Evm`]
/// instance per worker thread to execute many transactions without reallocation.
pub struct MvWorkerView<'a, DB: DatabaseRef + Sync> {
    memory: &'a MvMemory<'a, DB>,
    state: Rc<RefCell<(TxIdx, MvReadTracker)>>,
}

impl<DB: DatabaseRef + Sync> fmt::Debug for MvWorkerView<'_, DB> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.borrow();
        f.debug_struct("MvWorkerView")
            .field("tx_idx", &state.0)
            .field("reads", &state.1.read_set.reads.len())
            .finish_non_exhaustive()
    }
}

impl<'a, DB: DatabaseRef + Sync> MvWorkerView<'a, DB> {
    #[inline]
    pub(crate) fn new(
        memory: &'a MvMemory<'a, DB>,
        state: Rc<RefCell<(TxIdx, MvReadTracker)>>,
    ) -> Self {
        Self { memory, state }
    }
}

impl<DB: DatabaseRef + Sync> DynDatabase for MvWorkerView<'_, DB> {
    #[inline]
    fn get_account(&mut self, address: &Address) -> DbResult<Option<AccountInfo>> {
        let mut guard = self.state.borrow_mut();
        let (tx_idx, tracker) = &mut *guard;
        MvView::new(*tx_idx, self.memory, tracker).get_account(address)
    }

    #[inline]
    fn get_code_by_hash(&mut self, code_hash: &B256) -> DbResult<Bytecode> {
        let mut guard = self.state.borrow_mut();
        let (tx_idx, tracker) = &mut *guard;
        MvView::new(*tx_idx, self.memory, tracker).get_code_by_hash(code_hash)
    }

    #[inline]
    fn get_storage(&mut self, address: &Address, key: &Word) -> DbResult<Word> {
        let mut guard = self.state.borrow_mut();
        let (tx_idx, tracker) = &mut *guard;
        MvView::new(*tx_idx, self.memory, tracker).get_storage(address, key)
    }

    #[inline]
    fn get_block_hash(&mut self, number: &Word) -> DbResult<B256> {
        let mut guard = self.state.borrow_mut();
        let (tx_idx, tracker) = &mut *guard;
        MvView::new(*tx_idx, self.memory, tracker).get_block_hash(number)
    }

    #[inline]
    fn has_storage_for_absent_accounts(&self) -> bool {
        self.memory.base_db.has_storage_for_absent_accounts()
    }
}

/// Erased vtable binding a persistent [`RebindableMvDb`] to a block's live [`MvMemory`].
#[derive(Clone, Copy)]
struct ActiveMvBinding {
    memory_ptr: *const (),
    get_account: unsafe fn(*const (), TxIdx, &mut MvReadTracker, &Address) -> DbResult<Option<AccountInfo>>,
    get_code_by_hash: unsafe fn(*const (), TxIdx, &mut MvReadTracker, &B256) -> DbResult<Bytecode>,
    get_storage: unsafe fn(*const (), TxIdx, &mut MvReadTracker, &Address, &Word) -> DbResult<Word>,
    get_block_hash: unsafe fn(*const (), TxIdx, &mut MvReadTracker, &Word) -> DbResult<B256>,
    has_storage_for_absent_accounts: unsafe fn(*const ()) -> bool,
}

impl ActiveMvBinding {
    fn from_mv<'db, DB: DatabaseRef + Sync>(mv: &MvMemory<'db, DB>) -> Self {
        unsafe fn get_account<DB: DatabaseRef + Sync>(
            ptr: *const (),
            tx_idx: TxIdx,
            tracker: &mut MvReadTracker,
            address: &Address,
        ) -> DbResult<Option<AccountInfo>> {
            let mv = unsafe { &*(ptr as *const MvMemory<'_, DB>) };
            MvView::new(tx_idx, mv, tracker).get_account(address)
        }
        unsafe fn get_code_by_hash<DB: DatabaseRef + Sync>(
            ptr: *const (),
            tx_idx: TxIdx,
            tracker: &mut MvReadTracker,
            code_hash: &B256,
        ) -> DbResult<Bytecode> {
            let mv = unsafe { &*(ptr as *const MvMemory<'_, DB>) };
            MvView::new(tx_idx, mv, tracker).get_code_by_hash(code_hash)
        }
        unsafe fn get_storage<DB: DatabaseRef + Sync>(
            ptr: *const (),
            tx_idx: TxIdx,
            tracker: &mut MvReadTracker,
            address: &Address,
            key: &Word,
        ) -> DbResult<Word> {
            let mv = unsafe { &*(ptr as *const MvMemory<'_, DB>) };
            MvView::new(tx_idx, mv, tracker).get_storage(address, key)
        }
        unsafe fn get_block_hash<DB: DatabaseRef + Sync>(
            ptr: *const (),
            tx_idx: TxIdx,
            tracker: &mut MvReadTracker,
            number: &Word,
        ) -> DbResult<B256> {
            let mv = unsafe { &*(ptr as *const MvMemory<'_, DB>) };
            MvView::new(tx_idx, mv, tracker).get_block_hash(number)
        }
        unsafe fn has_storage_for_absent_accounts<DB: DatabaseRef + Sync>(ptr: *const ()) -> bool {
            let mv = unsafe { &*(ptr as *const MvMemory<'_, DB>) };
            mv.base_db.has_storage_for_absent_accounts()
        }

        Self {
            memory_ptr: core::ptr::from_ref(mv).cast(),
            get_account: get_account::<DB>,
            get_code_by_hash: get_code_by_hash::<DB>,
            get_storage: get_storage::<DB>,
            get_block_hash: get_block_hash::<DB>,
            has_storage_for_absent_accounts: has_storage_for_absent_accounts::<DB>,
        }
    }
}

pub(crate) struct RebindState {
    pub(crate) tx_idx: TxIdx,
    pub(crate) tracker: MvReadTracker,
    active: Option<ActiveMvBinding>,
}

impl Default for RebindState {
    fn default() -> Self {
        Self { tx_idx: 0, tracker: MvReadTracker::default(), active: None }
    }
}

/// RAII guard that unbinds a persistent worker's [`RebindableMvDb`] on scope exit or unwind.
pub(crate) struct RebindGuard {
    state: Rc<RefCell<RebindState>>,
}

impl RebindGuard {
    /// Binds `state` to `mv` until the returned guard is dropped.
    ///
    /// # Safety
    /// `mv` must remain alive and pinned at its address until the returned guard is dropped.
    pub(crate) unsafe fn bind<'db, DB: DatabaseRef + Sync>(
        state: Rc<RefCell<RebindState>>,
        mv: &MvMemory<'db, DB>,
    ) -> Self {
        state.borrow_mut().active = Some(ActiveMvBinding::from_mv(mv));
        Self { state }
    }
}

impl Drop for RebindGuard {
    fn drop(&mut self) {
        self.state.borrow_mut().active = None;
    }
}

/// `'static` rebindable [`DynDatabase`] handle owned by a persistent worker thread's reusable
/// [`crate::Evm<'static, T>`].
///
/// Rebound to each block's [`MvMemory`] for the duration of parallel block execution via
/// [`ParallelWorkerPool`](super::ParallelWorkerPool), eliminating per-block EVM construction.
pub struct RebindableMvDb {
    state: Rc<RefCell<RebindState>>,
}

impl fmt::Debug for RebindableMvDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.borrow();
        f.debug_struct("RebindableMvDb")
            .field("tx_idx", &state.tx_idx)
            .field("bound", &state.active.is_some())
            .finish()
    }
}

impl RebindableMvDb {
    #[inline]
    pub(crate) fn new(state: Rc<RefCell<RebindState>>) -> Self {
        Self { state }
    }
}

impl DynDatabase for RebindableMvDb {
    #[inline]
    fn get_account(&mut self, address: &Address) -> DbResult<Option<AccountInfo>> {
        let mut guard = self.state.borrow_mut();
        let active = guard.active.expect("RebindableMvDb accessed while unbound");
        let tx_idx = guard.tx_idx;
        unsafe { (active.get_account)(active.memory_ptr, tx_idx, &mut guard.tracker, address) }
    }

    #[inline]
    fn get_code_by_hash(&mut self, code_hash: &B256) -> DbResult<Bytecode> {
        let mut guard = self.state.borrow_mut();
        let active = guard.active.expect("RebindableMvDb accessed while unbound");
        let tx_idx = guard.tx_idx;
        unsafe {
            (active.get_code_by_hash)(active.memory_ptr, tx_idx, &mut guard.tracker, code_hash)
        }
    }

    #[inline]
    fn get_storage(&mut self, address: &Address, key: &Word) -> DbResult<Word> {
        let mut guard = self.state.borrow_mut();
        let active = guard.active.expect("RebindableMvDb accessed while unbound");
        let tx_idx = guard.tx_idx;
        unsafe { (active.get_storage)(active.memory_ptr, tx_idx, &mut guard.tracker, address, key) }
    }

    #[inline]
    fn get_block_hash(&mut self, number: &Word) -> DbResult<B256> {
        let mut guard = self.state.borrow_mut();
        let active = guard.active.expect("RebindableMvDb accessed while unbound");
        let tx_idx = guard.tx_idx;
        unsafe { (active.get_block_hash)(active.memory_ptr, tx_idx, &mut guard.tracker, number) }
    }

    #[inline]
    fn has_storage_for_absent_accounts(&self) -> bool {
        let guard = self.state.borrow();
        let active = guard.active.expect("RebindableMvDb accessed while unbound");
        unsafe { (active.has_storage_for_absent_accounts)(active.memory_ptr) }
    }
}
