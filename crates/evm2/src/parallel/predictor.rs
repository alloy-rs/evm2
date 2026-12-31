//! Static and runtime statistics-guided conflict & access predictor (`AccessPredictor`).
//!
//! Combines caller-supplied static transaction hints (sender, recipient, EIP-2930 access lists,
//! EIP-7702 authorities, fee payer, ERC-20/TIP-20 balance slots) with cross-block runtime
//! statistics keyed by `(target_address, selector_4b)` — including both hot fixed slots AND
//! automatically learned calldata-to-Solidity-mapping rules — to:
//!
//! 1. Group predicted-conflicting transactions into serialized dependency lanes before launching
//!    speculative workers, driving conflict aborts toward zero.
//! 2. Emit a unified, deduplicated [`PrefetchPlan`] (accounts and storage slots) for one batched
//!    `io_uring` `get_batch` read.

use super::mv_memory::TxIdx;
use crate::{
    ethereum::TxEnvelope,
    interpreter::Word,
    storage_key::{StorageKey, StorageKeyMap, StorageKeySet},
};
use alloy_consensus::{Transaction, transaction::Recovered};
use alloy_primitives::{
    Address, TxKind, keccak256,
    map::{AddressMap, AddressSet, HashMap},
};

/// A 4-byte EVM / Solidity function selector extracted from transaction calldata.
pub type Selector = [u8; 4];

/// Call signature key for cross-block runtime access statistics: `(target_address, selector_4b)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallSignature {
    /// Target contract address.
    pub target: Address,
    /// First 4 bytes of calldata, or `[0; 4]` for empty / short calldata.
    pub selector: Selector,
}

impl CallSignature {
    /// Extracts a [`CallSignature`] from a target address and calldata slice.
    #[inline]
    pub fn from_calldata(target: Address, input: &[u8]) -> Self {
        let mut selector = [0u8; 4];
        if input.len() >= 4 {
            selector.copy_from_slice(&input[..4]);
        }
        Self { target, selector }
    }
}

/// Zero-allocation inline prefix of transaction calldata (up to 128 bytes) used by
/// [`AccessPredictor`] to automatically discover and apply Solidity/EVM mapping slot rules
/// across blocks without contract hardcoding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CalldataSample {
    /// Number of valid bytes stored in `bytes` (`0..=128`).
    pub len: u8,
    /// Inline calldata prefix bytes.
    pub bytes: [u8; 128],
}

impl Default for CalldataSample {
    #[inline]
    fn default() -> Self {
        Self { len: 0, bytes: [0u8; 128] }
    }
}

impl core::fmt::Debug for CalldataSample {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CalldataSample").field("len", &self.len).finish_non_exhaustive()
    }
}

impl CalldataSample {
    /// Captures up to the first 128 bytes of `input` without heap allocation.
    #[inline]
    pub fn from_slice(input: &[u8]) -> Self {
        let n = input.len().min(128);
        let mut bytes = [0u8; 128];
        bytes[..n].copy_from_slice(&input[..n]);
        Self { len: n as u8, bytes }
    }

    /// Returns the captured calldata prefix slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

/// Automatically learned calldata-to-storage mapping pattern for a [`CallSignature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MappingRule {
    /// `keccak256(calldata[offset..offset+32] || U256::from(base_slot))`
    WordSlot {
        /// Byte offset of the 32-byte mapping key word in calldata.
        offset: u8,
        /// Small Solidity base mapping slot index.
        base_slot: u8,
    },
    /// `keccak256(calldata[offset..offset+64])`
    Raw64 {
        /// Byte offset of the 64-byte preimage in calldata.
        offset: u8,
    },
    /// `keccak256(keccak256(calldata[offset..offset+64]) || U256::from(base_slot))`
    ChainedRaw64 {
        /// Byte offset of the 64-byte outer preimage in calldata.
        offset: u8,
        /// Small Solidity base slot index chained after the first keccak256.
        base_slot: u8,
    },
}

impl MappingRule {
    #[inline]
    fn eval(&self, sample: &CalldataSample) -> Option<Word> {
        let data = sample.as_slice();
        match *self {
            Self::WordSlot { offset, base_slot } => {
                let off = offset as usize;
                if off + 32 > data.len() {
                    return None;
                }
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&data[off..off + 32]);
                buf[63] = base_slot;
                Some(Word::from_be_bytes(keccak256(buf).0))
            }
            Self::Raw64 { offset } => {
                let off = offset as usize;
                if off + 64 > data.len() {
                    return None;
                }
                Some(Word::from_be_bytes(keccak256(&data[off..off + 64]).0))
            }
            Self::ChainedRaw64 { offset, base_slot } => {
                let off = offset as usize;
                if off + 64 > data.len() {
                    return None;
                }
                let first = keccak256(&data[off..off + 64]);
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(first.as_slice());
                buf[63] = base_slot;
                Some(Word::from_be_bytes(keccak256(buf).0))
            }
        }
    }
}

/// Computes the standard Solidity / ERC-20 / TIP-20 mapping storage slot
/// `keccak256(abi.encode(account, mapping_slot))`.
#[inline]
pub fn erc20_mapping_slot(account: Address, mapping_slot: Word) -> Word {
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(account.as_slice());
    buf[32..64].copy_from_slice(&mapping_slot.to_be_bytes::<32>());
    Word::from_be_bytes(keccak256(buf).0)
}

/// Statically or statistically predicted state accesses for a single transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxAccessHint {
    /// Accounts predicted to be read (e.g. target contract, EIP-2930 access list).
    pub read_accounts: Vec<Address>,
    /// Accounts predicted to be written (e.g. sender nonce/balance, value recipient, fee payer).
    pub write_accounts: Vec<Address>,
    /// Storage slots predicted to be read (e.g. EIP-2930 access list, allowance slots).
    pub read_storage: Vec<StorageKey>,
    /// Storage slots predicted to be written (e.g. TIP-20 / ERC-20 balance slots).
    pub write_storage: Vec<StorageKey>,
    /// Optional call signature `(target, selector_4b)` used for runtime stats lookup and learning.
    pub call_signature: Option<CallSignature>,
    /// Inline calldata prefix for `call_signature` enabling automatic mapping-slot discovery.
    pub calldata: CalldataSample,
}

/// Hook for statically inferring transaction state accesses prior to speculative execution.
///
/// Custom chains (such as Tempo with TIP-20 fee payers and system contracts) can implement this
/// trait to supply chain-specific static read/write keys alongside standard sender/recipient
/// accesses.
pub trait StaticAccessInferrer<Tx> {
    /// Returns statically inferred read/write keys and optional call signature for `tx`.
    fn infer(&self, tx: &Recovered<Tx>) -> TxAccessHint;
}

/// No-op static inferrer that returns empty hints for every transaction.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopStaticInferrer;

impl<Tx> StaticAccessInferrer<Tx> for NoopStaticInferrer {
    #[inline]
    fn infer(&self, _tx: &Recovered<Tx>) -> TxAccessHint {
        TxAccessHint::default()
    }
}

/// Standard Ethereum static access inferrer for [`TxEnvelope`].
///
/// Infers:
/// - `caller` as a written account (nonce bump + fee payment).
/// - `to` as a written account when `value > 0`, otherwise a read account, plus its
///   `(to, selector_4b)` [`CallSignature`].
/// - EIP-2930 access list accounts and storage slots as read accesses.
/// - EIP-7702 authorization delegation targets as read accesses.
#[derive(Clone, Copy, Debug, Default)]
pub struct EthereumStaticInferrer;

impl StaticAccessInferrer<TxEnvelope> for EthereumStaticInferrer {
    fn infer(&self, tx: &Recovered<TxEnvelope>) -> TxAccessHint {
        let mut hint = TxAccessHint::default();
        let caller = tx.signer();
        hint.write_accounts.push(caller);

        match tx.kind() {
            TxKind::Call(to) => {
                if !tx.value().is_zero() {
                    hint.write_accounts.push(to);
                } else {
                    hint.read_accounts.push(to);
                }
                hint.call_signature = Some(CallSignature::from_calldata(to, tx.input()));
                hint.calldata = CalldataSample::from_slice(tx.input());
            }
            TxKind::Create => {
                let created = caller.create(tx.nonce());
                hint.write_accounts.push(created);
            }
        }

        if let Some(access_list) = tx.access_list() {
            for item in access_list.iter() {
                hint.read_accounts.push(item.address);
                for slot in &item.storage_keys {
                    hint.read_storage
                        .push(StorageKey::new(item.address, Word::from_be_bytes(slot.0)));
                }
            }
        }

        if let Some(auth_list) = tx.authorization_list() {
            for auth in auth_list {
                hint.read_accounts.push(auth.address);
                if let Ok(authority) = auth.recover_authority() {
                    hint.write_accounts.push(authority);
                }
            }
        }

        hint
    }
}

/// Configuration for [`AccessPredictor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PredictorConfig {
    /// Minimum observed executions of a [`CallSignature`] before its stats guide predictions.
    pub min_observations: u64,
    /// Write frequency threshold in basis points (0..=10_000) above which a slot/account is
    /// predicted as a write for future calls to the same signature.
    pub hot_write_ratio_bps: u32,
    /// Read frequency threshold in basis points (0..=10_000) above which a slot/account is added
    /// to the block prefetch plan.
    pub hot_read_ratio_bps: u32,
    /// Maximum number of tracked keys per category inside a single [`SignatureStats`] entry.
    pub max_keys_per_signature: usize,
    /// Maximum number of distinct [`CallSignature`] entries retained across blocks.
    pub max_signatures: usize,
    /// Whether predicted conflicts are converted into serialized dependency lanes.
    pub enable_lane_grouping: bool,
}

impl Default for PredictorConfig {
    #[inline]
    fn default() -> Self {
        Self {
            min_observations: 2,
            hot_write_ratio_bps: 5_000,
            hot_read_ratio_bps: 5_000,
            max_keys_per_signature: 256,
            max_signatures: 16_384,
            enable_lane_grouping: true,
        }
    }
}

/// Minimum per-signature execution count before a signature is considered converged.
const CONVERGED_EXECUTIONS: u64 = 64;

/// Per-`(target_address, selector_4b)` access and conflict statistics accumulated across blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureStats {
    /// Total number of observed executions matching this signature.
    pub executions: u64,
    /// Number of observed executions whose read/write access sets were sampled into the frequency
    /// maps (freezes once converged and conflict-free so hot-key ratios stay accurate).
    pub sampled_executions: u64,
    /// Number of times each account was read.
    pub account_reads: AddressMap<u64>,
    /// Number of times each account was written.
    pub account_writes: AddressMap<u64>,
    /// Number of times each storage slot was read.
    pub storage_reads: StorageKeyMap<u64>,
    /// Number of times each storage slot was written.
    pub storage_writes: StorageKeyMap<u64>,
    /// Number of validation aborts attributed to each account.
    pub conflict_accounts: AddressMap<u64>,
    /// Number of validation aborts attributed to each storage slot.
    pub conflict_slots: StorageKeyMap<u64>,
    /// Number of calldata-bearing executions inspected for dynamic mapping-slot discovery.
    pub mapping_samples: u64,
    /// Learned calldata-to-storage read mapping rules and hit counts.
    pub mapping_read_rules: HashMap<MappingRule, u64>,
    /// Learned calldata-to-storage write mapping rules and hit counts.
    pub mapping_write_rules: HashMap<MappingRule, u64>,
}

impl SignatureStats {
    const fn is_hot(&self, count: u64, ratio_bps: u32) -> bool {
        let denom = if self.sampled_executions > 0 {
            self.sampled_executions
        } else {
            self.executions
        };
        if denom == 0 {
            return false;
        }
        count.saturating_mul(10_000) >= denom.saturating_mul(ratio_bps as u64)
    }

    const fn is_hot_mapping(&self, count: u64, ratio_bps: u32) -> bool {
        if self.mapping_samples == 0 {
            return false;
        }
        count.saturating_mul(10_000) >= self.mapping_samples.saturating_mul(ratio_bps as u64)
    }
}

/// Unified, deduplicated, sorted prefetch key list for an entire block, suitable for a single
/// batched `io_uring` `get_batch` read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefetchPlan {
    /// Sorted, deduplicated account addresses to prefetch.
    pub accounts: Vec<Address>,
    /// Sorted, deduplicated storage slots to prefetch.
    pub storage: Vec<StorageKey>,
}

impl PrefetchPlan {
    /// Returns whether no keys are scheduled for prefetch.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.storage.is_empty()
    }
}

/// Pre-execution schedule and prefetch plan produced by [`AccessPredictor::plan_block`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockExecutionPlan {
    /// Per-transaction direct lane predecessors (`p < tx_idx`) that should complete before
    /// `tx_idx` begins speculative execution.
    pub lane_predecessors: Vec<Vec<TxIdx>>,
    /// Connected dependency lanes (each lane is an ordered sequence of transaction indices).
    pub lanes: Vec<Vec<TxIdx>>,
    /// Unified deduplicated block prefetch key list.
    pub prefetch: PrefetchPlan,
    /// Call signature extracted for each transaction (passed through to feedback recording).
    pub call_signatures: Vec<Option<CallSignature>>,
    /// Inline calldata prefixes extracted for each transaction (passed through to feedback).
    pub calldata_samples: Vec<CalldataSample>,
}

/// Per-transaction runtime access feedback captured during parallel execution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxAccessFeedback {
    /// Call signature `(target, selector_4b)`, if this transaction called a contract.
    pub call_signature: Option<CallSignature>,
    /// Inline calldata prefix for `call_signature`.
    pub calldata: CalldataSample,
    /// Accounts read during execution.
    pub read_accounts: Vec<Address>,
    /// Accounts written during execution.
    pub write_accounts: Vec<Address>,
    /// Storage slots read during execution.
    pub read_storage: Vec<StorageKey>,
    /// Storage slots written during execution.
    pub write_storage: Vec<StorageKey>,
    /// Accounts that triggered validation aborts for this transaction.
    pub conflict_accounts: Vec<Address>,
    /// Storage slots that triggered validation aborts for this transaction.
    pub conflict_slots: Vec<StorageKey>,
}

/// Block-level access feedback returned by [`ParallelExecutor`](super::ParallelExecutor) for
/// feeding back into [`AccessPredictor::record_block_feedback`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockAccessFeedback {
    /// Per-transaction observed accesses and conflicts.
    pub txs: Vec<TxAccessFeedback>,
}

const NO_PRED: TxIdx = usize::MAX;
const NO_LANE: u32 = u32::MAX;

/// Inline-first set of contract addresses with predicted storage writes in the current block.
///
/// Most blocks mutate storage on at most a handful of contracts (e.g. TIP-20 tokens, DEX pools,
/// system contracts). Keeping up to 8 addresses inline with a 1-element MRU cache avoids hashing
/// on both `insert` and `contains`, and skips `last_storage_writer` probes for read-only
/// contracts.
struct SmallAddrSet {
    last: Address,
    inline: [Address; 8],
    len: u8,
    overflow: Option<AddressSet>,
}

impl SmallAddrSet {
    #[inline]
    const fn new() -> Self {
        Self { last: Address::ZERO, inline: [Address::ZERO; 8], len: 0, overflow: None }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn insert(&mut self, addr: Address) {
        if self.len > 0 && self.last == addr {
            return;
        }
        self.last = addr;
        if let Some(ref mut set) = self.overflow {
            set.insert(addr);
            return;
        }
        let n = self.len as usize;
        if self.inline[..n].contains(&addr) {
            return;
        }
        if n < self.inline.len() {
            self.inline[n] = addr;
            self.len += 1;
        } else {
            let mut set = AddressSet::with_capacity_and_hasher(16, Default::default());
            for &a in &self.inline {
                set.insert(a);
            }
            set.insert(addr);
            self.overflow = Some(set);
        }
    }

    #[inline]
    fn contains(&self, addr: &Address) -> bool {
        if self.len == 0 {
            return false;
        }
        if self.last == *addr {
            return true;
        }
        if let Some(ref set) = self.overflow {
            return set.contains(addr);
        }
        self.inline[..self.len as usize].contains(addr)
    }
}

/// Stack-first builder for a single transaction's sorted, distinct predecessor list.
///
/// Avoids heap allocations for 0 predecessors, avoids `sort_unstable`/`dedup` for <= 2
/// predecessors (using a single compare-and-swap for 2), and keeps distinctness O(1) for small
/// predecessor sets while falling back to `sort_unstable` + `dedup` for large sets (> 16).
struct PredBuilder {
    p0: TxIdx,
    p1: TxIdx,
    extra: Vec<TxIdx>,
    needs_dedup: bool,
}

impl PredBuilder {
    #[inline]
    const fn new() -> Self {
        Self { p0: NO_PRED, p1: NO_PRED, extra: Vec::new(), needs_dedup: false }
    }

    #[inline(always)]
    fn push(&mut self, w: TxIdx) {
        if self.p0 == NO_PRED {
            self.p0 = w;
        } else if w == self.p0 {
        } else if self.p1 == NO_PRED {
            self.p1 = w;
        } else if w == self.p1 {
        } else if self.extra.is_empty() {
            self.extra.reserve(4);
            self.extra.push(self.p0);
            self.extra.push(self.p1);
            self.extra.push(w);
        } else if self.extra.len() < 16 {
            if !self.extra.contains(&w) {
                self.extra.push(w);
            }
        } else {
            self.needs_dedup = true;
            self.extra.push(w);
        }
    }

    /// Finalizes into `(sorted_distinct_preds, primary_pred)`.
    #[inline(always)]
    fn finish(mut self) -> (Vec<TxIdx>, Option<TxIdx>) {
        if self.p0 == NO_PRED {
            (Vec::new(), None)
        } else if self.p1 == NO_PRED {
            (vec![self.p0], Some(self.p0))
        } else if self.extra.is_empty() {
            let (lo, hi) =
                if self.p0 < self.p1 { (self.p0, self.p1) } else { (self.p1, self.p0) };
            (vec![lo, hi], Some(hi))
        } else {
            self.extra.sort_unstable();
            if self.needs_dedup {
                self.extra.dedup();
            }
            let primary = self.extra.last().copied();
            (self.extra, primary)
        }
    }
}

#[inline(always)]
fn record_lane(
    lanes: &mut Vec<Vec<TxIdx>>,
    tx_lane_id: &mut Vec<u32>,
    n: usize,
    primary_pred: TxIdx,
    tx_idx: TxIdx,
) {
    if tx_lane_id.is_empty() {
        tx_lane_id.resize(n, NO_LANE);
    }
    let lane_id = tx_lane_id[primary_pred];
    if lane_id != NO_LANE {
        lanes[lane_id as usize].push(tx_idx);
        tx_lane_id[tx_idx] = lane_id;
    } else {
        let new_id = lanes.len() as u32;
        lanes.push(vec![primary_pred, tx_idx]);
        tx_lane_id[primary_pred] = new_id;
        tx_lane_id[tx_idx] = new_id;
    }
}

#[inline]
fn estimate_account_write_cap(hints: &[TxAccessHint], start: usize) -> usize {
    let rem = hints.len() - start;
    let sample_len = rem.min(64);
    let mut writes = 0usize;
    for hint in &hints[start..start + sample_len] {
        writes += hint.write_accounts.len();
    }
    let est =
        if sample_len == rem { writes } else { writes.saturating_mul(rem) / sample_len };
    let max_cap = rem.saturating_mul(2).max(1);
    est.min(max_cap).max(writes.min(max_cap)).max(1)
}

#[inline]
fn estimate_storage_write_cap(hints: &[TxAccessHint], start: usize) -> usize {
    let rem = hints.len() - start;
    let sample_len = rem.min(64);
    let mut writes = 0usize;
    for hint in &hints[start..start + sample_len] {
        writes += hint.write_storage.len();
    }
    let est =
        if sample_len == rem { writes } else { writes.saturating_mul(rem) / sample_len };
    let max_cap = rem.saturating_mul(4).max(1);
    est.min(max_cap).max(writes.min(max_cap)).max(1)
}

#[inline]
fn extend_dedup_small<T: Copy + PartialEq>(dst: &mut Vec<T>, src: &[T]) {
    if dst.is_empty() {
        dst.extend_from_slice(src);
        return;
    }
    let existing_len = dst.len();
    if existing_len <= 16 {
        if src.len() == 1 {
            let item = src[0];
            if !dst.contains(&item) {
                dst.push(item);
            }
            return;
        }
        let mut missing = 0usize;
        for &item in src {
            if !dst[..existing_len].contains(&item) {
                missing += 1;
            }
        }
        if missing == 0 {
            return;
        }
        dst.reserve(missing);
        for &item in src {
            if !dst[..existing_len].contains(&item) {
                dst.push(item);
            }
        }
    } else {
        dst.extend_from_slice(src);
    }
}

/// Pre-compiled per-block snapshot of learned [`AccessPredictor`] hot keys and mapping rules,
/// safe to share across worker threads (`Send + Sync`) for parallel transaction hint augmentation.
#[derive(Clone, Debug, Default)]
pub struct CompiledPredictor {
    sigs: HashMap<CallSignature, CompiledSig>,
}

#[derive(Clone, Debug)]
struct CompiledSig {
    read_accounts: Box<[Address]>,
    write_accounts: Box<[Address]>,
    read_storage: Box<[StorageKey]>,
    write_storage: Box<[StorageKey]>,
    mapping_read_rules: Box<[MappingRule]>,
    mapping_write_rules: Box<[MappingRule]>,
}

impl CompiledPredictor {
    /// Augments `hint` in-place with learned hot fixed keys and dynamically evaluated calldata
    /// mapping slots for `hint.call_signature`.
    #[inline]
    pub fn augment_hint(&self, hint: &mut TxAccessHint) {
        if self.sigs.is_empty() {
            return;
        }
        let Some(sig) = hint.call_signature else {
            return;
        };
        let Some(cs) = self.sigs.get(&sig) else {
            return;
        };
        if !cs.write_accounts.is_empty() {
            extend_dedup_small(&mut hint.write_accounts, &cs.write_accounts);
        }
        if !cs.read_accounts.is_empty() {
            extend_dedup_small(&mut hint.read_accounts, &cs.read_accounts);
        }
        if !cs.write_storage.is_empty() {
            extend_dedup_small(&mut hint.write_storage, &cs.write_storage);
        }
        if !cs.read_storage.is_empty() {
            extend_dedup_small(&mut hint.read_storage, &cs.read_storage);
        }
        if hint.calldata.len >= 32
            && (!cs.mapping_read_rules.is_empty() || !cs.mapping_write_rules.is_empty())
        {
            if !cs.mapping_read_rules.is_empty() {
                let existing_len = hint.read_storage.len();
                let check_dup = existing_len > 0 && existing_len <= 16;
                for &rule in &cs.mapping_read_rules {
                    if let Some(slot) = rule.eval(&hint.calldata) {
                        let sk = StorageKey::new(sig.target, slot);
                        if !check_dup || !hint.read_storage[..existing_len].contains(&sk) {
                            hint.read_storage.push(sk);
                        }
                    }
                }
            }
            if !cs.mapping_write_rules.is_empty() {
                let existing_len = hint.write_storage.len();
                let check_dup = existing_len > 0 && existing_len <= 16;
                for &rule in &cs.mapping_write_rules {
                    if let Some(slot) = rule.eval(&hint.calldata) {
                        let sk = StorageKey::new(sig.target, slot);
                        if !check_dup || !hint.write_storage[..existing_len].contains(&sk) {
                            hint.write_storage.push(sk);
                        }
                    }
                }
            }
        }
    }

    /// Returns whether `self` has no compiled signatures yet (e.g. cold first block).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.sigs.is_empty()
    }
}

/// Cross-block static + statistics-guided conflict and access predictor.
#[derive(Clone, Debug)]
pub struct AccessPredictor {
    config: PredictorConfig,
    stats: HashMap<CallSignature, SignatureStats>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CompiledPredictor>();
    assert_send_sync::<AccessPredictor>();
    assert_send_sync::<TxAccessHint>();
    assert_send_sync::<BlockExecutionPlan>();
    assert_send_sync::<PrefetchPlan>();
};

impl Default for AccessPredictor {
    #[inline]
    fn default() -> Self {
        Self::new(PredictorConfig::default())
    }
}

impl AccessPredictor {
    /// Creates a new predictor with the given configuration.
    #[inline]
    pub fn new(config: PredictorConfig) -> Self {
        Self { config, stats: HashMap::default() }
    }

    /// Returns the active predictor configuration.
    #[inline]
    pub const fn config(&self) -> &PredictorConfig {
        &self.config
    }

    /// Returns the learned statistics for `signature`, if any.
    #[inline]
    pub fn signature_stats(&self, signature: &CallSignature) -> Option<&SignatureStats> {
        self.stats.get(signature)
    }

    /// Returns the number of tracked `(target, selector_4b)` signatures.
    #[inline]
    pub fn tracked_signatures(&self) -> usize {
        self.stats.len()
    }

    /// Returns whether at least one signature has been observed and every tracked signature has
    /// reached convergence (`executions >= 64`).
    #[inline]
    pub fn is_converged(&self) -> bool {
        !self.stats.is_empty() && self.stats.values().all(|s| s.executions >= CONVERGED_EXECUTIONS)
    }

    /// Clears all accumulated runtime statistics.
    #[inline]
    pub fn clear(&mut self) {
        self.stats.clear();
    }

    /// Plans dependency lanes and unified block prefetch keys for `txs` before launching workers.
    pub fn plan_block<Tx, I: StaticAccessInferrer<Tx>>(
        &self,
        txs: &[Recovered<Tx>],
        inferrer: &I,
    ) -> BlockExecutionPlan {
        let hints: Vec<TxAccessHint> = txs.iter().map(|tx| inferrer.infer(tx)).collect();
        self.plan_block_from_hints(hints)
    }

    /// Compiles learned per-signature hot keys and mapping rules into a [`CompiledPredictor`]
    /// that callers can apply in parallel across worker threads before building conflict lanes.
    pub fn compile(&self) -> CompiledPredictor {
        if self.stats.is_empty() {
            return CompiledPredictor::default();
        }
        let mut sigs: HashMap<CallSignature, CompiledSig> =
            HashMap::with_capacity_and_hasher(self.stats.len(), Default::default());
        for (&sig, sig_stats) in &self.stats {
            if sig_stats.executions < self.config.min_observations {
                continue;
            }
            let mut write_accounts = Vec::new();
            for (&addr, &cnt) in &sig_stats.account_writes {
                if sig_stats.is_hot(cnt, self.config.hot_write_ratio_bps) {
                    write_accounts.push(addr);
                }
            }
            for (&addr, &cnt) in &sig_stats.conflict_accounts {
                if cnt > 0 {
                    write_accounts.push(addr);
                }
            }
            if write_accounts.len() > 1 {
                write_accounts.sort_unstable();
                write_accounts.dedup();
            }

            let mut read_accounts = Vec::new();
            for (&addr, &cnt) in &sig_stats.account_reads {
                if sig_stats.is_hot(cnt, self.config.hot_read_ratio_bps)
                    && write_accounts.binary_search(&addr).is_err()
                {
                    read_accounts.push(addr);
                }
            }

            let mut write_storage = Vec::new();
            for (&sk, &cnt) in &sig_stats.storage_writes {
                if sig_stats.is_hot(cnt, self.config.hot_write_ratio_bps) {
                    write_storage.push(sk);
                }
            }
            for (&sk, &cnt) in &sig_stats.conflict_slots {
                if cnt > 0 {
                    write_storage.push(sk);
                }
            }
            if write_storage.len() > 1 {
                write_storage.sort_unstable();
                write_storage.dedup();
            }

            let mut read_storage = Vec::new();
            for (&sk, &cnt) in &sig_stats.storage_reads {
                if sig_stats.is_hot(cnt, self.config.hot_read_ratio_bps)
                    && write_storage.binary_search(&sk).is_err()
                {
                    read_storage.push(sk);
                }
            }

            let mut mapping_write_rules = Vec::new();
            let mut mapping_read_rules = Vec::new();
            if sig_stats.mapping_samples >= self.config.min_observations {
                for (&rule, &cnt) in &sig_stats.mapping_write_rules {
                    if sig_stats.is_hot_mapping(cnt, self.config.hot_write_ratio_bps) {
                        mapping_write_rules.push(rule);
                    }
                }
                for (&rule, &cnt) in &sig_stats.mapping_read_rules {
                    if sig_stats.is_hot_mapping(cnt, 2_500) && !mapping_write_rules.contains(&rule)
                    {
                        mapping_read_rules.push(rule);
                    }
                }
            }

            if read_accounts.is_empty()
                && write_accounts.is_empty()
                && read_storage.is_empty()
                && write_storage.is_empty()
                && mapping_read_rules.is_empty()
                && mapping_write_rules.is_empty()
            {
                continue;
            }

            sigs.insert(
                sig,
                CompiledSig {
                    read_accounts: read_accounts.into_boxed_slice(),
                    write_accounts: write_accounts.into_boxed_slice(),
                    read_storage: read_storage.into_boxed_slice(),
                    write_storage: write_storage.into_boxed_slice(),
                    mapping_read_rules: mapping_read_rules.into_boxed_slice(),
                    mapping_write_rules: mapping_write_rules.into_boxed_slice(),
                },
            );
        }
        CompiledPredictor { sigs }
    }

    /// Builds ONLY conflict dependency lanes from pre-augmented hints (allowing callers to
    /// deduplicate [`PrefetchPlan`] in parallel across cores without sorting).
    pub fn plan_lanes_from_augmented_hints(
        &self,
        hints: &[TxAccessHint],
    ) -> (Vec<Vec<TxIdx>>, Vec<Vec<TxIdx>>, Vec<Option<CallSignature>>, Vec<CalldataSample>) {
        let n = hints.len();
        assert!(n <= u32::MAX as usize, "block size exceeds u32::MAX");

        let mut call_signatures = Vec::with_capacity(n);
        let mut calldata_samples = Vec::with_capacity(n);
        let mut lanes: Vec<Vec<TxIdx>> = Vec::new();

        if !self.config.enable_lane_grouping || n == 0 {
            for hint in hints {
                call_signatures.push(hint.call_signature);
                calldata_samples.push(hint.calldata);
            }
            return (vec![Vec::new(); n], lanes, call_signatures, calldata_samples);
        }

        let mut lane_predecessors: Vec<Vec<TxIdx>> = Vec::with_capacity(n);
        let mut last_account_writer: AddressMap<u32> = AddressMap::default();
        let mut last_storage_writer: StorageKeyMap<u32> = StorageKeyMap::default();
        let mut written_storage_addrs = SmallAddrSet::new();
        let mut tx_lane_id: Vec<u32> = Vec::new();

        for (tx_idx, hint) in hints.iter().enumerate() {
            call_signatures.push(hint.call_signature);
            calldata_samples.push(hint.calldata);

            let tx_idx_u32 = tx_idx as u32;
            let mut preds = PredBuilder::new();

            if !last_account_writer.is_empty() {
                for &addr in &hint.read_accounts {
                    if let Some(&w) = last_account_writer.get(&addr) {
                        preds.push(w as usize);
                    }
                }
            }
            if !written_storage_addrs.is_empty() {
                for &sk in &hint.read_storage {
                    if written_storage_addrs.contains(&sk.address())
                        && let Some(&w) = last_storage_writer.get(&sk)
                    {
                        preds.push(w as usize);
                    }
                }
            }

            if !hint.write_accounts.is_empty() {
                if last_account_writer.is_empty() {
                    last_account_writer.reserve(estimate_account_write_cap(hints, tx_idx));
                }
                for &addr in &hint.write_accounts {
                    if let Some(w) = last_account_writer.insert(addr, tx_idx_u32)
                        && w < tx_idx_u32
                    {
                        preds.push(w as usize);
                    }
                }
            }
            if !hint.write_storage.is_empty() {
                if last_storage_writer.is_empty() {
                    last_storage_writer.reserve(estimate_storage_write_cap(hints, tx_idx));
                }
                for &sk in &hint.write_storage {
                    written_storage_addrs.insert(sk.address());
                    if let Some(w) = last_storage_writer.insert(sk, tx_idx_u32)
                        && w < tx_idx_u32
                    {
                        preds.push(w as usize);
                    }
                }
            }

            let (tx_preds, primary_pred) = preds.finish();
            lane_predecessors.push(tx_preds);

            if let Some(primary_pred) = primary_pred {
                record_lane(&mut lanes, &mut tx_lane_id, n, primary_pred, tx_idx);
            }
        }

        (lane_predecessors, lanes, call_signatures, calldata_samples)
    }

    /// Builds a [`BlockExecutionPlan`] (dependency lanes, call signatures, and calldata samples)
    /// from pre-augmented hints while leaving [`BlockExecutionPlan::prefetch`] empty.
    ///
    /// Callers that run their own parallel sharded prefetch directly over `&[TxAccessHint]` can
    /// use this to pay zero single-threaded `HashSet` deduplication or `sort_unstable` cost.
    #[inline]
    pub fn plan_execution_from_augmented_hints(
        &self,
        hints: &[TxAccessHint],
    ) -> BlockExecutionPlan {
        let (lane_predecessors, lanes, call_signatures, calldata_samples) =
            self.plan_lanes_from_augmented_hints(hints);
        BlockExecutionPlan {
            lane_predecessors,
            lanes,
            prefetch: PrefetchPlan::default(),
            call_signatures,
            calldata_samples,
        }
    }

    /// Plans dependency lanes and unified block prefetch keys from pre-computed per-transaction
    /// [`TxAccessHint`]s (allowing callers to run static inference in parallel across cores).
    pub fn plan_block_from_hints(&self, hints: Vec<TxAccessHint>) -> BlockExecutionPlan {
        let n = hints.len();
        assert!(n <= u32::MAX as usize, "block size exceeds u32::MAX");
        if n == 0 {
            return BlockExecutionPlan::default();
        }

        let enable_lanes = self.config.enable_lane_grouping;
        let mut lane_predecessors: Vec<Vec<TxIdx>> =
            if enable_lanes { Vec::with_capacity(n) } else { vec![Vec::new(); n] };
        let mut call_signatures = Vec::with_capacity(n);
        let mut calldata_samples = Vec::with_capacity(n);

        let mut seen_accounts = AddressSet::default();
        let mut seen_storage = StorageKeySet::default();
        let mut prefetch_accounts = Vec::new();
        let mut prefetch_storage = Vec::new();

        let compiled = self.compile();

        let mut last_account_writer: AddressMap<u32> = AddressMap::default();
        let mut last_storage_writer: StorageKeyMap<u32> = StorageKeyMap::default();
        let mut written_storage_addrs = SmallAddrSet::new();
        let mut tx_lane_id: Vec<u32> = Vec::new();
        let mut lanes: Vec<Vec<TxIdx>> = Vec::new();

        for (tx_idx, mut hint) in hints.into_iter().enumerate() {
            call_signatures.push(hint.call_signature);
            calldata_samples.push(hint.calldata);

            compiled.augment_hint(&mut hint);

            let rem = n - tx_idx;
            if seen_accounts.is_empty()
                && (!hint.read_accounts.is_empty() || !hint.write_accounts.is_empty())
            {
                let cap = rem.saturating_mul(2).min(65_536);
                seen_accounts.reserve(cap);
                prefetch_accounts.reserve(cap);
            }
            for &addr in &hint.read_accounts {
                if seen_accounts.insert(addr) {
                    prefetch_accounts.push(addr);
                }
            }
            for &addr in &hint.write_accounts {
                if seen_accounts.insert(addr) {
                    prefetch_accounts.push(addr);
                }
            }

            if seen_storage.is_empty()
                && (!hint.read_storage.is_empty() || !hint.write_storage.is_empty())
            {
                let per_tx = (hint.read_storage.len() + hint.write_storage.len()).max(1);
                let cap = rem.saturating_mul(per_tx).min(rem.saturating_mul(6));
                seen_storage.reserve(cap);
                prefetch_storage.reserve(cap);
            }
            for &sk in &hint.read_storage {
                if seen_storage.insert(sk) {
                    prefetch_storage.push(sk);
                }
            }
            for &sk in &hint.write_storage {
                if seen_storage.insert(sk) {
                    prefetch_storage.push(sk);
                }
            }

            if !enable_lanes {
                continue;
            }

            let tx_idx_u32 = tx_idx as u32;
            let mut preds = PredBuilder::new();

            // Check RAW hazards against prior predicted writers (skip loops when no writers exist).
            if !last_account_writer.is_empty() {
                for &addr in &hint.read_accounts {
                    if let Some(&w) = last_account_writer.get(&addr) {
                        preds.push(w as usize);
                    }
                }
            }
            if !written_storage_addrs.is_empty() {
                for &sk in &hint.read_storage {
                    if written_storage_addrs.contains(&sk.address())
                        && let Some(&w) = last_storage_writer.get(&sk)
                    {
                        preds.push(w as usize);
                    }
                }
            }

            // Check WAW hazards against prior predicted writers, then update writer maps.
            if !hint.write_accounts.is_empty() {
                if last_account_writer.is_empty() {
                    let cap = rem
                        .saturating_mul(hint.write_accounts.len())
                        .min(rem.saturating_mul(2));
                    last_account_writer.reserve(cap);
                }
                for &addr in &hint.write_accounts {
                    if let Some(w) = last_account_writer.insert(addr, tx_idx_u32)
                        && w < tx_idx_u32
                    {
                        preds.push(w as usize);
                    }
                }
            }
            if !hint.write_storage.is_empty() {
                if last_storage_writer.is_empty() {
                    let cap = rem
                        .saturating_mul(hint.write_storage.len())
                        .min(rem.saturating_mul(4));
                    last_storage_writer.reserve(cap);
                }
                for &sk in &hint.write_storage {
                    written_storage_addrs.insert(sk.address());
                    if let Some(w) = last_storage_writer.insert(sk, tx_idx_u32)
                        && w < tx_idx_u32
                    {
                        preds.push(w as usize);
                    }
                }
            }

            let (tx_preds, primary_pred) = preds.finish();
            lane_predecessors.push(tx_preds);

            // Assign to a human-inspectable lane chain for telemetry.
            if let Some(primary_pred) = primary_pred {
                record_lane(&mut lanes, &mut tx_lane_id, n, primary_pred, tx_idx);
            }
        }

        prefetch_accounts.sort_unstable();
        prefetch_storage.sort_unstable();

        BlockExecutionPlan {
            lane_predecessors,
            lanes,
            prefetch: PrefetchPlan { accounts: prefetch_accounts, storage: prefetch_storage },
            call_signatures,
            calldata_samples,
        }
    }

    /// Incorporates observed per-transaction accesses and conflicts from a completed block into
    /// the predictor's cross-block runtime statistics (including automatic calldata-to-mapping
    /// slot discovery during the first 32 executions of each signature).
    pub fn record_block_feedback(&mut self, feedback: &BlockAccessFeedback) {
        if feedback.txs.is_empty() {
            return;
        }
        let max_keys = self.config.max_keys_per_signature;
        let max_sigs = self.config.max_signatures;
        const MAX_MAPPING_DISCOVERY_SAMPLES: u64 = 32;

        for tx in &feedback.txs {
            let Some(sig) = tx.call_signature else {
                continue;
            };
            if let Some(entry) = self.stats.get_mut(&sig)
                && entry.executions >= CONVERGED_EXECUTIONS
                && tx.conflict_accounts.is_empty()
                && tx.conflict_slots.is_empty()
            {
                entry.executions = entry.executions.saturating_add(1);
                continue;
            }
            if !self.stats.contains_key(&sig) && self.stats.len() >= max_sigs {
                continue;
            }
            let entry = self.stats.entry(sig).or_default();
            entry.executions = entry.executions.saturating_add(1);
            entry.sampled_executions = entry.sampled_executions.saturating_add(1);
            let can_prune = entry.sampled_executions >= 8;

            for &addr in &tx.read_accounts {
                bump_capped(&mut entry.account_reads, addr, max_keys, can_prune);
            }
            for &addr in &tx.write_accounts {
                bump_capped(&mut entry.account_writes, addr, max_keys, can_prune);
            }
            for &sk in &tx.read_storage {
                bump_capped(&mut entry.storage_reads, sk, max_keys, can_prune);
            }
            for &sk in &tx.write_storage {
                bump_capped(&mut entry.storage_writes, sk, max_keys, can_prune);
            }
            for &addr in &tx.conflict_accounts {
                bump_capped(&mut entry.conflict_accounts, addr, max_keys, can_prune);
            }
            for &sk in &tx.conflict_slots {
                bump_capped(&mut entry.conflict_slots, sk, max_keys, can_prune);
            }

            // Automatic calldata-to-mapping rule discovery (runs ONLY on the first 32 observations
            // of each signature so steady-state overhead is literally 0 ns!).
            if entry.mapping_samples < MAX_MAPPING_DISCOVERY_SAMPLES && tx.calldata.len >= 32 {
                let target = sig.target;
                let target_reads: Vec<Word> = tx
                    .read_storage
                    .iter()
                    .filter(|sk| sk.address() == target)
                    .map(|sk| sk.key())
                    .collect();
                let target_writes: Vec<Word> = tx
                    .write_storage
                    .iter()
                    .filter(|sk| sk.address() == target)
                    .map(|sk| sk.key())
                    .collect();
                if !target_reads.is_empty() || !target_writes.is_empty() {
                    entry.mapping_samples += 1;
                    let data_len = tx.calldata.len as usize;

                    // 1. Standard Solidity / EVM single-word mapping: keccak256(word || base_slot)
                    for &off in &[0u8, 4, 32, 36, 64, 68, 96, 100] {
                        if (off as usize) + 32 > data_len {
                            continue;
                        }
                        for base_slot in 0u8..8 {
                            let rule = MappingRule::WordSlot { offset: off, base_slot };
                            if let Some(slot) = rule.eval(&tx.calldata) {
                                if target_reads.contains(&slot) {
                                    *entry.mapping_read_rules.entry(rule).or_insert(0) += 1;
                                }
                                if target_writes.contains(&slot) {
                                    *entry.mapping_write_rules.entry(rule).or_insert(0) += 1;
                                }
                            }
                        }
                    }

                    // 2. Raw 64-byte preimage mapping & chained nested mapping:
                    //    keccak256(calldata[off..off+64]) and keccak256(slot_a || base_slot)
                    for &off in &[0u8, 4, 32, 36] {
                        if (off as usize) + 64 > data_len {
                            continue;
                        }
                        let raw_rule = MappingRule::Raw64 { offset: off };
                        if let Some(slot) = raw_rule.eval(&tx.calldata) {
                            let matched_r = target_reads.contains(&slot);
                            let matched_w = target_writes.contains(&slot);
                            if matched_r {
                                *entry.mapping_read_rules.entry(raw_rule).or_insert(0) += 1;
                            }
                            if matched_w {
                                *entry.mapping_write_rules.entry(raw_rule).or_insert(0) += 1;
                            }
                            if (matched_r || matched_w) && (off == 0 || off == 4) {
                                for base_slot in 0u8..4 {
                                    let chained =
                                        MappingRule::ChainedRaw64 { offset: off, base_slot };
                                    if let Some(cslot) = chained.eval(&tx.calldata) {
                                        if target_reads.contains(&cslot) {
                                            *entry.mapping_read_rules.entry(chained).or_insert(0) +=
                                                1;
                                        }
                                        if target_writes.contains(&cslot) {
                                            *entry
                                                .mapping_write_rules
                                                .entry(chained)
                                                .or_insert(0) += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[inline]
fn bump_capped<K: Eq + core::hash::Hash, S: core::hash::BuildHasher>(
    map: &mut HashMap<K, u64, S>,
    key: K,
    cap: usize,
    can_prune: bool,
) {
    if let Some(cnt) = map.get_mut(&key) {
        *cnt = cnt.saturating_add(1);
    } else {
        if map.len() >= cap && can_prune {
            map.retain(|_, v| *v > 1);
        }
        if map.len() < cap {
            map.insert(key, 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_addr(id: u64) -> Address {
        let mut bytes = [0u8; 20];
        bytes[12..20].copy_from_slice(&id.to_be_bytes());
        Address::from(bytes)
    }

    #[test]
    fn compiled_predictor_send_sync_and_dedup() {
        let token = test_addr(0x20c0);
        let hot_acct = test_addr(0x1111);
        let read_only_acct = test_addr(0x2222);
        let hot_slot = StorageKey::new(token, Word::from(7u64));
        let read_only_slot = StorageKey::new(token, Word::from(9u64));
        let selector = [0xa9, 0x05, 0x9c, 0xbb];
        let sig = CallSignature { target: token, selector };

        // Cold predictor compiles to empty and is a no-op.
        let mut predictor = AccessPredictor::default();
        let cold = predictor.compile();
        assert!(cold.is_empty());

        // Train with 4 observations where hot_acct/hot_slot are both read, written, and conflicted,
        // and a calldata mapping slot at offset 4, base_slot 1 is both read and written.
        let mut txs = Vec::new();
        for i in 0..4u64 {
            let recip = test_addr(100 + i);
            let mut input = [0u8; 68];
            input[0..4].copy_from_slice(&selector);
            input[16..36].copy_from_slice(recip.as_slice());
            let mapped_slot = StorageKey::new(token, erc20_mapping_slot(recip, Word::from(1u64)));
            txs.push(TxAccessFeedback {
                call_signature: Some(sig),
                calldata: CalldataSample::from_slice(&input),
                read_accounts: vec![hot_acct, read_only_acct],
                write_accounts: vec![hot_acct],
                read_storage: vec![hot_slot, read_only_slot, mapped_slot],
                write_storage: vec![hot_slot, mapped_slot],
                conflict_accounts: vec![hot_acct],
                conflict_slots: vec![hot_slot],
            });
        }
        predictor.record_block_feedback(&BlockAccessFeedback { txs });

        let compiled = predictor.compile();
        assert!(!compiled.is_empty());

        // Verify Send + Sync by augmenting hints concurrently across std::thread::scope.
        let recip_a = test_addr(501);
        let recip_b = test_addr(502);
        let make_hint = |recip: Address| {
            let mut input = [0u8; 68];
            input[0..4].copy_from_slice(&selector);
            input[16..36].copy_from_slice(recip.as_slice());
            TxAccessHint {
                read_accounts: vec![read_only_acct], // already present -> should not duplicate
                write_accounts: vec![hot_acct],      // already present -> should not duplicate
                read_storage: vec![read_only_slot],
                write_storage: vec![hot_slot],
                call_signature: Some(sig),
                calldata: CalldataSample::from_slice(&input),
            }
        };
        let mut h1 = make_hint(recip_a);
        let mut h2 = make_hint(recip_b);
        std::thread::scope(|s| {
            let c_ref = &compiled;
            s.spawn(move || c_ref.augment_hint(&mut h1));
            s.spawn(move || c_ref.augment_hint(&mut h2));
        });

        let mut h_check = make_hint(recip_a);
        compiled.augment_hint(&mut h_check);
        // No duplicates for keys already present in static hint or covered by write rules.
        assert_eq!(h_check.write_accounts.iter().filter(|&&a| a == hot_acct).count(), 1);
        assert_eq!(h_check.read_accounts.iter().filter(|&&a| a == read_only_acct).count(), 1);
        assert_eq!(h_check.read_accounts.iter().filter(|&&a| a == hot_acct).count(), 0);
        assert_eq!(h_check.write_storage.iter().filter(|&&sk| sk == hot_slot).count(), 1);
        assert_eq!(h_check.read_storage.iter().filter(|&&sk| sk == read_only_slot).count(), 1);
        let expected_mapped =
            StorageKey::new(token, erc20_mapping_slot(recip_a, Word::from(1u64)));
        assert!(h_check.write_storage.contains(&expected_mapped));
        assert!(!h_check.read_storage.contains(&expected_mapped));
    }

    #[test]
    fn plan_lanes_and_execution_fast_paths_and_parity() {
        let predictor = AccessPredictor::default();

        // 1. No-writes fast path.
        let read_only_hints: Vec<TxAccessHint> = (0..10u64)
            .map(|i| TxAccessHint {
                read_accounts: vec![test_addr(i)],
                read_storage: vec![StorageKey::new(test_addr(1), Word::from(i))],
                ..Default::default()
            })
            .collect();
        let ro_plan = predictor.plan_execution_from_augmented_hints(&read_only_hints);
        assert!(ro_plan.prefetch.is_empty());
        assert!(ro_plan.lanes.is_empty());
        assert!(ro_plan.lane_predecessors.iter().all(Vec::is_empty));

        // 2. Reverse-order 2 predecessors (compare/swap), duplicate predecessors, >16 predecessors,
        // and >8 written storage contracts (SmallAddrSet overflow).
        let mut hints: Vec<TxAccessHint> = Vec::new();
        // txs 0..20 each write a unique contract's storage slot 0 and a unique account.
        for i in 0..20u64 {
            let contract = test_addr(1_000 + i);
            hints.push(TxAccessHint {
                write_accounts: vec![test_addr(2_000 + i)],
                write_storage: vec![StorageKey::new(contract, Word::ZERO)],
                ..Default::default()
            });
        }
        // tx 20: depends on tx 5 and tx 2 (in reverse order!), plus duplicate reference to tx 5.
        hints.push(TxAccessHint {
            read_accounts: vec![test_addr(2_005), test_addr(2_002)],
            read_storage: vec![StorageKey::new(test_addr(1_005), Word::ZERO)],
            ..Default::default()
        });
        // tx 21: depends on all 20 prior txs (>16 preds + SmallAddrSet overflow + duplicates).
        hints.push(TxAccessHint {
            read_storage: (0..20u64)
                .rev()
                .chain(0..5u64)
                .map(|i| StorageKey::new(test_addr(1_000 + i), Word::ZERO))
                .collect(),
            ..Default::default()
        });

        let exec_plan = predictor.plan_execution_from_augmented_hints(&hints);
        let full_plan = predictor.plan_block_from_hints(hints);

        assert!(exec_plan.prefetch.is_empty());
        assert!(!full_plan.prefetch.is_empty());
        assert_eq!(exec_plan.lane_predecessors[20], vec![2, 5]);
        assert_eq!(exec_plan.lane_predecessors[21], (0..20).collect::<Vec<usize>>());
        assert_eq!(exec_plan.lane_predecessors, full_plan.lane_predecessors);
        assert_eq!(exec_plan.lanes, full_plan.lanes);
        assert_eq!(exec_plan.call_signatures, full_plan.call_signatures);
        assert_eq!(exec_plan.calldata_samples, full_plan.calldata_samples);
    }
}
