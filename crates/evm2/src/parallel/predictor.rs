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
    storage_key::{StorageKey, StorageKeyMap},
};
use alloy_consensus::{Transaction, transaction::Recovered};
use alloy_primitives::{
    Address, TxKind, keccak256,
    map::{AddressMap, HashMap, HashSet},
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

/// Per-`(target_address, selector_4b)` access and conflict statistics accumulated across blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureStats {
    /// Total number of observed executions matching this signature.
    pub executions: u64,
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
        if self.executions == 0 {
            return false;
        }
        count.saturating_mul(10_000) >= self.executions.saturating_mul(ratio_bps as u64)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AccessKey {
    Account(Address),
    Storage(StorageKey),
}

/// Pre-compiled per-block snapshot of learned [`AccessPredictor`] hot keys and mapping rules,
/// safe to share across worker threads (`Sync`) for parallel transaction hint augmentation.
#[derive(Clone, Debug, Default)]
pub struct CompiledPredictor {
    sigs: HashMap<CallSignature, CompiledSig>,
}

#[derive(Clone, Debug)]
struct CompiledSig {
    read_accounts: Vec<Address>,
    write_accounts: Vec<Address>,
    read_storage: Vec<StorageKey>,
    write_storage: Vec<StorageKey>,
    mapping_read_rules: Vec<MappingRule>,
    mapping_write_rules: Vec<MappingRule>,
}

impl CompiledPredictor {
    /// Augments `hint` in-place with learned hot fixed keys and dynamically evaluated calldata
    /// mapping slots for `hint.call_signature`.
    #[inline]
    pub fn augment_hint(&self, hint: &mut TxAccessHint) {
        let Some(sig) = hint.call_signature else {
            return;
        };
        let Some(cs) = self.sigs.get(&sig) else {
            return;
        };
        hint.write_accounts.extend_from_slice(&cs.write_accounts);
        hint.read_accounts.extend_from_slice(&cs.read_accounts);
        hint.write_storage.extend_from_slice(&cs.write_storage);
        hint.read_storage.extend_from_slice(&cs.read_storage);
        if hint.calldata.len >= 32 {
            for &rule in &cs.mapping_read_rules {
                if let Some(slot) = rule.eval(&hint.calldata) {
                    hint.read_storage.push(StorageKey::new(sig.target, slot));
                }
            }
            for &rule in &cs.mapping_write_rules {
                if let Some(slot) = rule.eval(&hint.calldata) {
                    hint.write_storage.push(StorageKey::new(sig.target, slot));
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
        let mut sigs: HashMap<CallSignature, CompiledSig> = HashMap::default();
        for (&sig, sig_stats) in &self.stats {
            if sig_stats.executions < self.config.min_observations {
                continue;
            }
            let mut cs = CompiledSig {
                read_accounts: Vec::new(),
                write_accounts: Vec::new(),
                read_storage: Vec::new(),
                write_storage: Vec::new(),
                mapping_read_rules: Vec::new(),
                mapping_write_rules: Vec::new(),
            };
            for (&addr, &cnt) in &sig_stats.account_writes {
                if sig_stats.is_hot(cnt, self.config.hot_write_ratio_bps) {
                    cs.write_accounts.push(addr);
                }
            }
            for (&addr, &cnt) in &sig_stats.conflict_accounts {
                if cnt > 0 {
                    cs.write_accounts.push(addr);
                }
            }
            for (&addr, &cnt) in &sig_stats.account_reads {
                if sig_stats.is_hot(cnt, self.config.hot_read_ratio_bps) {
                    cs.read_accounts.push(addr);
                }
            }
            for (&sk, &cnt) in &sig_stats.storage_writes {
                if sig_stats.is_hot(cnt, self.config.hot_write_ratio_bps) {
                    cs.write_storage.push(sk);
                }
            }
            for (&sk, &cnt) in &sig_stats.conflict_slots {
                if cnt > 0 {
                    cs.write_storage.push(sk);
                }
            }
            for (&sk, &cnt) in &sig_stats.storage_reads {
                if sig_stats.is_hot(cnt, self.config.hot_read_ratio_bps) {
                    cs.read_storage.push(sk);
                }
            }
            if sig_stats.mapping_samples >= self.config.min_observations {
                for (&rule, &cnt) in &sig_stats.mapping_read_rules {
                    if sig_stats.is_hot_mapping(cnt, 2_500) {
                        cs.mapping_read_rules.push(rule);
                    }
                }
                for (&rule, &cnt) in &sig_stats.mapping_write_rules {
                    if sig_stats.is_hot_mapping(cnt, self.config.hot_write_ratio_bps) {
                        cs.mapping_write_rules.push(rule);
                    }
                }
            }
            sigs.insert(sig, cs);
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
        let mut lane_predecessors: Vec<Vec<TxIdx>> = vec![Vec::new(); n];
        let mut call_signatures = Vec::with_capacity(n);
        let mut calldata_samples = Vec::with_capacity(n);
        let mut lanes: Vec<Vec<TxIdx>> = Vec::new();

        if !self.config.enable_lane_grouping {
            for hint in hints {
                call_signatures.push(hint.call_signature);
                calldata_samples.push(hint.calldata);
            }
            return (lane_predecessors, lanes, call_signatures, calldata_samples);
        }

        let mut last_writer: HashMap<AccessKey, TxIdx> = HashMap::default();
        let mut written_storage_addrs: HashSet<Address> = HashSet::default();
        let mut any_account_writer = false;
        let mut tx_lane_id: Vec<Option<usize>> = vec![None; n];

        for (tx_idx, hint) in hints.iter().enumerate() {
            call_signatures.push(hint.call_signature);
            calldata_samples.push(hint.calldata);

            let preds = &mut lane_predecessors[tx_idx];

            if any_account_writer {
                for &addr in &hint.read_accounts {
                    if let Some(&w) = last_writer.get(&AccessKey::Account(addr))
                        && w < tx_idx
                    {
                        preds.push(w);
                    }
                }
            }
            if !written_storage_addrs.is_empty() {
                for &sk in &hint.read_storage {
                    if written_storage_addrs.contains(&sk.address())
                        && let Some(&w) = last_writer.get(&AccessKey::Storage(sk))
                        && w < tx_idx
                    {
                        preds.push(w);
                    }
                }
            }

            for &addr in &hint.write_accounts {
                any_account_writer = true;
                let key = AccessKey::Account(addr);
                if let Some(w) = last_writer.insert(key, tx_idx)
                    && w < tx_idx
                {
                    preds.push(w);
                }
            }
            for &sk in &hint.write_storage {
                written_storage_addrs.insert(sk.address());
                let key = AccessKey::Storage(sk);
                if let Some(w) = last_writer.insert(key, tx_idx)
                    && w < tx_idx
                {
                    preds.push(w);
                }
            }

            if preds.len() > 1 {
                preds.sort_unstable();
                preds.dedup();
            }

            if let Some(&primary_pred) = preds.last() {
                if let Some(lane_id) = tx_lane_id[primary_pred] {
                    lanes[lane_id].push(tx_idx);
                    tx_lane_id[tx_idx] = Some(lane_id);
                } else {
                    let lane_id = lanes.len();
                    lanes.push(vec![primary_pred, tx_idx]);
                    tx_lane_id[primary_pred] = Some(lane_id);
                    tx_lane_id[tx_idx] = Some(lane_id);
                }
            }
        }

        (lane_predecessors, lanes, call_signatures, calldata_samples)
    }

    /// Plans dependency lanes and unified block prefetch keys from pre-computed per-transaction
    /// [`TxAccessHint`]s (allowing callers to run static inference in parallel across cores).
    pub fn plan_block_from_hints(&self, hints: Vec<TxAccessHint>) -> BlockExecutionPlan {
        let n = hints.len();
        let mut lane_predecessors: Vec<Vec<TxIdx>> = vec![Vec::new(); n];
        let mut call_signatures = Vec::with_capacity(n);
        let mut calldata_samples = Vec::with_capacity(n);

        let mut seen_accounts: HashSet<Address> =
            HashSet::with_capacity_and_hasher(n.min(256), Default::default());
        let mut seen_storage: HashSet<StorageKey> =
            HashSet::with_capacity_and_hasher(n.saturating_mul(5), Default::default());
        let mut prefetch_accounts = Vec::with_capacity(n.min(256));
        let mut prefetch_storage = Vec::with_capacity(n.saturating_mul(5));

        let compiled = self.compile();

        let mut last_writer: HashMap<AccessKey, TxIdx> = HashMap::default();
        let mut tx_lane_id: Vec<Option<usize>> = vec![None; n];
        let mut lanes: Vec<Vec<TxIdx>> = Vec::new();

        for (tx_idx, mut hint) in hints.into_iter().enumerate() {
            call_signatures.push(hint.call_signature);
            calldata_samples.push(hint.calldata);

            compiled.augment_hint(&mut hint);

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

            if !self.config.enable_lane_grouping {
                continue;
            }

            let preds = &mut lane_predecessors[tx_idx];

            // Check RAW hazards against prior predicted writers (skip loop when no writers exist).
            if !last_writer.is_empty() {
                for &addr in &hint.read_accounts {
                    if let Some(&w) = last_writer.get(&AccessKey::Account(addr))
                        && w < tx_idx
                    {
                        preds.push(w);
                    }
                }
                for &sk in &hint.read_storage {
                    if let Some(&w) = last_writer.get(&AccessKey::Storage(sk))
                        && w < tx_idx
                    {
                        preds.push(w);
                    }
                }
            }

            // Check WAW hazards against prior predicted writers, then update last_writer.
            for &addr in &hint.write_accounts {
                let key = AccessKey::Account(addr);
                if let Some(w) = last_writer.insert(key, tx_idx)
                    && w < tx_idx
                {
                    preds.push(w);
                }
            }
            for &sk in &hint.write_storage {
                let key = AccessKey::Storage(sk);
                if let Some(w) = last_writer.insert(key, tx_idx)
                    && w < tx_idx
                {
                    preds.push(w);
                }
            }

            if preds.len() > 1 {
                preds.sort_unstable();
                preds.dedup();
            }

            // Assign to a human-inspectable lane chain for telemetry.
            if let Some(&primary_pred) = preds.last() {
                if let Some(lane_id) = tx_lane_id[primary_pred] {
                    lanes[lane_id].push(tx_idx);
                    tx_lane_id[tx_idx] = Some(lane_id);
                } else {
                    let lane_id = lanes.len();
                    lanes.push(vec![primary_pred, tx_idx]);
                    tx_lane_id[primary_pred] = Some(lane_id);
                    tx_lane_id[tx_idx] = Some(lane_id);
                }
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
        let max_keys = self.config.max_keys_per_signature;
        let max_sigs = self.config.max_signatures;
        const MAX_MAPPING_DISCOVERY_SAMPLES: u64 = 32;

        for tx in &feedback.txs {
            let Some(sig) = tx.call_signature else {
                continue;
            };
            if !self.stats.contains_key(&sig) && self.stats.len() >= max_sigs {
                continue;
            }
            let entry = self.stats.entry(sig).or_default();
            entry.executions = entry.executions.saturating_add(1);
            let can_prune = entry.executions >= 8;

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
