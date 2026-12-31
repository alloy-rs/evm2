//! Optimistic speculative parallel block execution (Block-STM + MVCC) with static and
//! statistics-guided conflict prediction and unified block prefetch planning.
//!
//! # Architecture
//!
//! - [`MvMemory`] stores per-location versioned writes across a block with `ReadVersion::Base`
//!   vs `ReadVersion::Tx` tracking, storage-wipe barriers, inline single-writer storage, reusable
//!   cross-block shard scratch, and `Estimate` markers for in-flight conflict avoidance.
//! - [`AccessPredictor`] combines a caller-provided [`StaticAccessInferrer`] hook (sender,
//!   recipient, EIP-2930 access lists, fee payer, ERC-20/TIP-20 slots) with cross-block runtime
//!   statistics keyed by `(target_address, selector_4b)` ([`CallSignature`]) and automatic
//!   calldata-to-Solidity-mapping rule learning. Before launching speculative workers it outputs:
//!   1. Serialized dependency lanes grouping predicted-conflicting transactions so aborts drop
//!      toward zero.
//!   2. A deduplicated, sorted [`PrefetchPlan`] (accounts and storage slots) ready for a single
//!      batched `io_uring` `get_batch` read.
//! - [`ParallelExecutor`] and persistent [`ParallelWorkerPool`] run a lock-free atomic Block-STM
//!   cooperative execution/validation loop with direct local lane-successor handoff and reusable
//!   per-worker `Evm` instances, producing 100% bit-exact results compared to sequential execution.

mod executor;
mod mv_memory;
mod predictor;
mod scheduler;

#[cfg(test)]
mod tests;

pub use executor::{
    LazyBeneficiaryHooks, ParallelBlockOutput, ParallelConfig, ParallelError, ParallelExecutor,
    ParallelRawBlockOutput, ParallelStats, ParallelWorkerPool, PostExecResult, TxParallelOutcome,
    lazy_beneficiary_tx_registry,
};
pub use mv_memory::{
    Incarnation, MemoryLocation, MemoryValue, MvMemory, MvMemoryScratch, MvView, MvWorkerView,
    ReadSet, ReadVersion, RebindableMvDb, StorageDelta, TxIdx, WriteSet,
};
pub use predictor::{
    AccessPredictor, BlockAccessFeedback, BlockExecutionPlan, CallSignature, CalldataSample,
    CompiledPredictor, EthereumStaticInferrer, MappingRule, NoopStaticInferrer, PredictorConfig,
    PrefetchPlan, Selector, SignatureStats, StaticAccessInferrer, TxAccessFeedback, TxAccessHint,
    erc20_mapping_slot,
};
