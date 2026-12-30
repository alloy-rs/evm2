//! EVM tracing inspectors.

use crate::{
    opcode::immediate_size,
    tracing::{
        builder::geth::{MIN_STRUCT_LOG_JSON_LEN, struct_log_memory_len, struct_log_stack_len},
        types::{
            CallKind, CallTraceNode, CallTraceStepExtra, OpNaming, RecordedMemory,
            SelfdestructTrace, StepDelta, StorageChange, StorageChangeReason, TraceMemberOrder,
        },
        utils::step_cost,
    },
};
use alloc::{boxed::Box, vec::Vec};
use alloy_primitives::{Address, B256, Bytes, Log, U256};
use alloy_rpc_types_trace::{geth::FlatCallConfig, parity::StorageDelta};
use core::{mem, num::NonZeroU64, ops::Range};
use evm2::{
    EvmFeatures, EvmTypes, Inspector, InspectorConfig, OpcodeSet, SpecId,
    evm::PrewarmSet,
    interpreter::{
        InstrStop, Interpreter, Message, MessageKind, MessageResult, MessageResultExt,
        opcode::{OpCode, op},
    },
};

mod arena;
pub use arena::CallTraceArena;

mod builder;
pub use builder::{
    geth::{self, GethTraceBuilder},
    parity::{self, ParityTraceBuilder, PrecompileExclusion},
};

#[cfg(feature = "std")]
mod call_json;

mod config;
pub use config::{StackSnapshotType, TracingInspectorConfig};

mod erc7562;
pub use erc7562::{Erc7562Inspector, Error as Erc7562Error};

mod fourbyte;
pub use fourbyte::FourByteInspector;

mod keccak;
pub use keccak::{
    DEFAULT_MAX_RECORDED_BYTES, KECCAK256_PREIMAGE_TRACER, Keccak256PreimageInspector,
    LimitExceeded as Keccak256PreimageLimitExceeded, MEMORY_PAD_LIMIT,
};

mod limits;
use limits::TraceBudget;
pub use limits::{TraceLimitBehavior, TraceLimits};

mod opcount;
pub use opcount::OpcodeCountInspector;

pub mod types;
use types::{CallLog, CallLogKind, CallTrace, CallTraceStep};

pub(crate) mod utils;

#[cfg(feature = "std")]
mod writer;
#[cfg(feature = "std")]
pub use writer::{TraceWriter, TraceWriterConfig};

/// JavaScript tracing support.
#[cfg(feature = "js-tracer")]
#[allow(dead_code)]
pub mod js;

mod top_call;

// Keep selection of the RPC-only recorder out of the general inspector's call and step hooks.
macro_rules! call_tracer_hook {
    ($insp:ident, $only_root:expr, $ty:ty, inspector_config()) => {{
        // Both paths select the same step hooks, including when a byte limit can halt execution.
        let _ = $only_root;
        evm2::Inspector::<$ty>::inspector_config($insp)
    }};
    ($insp:ident, $only_root:expr, $ty:ty, $hook:ident($($arg:expr),*)) => {
        if $insp.rpc_only && $only_root {
            evm2::Inspector::<$ty>::$hook(&mut crate::tracing::top_call::TopCall($insp), $($arg),*)
        } else {
            evm2::Inspector::<$ty>::$hook($insp, $($arg),*)
        }
    };
}

mod mux;
pub use mux::{Error as MuxError, MuxInspector};

mod debug;
pub use debug::{DebugInspector, DebugInspectorError, DebugTrace, StructLogMode};

mod raw_struct_log;
pub use raw_struct_log::{RawDefaultFrame, RawStructLogInspector};

/// An inspector that collects call traces.
///
/// This [Inspector] can be hooked into evm2's EVM which then calls the inspector functions, such
/// as [Inspector::call] or [Inspector::call_end].
///
/// The [TracingInspector] keeps track of everything by:
///   1. start tracking steps/calls on [Inspector::step] and [Inspector::call]
///   2. complete steps/calls on [Inspector::step_end] and [Inspector::call_end]
#[derive(Clone, Debug)]
pub struct TracingInspector {
    /// Configures what and how the inspector records traces.
    config: TracingInspectorConfig,
    /// Debug-only recorder that can skip frames outside the requested RPC result.
    rpc_only: bool,
    /// Tracks retained and copied trace bytes.
    budget: TraceBudget,
    /// Records all call traces
    traces: CallTraceArena,
    /// Tracks active calls
    trace_stack: Vec<TraceStackEntry>,
    /// Whether a handler has emitted logs or run messages under an implicit root.
    handler_logs: bool,
    /// Trace and log positions of the recorded logs in log index order, kept once `handler_logs`
    /// is set, so that a handler rollback pops only the logs it discards. A failed frame can
    /// leave entries out of order, but the frame already hides their logs.
    log_stack: Vec<(usize, usize)>,
    /// Index of the first log of this transaction in the block.
    first_log_index: usize,
    /// Index of the next log.
    log_count: usize,
    /// Tracks recorded steps waiting for `step_end`.
    ///
    /// This is a stack because nested calls are executed between the `step` and `step_end` of the
    /// call instruction itself. A `usize::MAX` step index marks a step that was not recorded.
    step_stack: Vec<PendingStep>,
    /// Number of opcode steps counted against the step limit since the last reset.
    recorded_steps: u64,
    /// Minimum bytes of JSON the struct logs recorded under the current root take.
    struct_log_len: u64,
    /// The spec id of the EVM.
    ///
    /// This is filled during execution.
    spec_id: Option<SpecId>,
    /// The active EVM features.
    ///
    /// This is filled during execution.
    features: EvmFeatures,
    /// Pool of reusable _empty_ step vectors to reduce allocations.
    ///
    /// All `Vec<CallTraceStep>` are always empty but may have capacity.
    reusable_step_vecs: Vec<Vec<CallTraceStep>>,
    /// The precompiles the host warms, read on the first call that records precompile calls.
    ///
    /// Addresses a provider only dispatches to on demand, such as Tempo's token precompiles,
    /// trace like contracts, as with revm-inspectors' warm precompile set.
    precompiles: Option<PrewarmSet>,
}

impl Default for TracingInspector {
    fn default() -> Self {
        Self::new(TracingInspectorConfig::default())
    }
}

impl TracingInspector {
    /// Returns a new instance for the given config.
    pub fn new(config: TracingInspectorConfig) -> Self {
        Self::with_arena(config, false, CallTraceArena::default())
    }

    fn for_rpc_root(config: TracingInspectorConfig) -> Self {
        let traces = CallTraceArena { arena: alloc::vec![CallTraceNode::default()] };
        Self::with_arena(config, true, traces)
    }

    fn with_arena(config: TracingInspectorConfig, rpc_only: bool, traces: CallTraceArena) -> Self {
        Self {
            config,
            rpc_only,
            traces,
            budget: TraceBudget::default(),
            trace_stack: Vec::new(),
            handler_logs: false,
            log_stack: Vec::new(),
            first_log_index: 0,
            log_count: 0,
            step_stack: Vec::new(),
            recorded_steps: 0,
            struct_log_len: 0,
            spec_id: None,
            features: EvmFeatures::default(),
            reusable_step_vecs: Vec::new(),
            precompiles: None,
        }
    }

    /// Configures the byte budget for recorded trace data.
    pub const fn with_limits(mut self, limits: TraceLimits) -> Self {
        self.budget.limits = limits;
        self
    }

    /// Sets the byte budget for recorded trace data, see [`Self::with_limits`].
    pub const fn set_limits(&mut self, limits: TraceLimits) {
        self.budget.limits = limits;
    }

    /// Returns the number of bytes counted against the budget, see
    /// [`TraceLimits::max_recorded_bytes`].
    pub const fn recorded_bytes(&self) -> usize {
        self.budget.recorded
    }

    /// Returns whether recording omitted a step or a byte buffer after reaching the budget.
    pub const fn limit_exceeded(&self) -> bool {
        self.budget.exceeded()
    }

    /// Resets the inspector to its initial state of [Self::new].
    /// This makes the inspector ready to be used again.
    ///
    /// Note that this method has no effect on the allocated capacity of the vector.
    #[inline]
    pub fn fuse(&mut self) {
        let Self {
            traces,
            trace_stack,
            handler_logs,
            log_stack,
            first_log_index,
            log_count,
            step_stack,
            recorded_steps,
            struct_log_len,
            spec_id,
            features,
            precompiles,
            // kept
            rpc_only: _,
            config,
            budget,
            reusable_step_vecs,
        } = self;

        // if we record steps we can reuse the individual calltracestep vecs
        if config.record_steps {
            // Pop buffers in call order next time, so the root gets its own capacity back.
            for node in traces.nodes_mut().iter_mut().rev() {
                // move out and store the reusable steps vec
                let mut steps = mem::take(&mut node.trace.steps);
                // ensure steps are cleared
                steps.clear();
                reusable_step_vecs.push(steps);
            }
        }

        traces.clear();
        trace_stack.clear();
        *handler_logs = false;
        log_stack.clear();
        *first_log_index = 0;
        *log_count = 0;
        step_stack.clear();
        *recorded_steps = 0;
        *struct_log_len = 0;
        spec_id.take();
        *features = EvmFeatures::empty();
        precompiles.take();
        budget.recorded = 0;
        budget.exceeded = false;
    }

    /// Resets the inspector to it's initial state of [Self::new].
    #[inline]
    pub fn fused(mut self) -> Self {
        self.fuse();
        self
    }

    /// Returns the config of the inspector.
    pub const fn config(&self) -> &TracingInspectorConfig {
        &self.config
    }

    /// Returns a mutable reference to the config of the inspector.
    pub const fn config_mut(&mut self) -> &mut TracingInspectorConfig {
        self.rpc_only = false;
        &mut self.config
    }

    /// Updates the config of the inspector.
    pub fn update_config(
        &mut self,
        f: impl FnOnce(TracingInspectorConfig) -> TracingInspectorConfig,
    ) {
        self.rpc_only = false;
        self.config = f(self.config);
    }

    /// Gets a reference to the recorded call traces.
    pub const fn traces(&self) -> &CallTraceArena {
        &self.traces
    }

    /// Gets a mutable reference to the recorded call traces.
    pub const fn traces_mut(&mut self) -> &mut CallTraceArena {
        &mut self.traces
    }

    /// Consumes the inspector and returns the recorded call traces.
    pub fn into_traces(self) -> CallTraceArena {
        self.traces
    }

    /// Manually set the gas used of the root trace.
    ///
    /// This is useful if the root trace's gasUsed should mirror the actual gas used by the
    /// transaction.
    ///
    /// This allows setting it manually by consuming the execution result's gas for example.
    #[inline]
    pub fn set_transaction_gas_used(&mut self, gas_used: u64) {
        if let Some(node) = self.traces.arena.first_mut() {
            node.trace.gas_used = gas_used;
            node.trace.state_gas_spilled = 0;
        }
    }

    /// Manually set the gas limit of the debug root trace.
    ///
    /// This is useful if the debug root trace's gasUsed should mirror the actual gas used by the
    /// transaction.
    ///
    /// This allows setting it manually by consuming the execution result's gas for example.
    #[inline]
    pub fn set_transaction_gas_limit(&mut self, gas_limit: u64) {
        if let Some(node) = self.traces.arena.first_mut() {
            node.trace.gas_limit = gas_limit;
        }
    }

    /// Sets the index the next recorded log receives.
    ///
    /// Log indices count all logs that took effect in the block, so this should be the number of
    /// logs emitted by the preceding transactions when tracing a transaction inside a block.
    /// [`Self::fuse`] clears it, so set it again before each transaction.
    #[inline]
    pub const fn set_next_log_index(&mut self, index: usize) {
        self.first_log_index = index;
        self.log_count = index;
    }

    /// Convenience function for [ParityTraceBuilder::set_transaction_gas_used] that consumes the
    /// type.
    #[inline]
    pub fn with_transaction_gas_used(mut self, gas_used: u64) -> Self {
        self.set_transaction_gas_used(gas_used);
        self
    }

    /// Work with [TracingInspector::set_transaction_gas_limit] function
    #[inline]
    pub fn with_transaction_gas_limit(mut self, gas_limit: u64) -> Self {
        self.set_transaction_gas_limit(gas_limit);
        self
    }

    /// Manually set the caller address of the root trace.
    ///
    /// This is useful for custom transaction types (e.g. account abstraction batches) where the
    /// EVM's call entry point may not reflect the actual transaction sender.
    #[inline]
    pub fn set_transaction_caller(&mut self, caller: Address) {
        if let Some(node) = self.traces.arena.first_mut() {
            node.trace.caller = caller;
        }
    }

    /// Consumes the Inspector and returns a [ParityTraceBuilder] that leaves out calls to
    /// precompiles without value, see [PrecompileExclusion::ZeroValue].
    #[inline]
    pub fn into_parity_builder(self) -> ParityTraceBuilder {
        ParityTraceBuilder::new(self.traces.arena, PrecompileExclusion::ZeroValue)
    }

    /// Consumes the Inspector and returns a [ParityTraceBuilder] for geth's flatCallTracer.
    ///
    /// Unlike [Self::into_parity_builder], this keeps or leaves out calls to precompiles as the
    /// tracer's `includePrecompiles` option says.
    ///
    /// The builder always emits Parity error names. Geth's `convertParityErrors` option is applied
    /// by the flat tracer of [`DebugInspector`] and [`MuxInspector`], which return geth's native
    /// error text by default.
    #[inline]
    pub fn into_flat_call_builder(self, config: &FlatCallConfig) -> ParityTraceBuilder {
        ParityTraceBuilder::new(self.traces.arena, PrecompileExclusion::for_flat_call(config))
    }

    /// Consumes the Inspector and returns a [GethTraceBuilder].
    #[inline]
    pub fn into_geth_builder(self) -> GethTraceBuilder<'static> {
        GethTraceBuilder::new(self.traces.arena).with_features(self.features)
    }

    /// Returns the  [GethTraceBuilder] for the recorded traces without consuming the type.
    ///
    /// This can be useful for multiple transaction tracing (block) where this inspector can be
    /// reused for each transaction but caller must ensure that the traces are cleared before
    /// starting a new transaction: [`Self::fuse`]
    #[inline]
    pub fn geth_builder(&self) -> GethTraceBuilder<'_> {
        GethTraceBuilder::new_borrowed(self.traces.nodes()).with_features(self.features)
    }

    fn next_log_index<T: EvmTypes>(&mut self, host: &evm2::Evm<'_, T>) -> usize {
        // A regular depth-zero transaction already accounts for reverts in its call hooks.
        // Consult the transaction journal for handlers that run outside that call tree.
        if !self.handler_logs && self.trace_stack.first().is_none_or(|entry| entry.trace_idx != 0) {
            self.handler_logs = true;
            // Earlier logs followed their call outcomes, and a handler rollback can still
            // discard the ones below the log count.
            let end = self.log_count as u64;
            let nodes = self.traces.nodes();
            for (trace_idx, node) in nodes.iter().enumerate() {
                for (log_idx, log) in node.logs.iter().enumerate() {
                    if log.index < end {
                        self.log_stack.push((trace_idx, log_idx));
                    }
                }
            }
            self.log_stack
                .sort_by_key(|&(trace_idx, log_idx)| nodes[trace_idx].logs[log_idx].index);
        }
        if self.handler_logs {
            self.sync_transaction_logs(host.state().observed_log_count());
        }
        let index = self.log_count;
        self.log_count += 1;
        index
    }

    /// A handler can roll back a checkpoint spanning several calls. Retain the attempted logs
    /// in the raw trace while hiding the discarded suffix from the call tracer.
    fn sync_transaction_logs(&mut self, count: usize) {
        let next = self.first_log_index + count;
        while let Some(&(trace_idx, log_idx)) = self.log_stack.last()
            && let log = &mut self.traces.arena[trace_idx].logs[log_idx]
            && log.index >= next as u64
        {
            log.kind = CallLogKind::Reverted;
            self.log_stack.pop();
        }
        self.log_count = next;
    }

    /// Returns the last trace [CallTrace] index from the stack.
    ///
    /// This will be the currently active call trace.
    ///
    /// # Panics
    ///
    /// If no [CallTrace] was pushed
    #[track_caller]
    #[inline]
    fn last_trace_idx(&self) -> usize {
        self.trace_stack.last().expect("can't start step without starting a trace first").trace_idx
    }

    /// Returns a mutable reference to the last trace [CallTrace] from the stack.
    #[track_caller]
    fn last_trace(&mut self) -> &mut CallTraceNode {
        let idx = self.last_trace_idx();
        &mut self.traces.arena[idx]
    }

    /// Removes the active call and its log-count checkpoint from the stack.
    ///
    /// # Panics
    ///
    /// If no [CallTrace] was pushed
    #[track_caller]
    #[inline]
    fn pop_trace(&mut self) -> TraceStackEntry {
        self.trace_stack.pop().expect("more traces were filled than started")
    }

    /// Starts tracking a new trace.
    ///
    /// Invoked on [Inspector::call].
    #[allow(clippy::too_many_arguments)]
    fn start_trace_on_call(
        &mut self,
        depth: u16,
        address: Address,
        input_data: Bytes,
        value: U256,
        kind: CallKind,
        caller: Address,
        gas_limit: u64,
        state_gas_reservoir: Option<u64>,
        maybe_precompile: Option<bool>,
    ) {
        // find an empty steps vec or create a new one
        let steps = self.reusable_step_vecs.pop().unwrap_or_default();

        // the currently active call is the parent of the new call
        let parent = self.trace_stack.last().map(|entry| entry.trace_idx);
        // Matches `CallTraceNode::steps_with_children`, which only enters the call that directly
        // follows a recorded call step. Without a parent, `CallTraceArena::push_trace` makes the
        // call the new root at depth zero and attaches it to the current root otherwise. The struct
        // logs include every call of an implicit root.
        let follows_call_step = |node: &CallTraceNode| {
            matches!(node.ordering.last(), Some(TraceMemberOrder::Step(_)))
                && node.trace.steps.last().is_some_and(|step| step.is_call_like_op())
        };
        let nodes = &self.traces.arena;
        let in_struct_logs = match self.trace_stack.last() {
            Some(entry) => {
                entry.in_struct_logs && nodes.get(entry.trace_idx).is_some_and(follows_call_step)
            }
            None => {
                depth == 0
                    || nodes
                        .first()
                        .is_some_and(|root| root.is_implicit_root() || follows_call_step(root))
            }
        };

        let trace_idx = self.traces.push_trace(
            parent,
            CallTrace {
                depth,
                address,
                kind,
                data: input_data,
                value,
                status: None,
                caller,
                maybe_precompile,
                gas_limit,
                state_gas_reservoir,
                steps,
                ..Default::default()
            },
        );
        // Only a new depth-zero root takes index zero, and it replaces the recorded logs.
        if trace_idx == 0 {
            self.log_stack.clear();
            self.struct_log_len = 0;
        }
        self.trace_stack.push(TraceStackEntry {
            trace_idx,
            log_count: self.log_count,
            in_struct_logs,
        });
    }

    /// Fills the current trace with the outcome of a call.
    ///
    /// Invoked on [Inspector::call_end].
    ///
    /// # Panics
    ///
    /// This expects an existing trace [Self::start_trace_on_call]
    fn fill_trace_on_call_end<E>(&mut self, destination: Address, result: &MessageResultExt<E>) {
        let TraceStackEntry { trace_idx, log_count, .. } = self.pop_trace();
        let node = &mut self.traces.arena[trace_idx];
        let trace = &mut node.trace;

        trace.gas_used = result.gas.spent();
        // The executor settles the gas before this hook, so a failed frame has none left.
        trace.state_gas_used = result.gas.state_gas_spent();
        trace.state_gas_spilled = result.gas.state_gas_spilled();
        trace.gas_refund_counter = result.gas.refunded().max(0) as u64;

        trace.status = Some(result.stop);
        trace.success = result.is_success();
        trace.output = result.output.clone();
        if !trace.success {
            self.log_count = log_count;
        }

        // The result is the frame's outcome as the parent sees it; another inspector may have
        // overridden it, so it wins over the address recorded when the create started.
        if let Some(address) = result.created_address {
            trace.address = address;
        }
        // The exit hook sees the destination after every inspector's entry hook has run.
        if node.execution_address() != destination {
            node.execution_address_override = Some(destination);
        }
    }

    /// Whether the byte budget and step limit allow recording another step.
    fn within_step_limits(&self) -> bool {
        !self.budget.exceeded()
            && self.config.step_limit.is_none_or(|limit| self.recorded_steps < limit.get())
    }

    /// Starts tracking a step
    ///
    /// Invoked on [Inspector::step]
    ///
    /// # Panics
    ///
    /// This expects an existing [CallTrace], in other words, this panics if not within the context
    /// of a call.
    #[cold]
    fn start_step<T: EvmTypes>(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        // We always want an OpCode, even it is unknown because it could be an additional opcode
        // that not a known constant.
        let op = OpCode::new_or_unknown(interp.opcode());

        let trace_idx = self.last_trace_idx();

        // The step record is charged before any of its byte buffers, so the budget bounds the
        // number of steps even when they copy no memory, as with a parity `vmTrace` of a tight
        // loop.
        let within_limits = self.within_step_limits() && self.config.should_record_opcode(op);
        // The step limit spans roots, so it also counts the steps no struct log needs.
        self.recorded_steps += u64::from(within_limits);
        // Under a struct log limit, only the steps the struct logs can still show are needed.
        let in_struct_logs = self.config.struct_log_limit.is_none_or(|limit| {
            self.struct_log_len <= limit.get()
                && self.trace_stack.last().is_some_and(|entry| entry.in_struct_logs)
        });
        let record = within_limits
            && in_struct_logs
            && self.budget.reserve(self.step_record_size(op, interp));
        if !record {
            // Push a sentinel so that the upcoming `step_end` stays paired with this step.
            self.step_stack.push(PendingStep::new(trace_idx, usize::MAX, 0, 0));
            return;
        }

        let node = &mut self.traces.arena[trace_idx];

        // Reuse the memory from the previous step if:
        // - there is not opcode filter -- in this case we cannot rely on the order of steps
        // - it exists and has not modified memory
        let memory = self
            .config
            .record_memory_snapshots
            .then(|| {
                if self.config.record_opcodes_filter.is_none()
                    && let Some(prev) = node.trace.steps.last()
                    && !prev.op.modifies_memory()
                    && let Some(memory) = &prev.memory
                {
                    return Some(memory.clone());
                }
                let bytes = interp.memory().slice(0, interp.memory().len());
                self.budget.reserve(bytes.len()).then(|| RecordedMemory::new(bytes))
            })
            .flatten();

        let stack = if self.config.record_stack_snapshots.is_all()
            || self.config.record_stack_snapshots.is_full()
        {
            Some(interp.stack().as_slice().into())
        } else if self.config.record_stack_snapshots.is_top() {
            let stack = interp.stack();
            let top = stack.as_slice().last().map(core::slice::from_ref).unwrap_or_default();
            Some(top.into())
        } else {
            None
        };
        if self.config.struct_log_limit.is_some() {
            let stack_len = stack.as_deref().map_or(0, struct_log_stack_len);
            let memory_len = memory
                .as_ref()
                .filter(|memory| !memory.is_empty())
                .map_or(0, |memory| struct_log_memory_len(memory.as_bytes()));
            let len = MIN_STRUCT_LOG_JSON_LEN + (stack_len + memory_len) as u64;
            self.struct_log_len = self.struct_log_len.saturating_add(len);
        }
        let returndata = if self.config.record_returndata_snapshots {
            interp.return_data().clone()
        } else {
            Bytes::new()
        };

        let refunded = step_refund_counter(interp);

        let mut immediate_bytes = None;
        if self.config.record_immediate_bytes {
            let size = usize::from(immediate_size(op.get()));
            if size != 0 {
                let pc = interp.pc() + 1;
                let bytes = interp.original_bytecode_slice().get(pc..pc + size).unwrap_or_default();
                if self.budget.reserve(bytes.len()) {
                    immediate_bytes = Some(Bytes::copy_from_slice(bytes));
                }
            }
        }

        // A step that halts on the budget never runs, so it records no access.
        let storage_change = if self.config.record_state_diff && !self.budget.halts() {
            storage_change(interp, op.get()).map(Box::new)
        } else {
            None
        };

        let step_idx = node.trace.steps.len();
        node.trace.steps.push(CallTraceStep {
            // A larger `pc` needs more than 4 GiB of bytecode.
            pc: u32::try_from(interp.pc()).unwrap_or(u32::MAX),
            op,
            op_naming: OpNaming::new(interp, op),
            stack,
            memory,
            gas_remaining: interp.gas().remaining(),
            gas_refund_counter: refunded,
            // The state gas cost is populated in `step_end`, and the decoded data never is in
            // `TracingInspector`.
            extra: CallTraceStepExtra { returndata, immediate_bytes, ..Default::default() }.boxed(),

            // These fields will be populated in `step_end`.
            push_stack: None,
            gas_cost: 0,
            state_gas_reservoir: interp
                .version()
                .feature(EvmFeatures::EIP8037)
                .then_some(interp.gas().reservoir()),
            storage_change,
            status: None,
        });

        node.ordering.push(TraceMemberOrder::Step(step_idx));
        self.step_stack.push(PendingStep::new(
            trace_idx,
            step_idx,
            interp.gas().remaining_excluding_state_spill(),
            interp.gas().state_gas_spent(),
        ));

        if self.config.record_step_deltas {
            let write_range = memory_write_range(op.get(), interp.stack().as_slice());
            let store = (!self.budget.halts())
                .then(|| storage_write(op.get(), interp.stack().as_slice()))
                .flatten();
            if write_range.is_some()
                || store.is_some()
                || node.trace.steps[step_idx].is_call_like_op()
            {
                node.trace.step_deltas.push(StepDelta {
                    step: step_idx,
                    store,
                    write_range,
                    ..Default::default()
                });
            }
        }
    }

    /// Returns the bytes a recorded step retains outside of its byte buffers: the step itself, its
    /// ordering entry, its possible extra data and step delta, and its stack snapshots.
    fn step_record_size<T: EvmTypes>(&self, op: OpCode, interp: &Interpreter<'_, '_, T>) -> usize {
        let stack_len = interp.stack().len();
        let snapshots = self.config.record_stack_snapshots;
        let stack_words = if snapshots.is_all() || snapshots.is_full() {
            stack_len
        } else if snapshots.is_top() {
            stack_len.min(1)
        } else {
            0
        };
        let push_words = if (snapshots.is_all() || snapshots.is_pushes()) && op.is_valid() {
            usize::from(op.outputs())
        } else {
            0
        };
        // The state gas cost is only known in `step_end`, so every EIP-8037 step may need it, and
        // so may a creation, for the gas it forwards.
        let has_extra = (self.config.record_returndata_snapshots
            && !interp.return_data().is_empty())
            || (self.config.record_immediate_bytes && immediate_size(op.get()) != 0)
            || interp.version().feature(EvmFeatures::EIP8037)
            || matches!(op.get(), op::CREATE | op::CREATE2);
        let extra = if has_extra { size_of::<CallTraceStepExtra>() } else { 0 };
        let delta = if self.config.record_step_deltas { size_of::<StepDelta>() } else { 0 };
        size_of::<CallTraceStep>()
            + size_of::<TraceMemberOrder>()
            + extra
            + delta
            + (stack_words + push_words) * size_of::<U256>()
    }

    /// Records the gas and state gas a call or create step has charged, when its message starts.
    ///
    /// Invoked on [Inspector::call] and [Inspector::create], where the parent has charged the step,
    /// including the gas forwarded to the child, and the child has not returned any gas yet. A
    /// call step costs the forwarded gas too, a create step does not, so `forwarded` is the gas to
    /// give back.
    fn finish_step_charge<T: EvmTypes>(&mut self, interp: &Interpreter<'_, '_, T>, forwarded: u64) {
        // The step's own message is the first one it starts; a precompile may start more.
        if let Some(pending) = self.step_stack.last_mut()
            && pending.after_charge.is_none()
        {
            let gas = interp.gas();
            pending.after_charge = Some(ChargedGas {
                gas: gas.remaining_excluding_state_spill().saturating_add(forwarded),
                state_gas_spent: gas.state_gas_spent(),
            });
            // A create step's cost leaves out the gas it forwards, which Parity counts.
            if forwarded != 0
                && let Some(step) =
                    self.traces.arena[pending.trace_idx].trace.steps.get_mut(pending.step_idx)
            {
                step.extra.get_or_insert_default().gas_cost_with_forwarded = NonZeroU64::new(
                    pending.gas_before.saturating_sub(gas.remaining_excluding_state_spill()),
                );
            }
        }
    }

    /// Fills the current trace with the output of a step.
    ///
    /// Invoked on [Inspector::step_end].
    #[cold]
    fn fill_step_on_step_end<T: EvmTypes>(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        let Some(PendingStep { trace_idx, step_idx, gas_before, state_gas_spent, after_charge }) =
            self.step_stack.pop()
        else {
            return;
        };
        let node = &mut self.traces.arena[trace_idx];
        // The step is not present if it was filtered out or the capture limit was reached.
        let Some(step) = node.trace.steps.get_mut(step_idx) else {
            return;
        };

        // See comments in `start_step`.
        debug_assert!(
            step.push_stack.is_none()
                && step.gas_cost == 0
                && step.status.is_none()
                && step.decoded().is_none(),
            "step in step_end is already filled: {trace_idx} -> {step:#?}",
        );

        if self.config.record_stack_snapshots.is_all()
            || self.config.record_stack_snapshots.is_pushes()
        {
            // A failed step pushed nothing.
            let outputs = if step.op.is_valid() && interp.result().is_ok() {
                step.op.outputs() as usize
            } else {
                0
            };
            let stack = interp.stack();
            step.push_stack = Some(
                stack
                    .as_slice()
                    .get(stack.len().saturating_sub(outputs)..)
                    .unwrap_or_default()
                    .into(),
            );
        }

        // A call or create step is charged once its message starts, which includes the gas
        // forwarded by a call and excludes it for a create. Any other step is charged when it
        // ends. State gas that spills into the remaining gas is not part of the cost.
        let result = interp.result();
        step.gas_cost = match after_charge {
            Some(after) if result != Err(InstrStop::ReentrancySentryOOG) => {
                gas_before.saturating_sub(after.gas)
            }
            _ => step_cost(
                result,
                step.gas_remaining,
                gas_before.saturating_sub(interp.gas().remaining_excluding_state_spill()),
            ),
        };
        // The state gas cost of a call or create step leaves out the state gas of its child and
        // the refill of its own charge when the child fails, like geth and
        // ethereum/execution-apis#852.
        let state_gas_after = after_charge
            .map_or_else(|| interp.gas().state_gas_spent(), |after| after.state_gas_spent);
        let state_gas_delta = state_gas_after.saturating_sub(state_gas_spent);
        if step.state_gas_reservoir.is_some() && state_gas_delta != 0 {
            step.extra.get_or_insert_default().state_gas_cost = Some(state_gas_delta);
        }

        // set the status
        step.status = interp.result().err();

        if step.status.is_some_and(|status| status.is_halt()) {
            return;
        }
        // The gas a child returns, gas credits and state gas drawn from the remaining gas cannot be
        // recovered from the step cost, so record the balance after the step even without memory
        // and storage deltas.
        let remaining = interp.gas().remaining();
        let gas_remaining_after = (step.is_call_like_op()
            || remaining != step.gas_remaining.saturating_sub(step.gas_cost))
        .then_some(remaining);
        // Likewise, the reservoir after the step is only recorded when the step changed it.
        let state_gas_reservoir_after = step
            .state_gas_reservoir
            .map(|_| interp.gas().reservoir())
            .filter(|after| step.state_gas_reservoir != Some(*after));
        if (gas_remaining_after.is_some() || state_gas_reservoir_after.is_some())
            && node.trace.step_deltas.last().is_none_or(|delta| delta.step != step_idx)
        {
            node.trace.step_deltas.push(StepDelta { step: step_idx, ..Default::default() });
        }
        if let Some(delta) =
            node.trace.step_deltas.last_mut().filter(|delta| delta.step == step_idx)
        {
            delta.gas_remaining_after = gas_remaining_after;
            delta.state_gas_reservoir_after = state_gas_reservoir_after;
            // Call results and returned memory are already available in evm2's `step_end`.
            if self.config.record_step_deltas {
                if step.is_call_like_op()
                    && let Some(range) = &mut delta.write_range
                {
                    range.end = range.start + range.len().min(interp.return_data().len());
                }
                delta.record_memory_write(
                    interp.memory().slice(0, interp.memory().len()),
                    &mut self.budget,
                );
            }
        }
    }
}

impl<T: EvmTypes> Inspector<T> for TracingInspector {
    #[inline]
    fn initialize_interp(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        if self.spec_id.is_none() {
            self.spec_id = Some(interp.spec());
        }
        self.features = interp.version().features;
        if self.config.record_bytecode {
            self.last_trace().trace.bytecode = Some(interp.original_bytecode());
        }
    }

    #[inline]
    fn inspector_config(&self) -> InspectorConfig {
        // A hook that exceeds a halting byte budget halts the execution itself, so the budget needs
        // no step hooks before that. Afterwards they halt a frame that runs on because a custom
        // instruction ignored the error.
        let steps = if self.budget.halts() {
            OpcodeSet::ALL
        } else if self.config.record_steps && self.within_step_limits() {
            self.config.record_opcodes_filter.unwrap_or(OpcodeSet::ALL)
        } else {
            OpcodeSet::EMPTY
        };
        InspectorConfig::new().with_steps(steps)
    }

    #[inline]
    fn step(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        if self.config.record_steps {
            self.start_step(interp);
            if self.budget.halts() {
                // The opcode never runs, so no `step_end` takes its pending step.
                self.step_stack.pop();
            }
        }
        self.budget.halt(interp, true);
    }

    #[inline]
    fn step_end(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        if self.config.record_steps {
            self.fill_step_on_step_end(interp);
        }
        self.budget.halt(interp, true);
    }

    fn log(&mut self, log: &Log, host: &mut T::Host<'_>) {
        if !self.config.record_logs {
            return;
        }
        let index = self.next_log_index(host);
        let (trace_idx, kind) = if let Some(entry) = self.trace_stack.last() {
            (entry.trace_idx, CallLogKind::Call)
        } else {
            (0, CallLogKind::Transaction)
        };
        let trace = &mut self.traces.arena[trace_idx];
        let mut log = CallLog::from(log.clone())
            .with_position(trace.children.len() as u64)
            .with_index(index as u64);
        log.kind = kind;
        if self.handler_logs {
            self.log_stack.push((trace_idx, trace.logs.len()));
        }
        trace.ordering.push(TraceMemberOrder::Log(trace.logs.len()));
        trace.logs.push(log);
    }

    fn logs_end(&mut self, count: usize) {
        if self.handler_logs {
            self.sync_transaction_logs(count);
        }
    }

    fn call(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        if self.spec_id.is_none() {
            self.spec_id = Some(interp.spec());
        }
        self.features = interp.version().features;
        self.finish_step_charge(interp, 0);

        // determine correct `from` and `to` based on the call scheme
        let (from, to) = match message.kind {
            MessageKind::DelegateCall | MessageKind::CallCode => {
                (message.destination, message.call_target)
            }
            _ => (message.caller, message.destination),
        };

        // Builders decide whether to leave out calls to precompiles, so record which calls are.
        let maybe_precompile = self.config.record_precompile_calls.then(|| {
            self.precompiles
                .get_or_insert_with(|| {
                    let mut precompiles = PrewarmSet::new();
                    interp.host().precompiles().warm_addresses(&mut precompiles);
                    precompiles
                })
                .is_warm(&to)
        });

        let input = if self.config.record_inputs
            && (self.trace_stack.is_empty() || self.budget.reserve(message.input.len()))
        {
            message.input.to_bytes(interp.memory())
        } else {
            Bytes::new()
        };
        self.start_trace_on_call(
            message.depth,
            to,
            input,
            message.value,
            message.kind.into(),
            from,
            message.gas_limit,
            self.features.contains(EvmFeatures::EIP8037).then_some(message.reservoir),
            maybe_precompile,
        );

        self.budget.halt(interp, false);

        None
    }

    fn call_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        if self.budget.halts() {
            // The message ignored the error and ended without another step.
            return self.budget.halt(interp, false);
        }
        self.fill_trace_on_call_end(message.destination, result);
    }

    fn create(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        if self.spec_id.is_none() {
            self.spec_id = Some(interp.spec());
        }
        self.features = interp.version().features;
        self.finish_step_charge(interp, message.gas_limit);

        let input = if self.config.record_inputs
            && (self.trace_stack.is_empty() || self.budget.reserve(message.input.len()))
        {
            message.input.to_bytes(interp.memory())
        } else {
            Bytes::new()
        };
        self.start_trace_on_call(
            message.depth,
            message.destination,
            input,
            message.value,
            message.kind.into(),
            message.caller,
            message.gas_limit,
            self.features.contains(EvmFeatures::EIP8037).then_some(message.reservoir),
            Some(false),
        );
        self.budget.halt(interp, false);
        None
    }

    fn create_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        if self.budget.halts() {
            return self.budget.halt(interp, false);
        }
        self.fill_trace_on_call_end(message.destination, result);
    }

    fn selfdestruct(
        &mut self,
        contract: &Address,
        target: &Address,
        value: &U256,
        _host: &mut T::Host<'_>,
    ) {
        if self.trace_stack.is_empty() {
            return;
        }
        self.last_trace().trace.selfdestruct = Some(Box::new(SelfdestructTrace {
            address: Some(*contract),
            refund_target: Some(*target),
            transferred_value: Some(*value),
        }));
    }
}

/// Contains some contextual infos for a transaction execution that is made available to the JS
/// object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransactionContext {
    /// Hash of the block the tx is contained within.
    ///
    /// `None` if this is a call.
    pub block_hash: Option<B256>,
    /// Index of the transaction within a block.
    ///
    /// `None` if this is a call.
    pub tx_index: Option<usize>,
    /// Hash of the transaction being traced.
    ///
    /// `None` if this is a call.
    pub tx_hash: Option<B256>,
}

impl TransactionContext {
    /// Sets the block hash.
    pub const fn with_block_hash(mut self, block_hash: B256) -> Self {
        self.block_hash = Some(block_hash);
        self
    }

    /// Sets the index of the transaction within a block.
    pub const fn with_tx_index(mut self, tx_index: usize) -> Self {
        self.tx_index = Some(tx_index);
        self
    }

    /// Sets the hash of the transaction.
    pub const fn with_tx_hash(mut self, tx_hash: B256) -> Self {
        self.tx_hash = Some(tx_hash);
        self
    }
}

impl From<alloy_rpc_types_eth::TransactionInfo> for TransactionContext {
    fn from(tx_info: alloy_rpc_types_eth::TransactionInfo) -> Self {
        Self {
            block_hash: tx_info.block_hash,
            tx_index: tx_info.index.map(|idx| idx as usize),
            tx_hash: tx_info.hash,
        }
    }
}

/// The transaction-wide refund visible at the start of an opcode.
fn step_refund_counter<T: EvmTypes>(interp: &mut Interpreter<'_, '_, T>) -> u64 {
    let frame_refunded = interp.gas().refunded();
    interp.host().tx_refunded(frame_refunded).max(0) as u64
}

/// Returns the storage access an SLOAD or SSTORE is about to make, read before the opcode runs.
fn storage_change<T: EvmTypes>(
    interp: &mut Interpreter<'_, '_, T>,
    op: u8,
) -> Option<StorageChange> {
    let (key, value, reason) = match (op, interp.stack().as_slice()) {
        (op::SLOAD, [.., key]) => (*key, None, StorageChangeReason::SLOAD),
        (op::SSTORE, [.., value, key]) => (*key, Some(*value), StorageChangeReason::SSTORE),
        _ => return None,
    };
    let address = interp.message().destination;
    // A database error leaves the record empty: an opcode that reads the slot fails on it too.
    let current = interp.host().state_mut().storage_slot_untracked(&address, &key).ok()?;
    Some(match value {
        Some(value) => StorageChange { key, value, had_value: Some(current), reason },
        None => StorageChange { key, value: current, had_value: None, reason },
    })
}

/// Returns the memory range whose contents after execution the opcode reports, derived from its
/// inputs on the stack.
///
/// This is the range the opcode writes, or for `MLOAD` the word it reads, as in Parity's `vmTrace`.
fn memory_write_range(op: u8, stack: &[U256]) -> Option<Range<usize>> {
    let back = |index: usize| {
        stack.get(stack.len().checked_sub(index + 1)?).and_then(|v| usize::try_from(*v).ok())
    };
    let (offset, size) = match op {
        op::MLOAD | op::MSTORE => (back(0)?, 32),
        op::MSTORE8 => (back(0)?, 1),
        op::CALLDATACOPY | op::CODECOPY | op::RETURNDATACOPY | op::MCOPY => (back(0)?, back(2)?),
        op::EXTCODECOPY => (back(1)?, back(3)?),
        op::CALL | op::CALLCODE => (back(5)?, back(6)?),
        op::DELEGATECALL | op::STATICCALL => (back(4)?, back(5)?),
        _ => return None,
    };
    (size != 0).then_some(offset..offset.checked_add(size)?)
}

/// Returns the storage write of an `SSTORE`, derived from its inputs on the stack.
///
/// This is independent of the journal, which has no entry for a warm write of the unchanged value.
const fn storage_write(op: u8, stack: &[U256]) -> Option<StorageDelta> {
    match (op, stack) {
        (op::SSTORE, [.., val, key]) => Some(StorageDelta { key: *key, val: *val }),
        _ => None,
    }
}

/// An active call and the log count to restore if it reverts.
#[derive(Clone, Debug)]
struct TraceStackEntry {
    trace_idx: usize,
    log_count: usize,
    /// Whether the geth struct logs include the steps of this call.
    in_struct_logs: bool,
}

impl TraceStackEntry {
    /// Checkpoint for a hidden descendant with no entry in the arena.
    const HIDDEN: usize = usize::MAX;
}

/// A step waiting for `step_end`.
#[derive(Clone, Copy, Debug)]
struct PendingStep {
    trace_idx: usize,
    step_idx: usize,
    /// The remaining gas plus spilled state gas when the step started.
    gas_before: u64,
    /// The state gas spent when the step started.
    state_gas_spent: i64,
    /// The same measures once a call or create step charged everything it charges before its
    /// message starts.
    after_charge: Option<ChargedGas>,
}

impl PendingStep {
    const fn new(trace_idx: usize, step_idx: usize, gas_before: u64, state_gas_spent: i64) -> Self {
        Self { trace_idx, step_idx, gas_before, state_gas_spent, after_charge: None }
    }
}

/// The gas measures of a [`PendingStep`] once a call or create step charged everything it
/// charges before its message starts.
#[derive(Clone, Copy, Debug)]
struct ChargedGas {
    /// The remaining gas plus spilled state gas, with the gas forwarded to a call given back.
    gas: u64,
    /// The state gas spent.
    state_gas_spent: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm2::{BaseEvmTypes, Evm, Precompiles, ethereum::ethereum_tx_registry, evm::InMemoryDB};

    #[test]
    fn selfdestruct_without_active_frame() {
        let mut inspector = TracingInspector::new(TracingInspectorConfig::none().record_logs());
        let mut host = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            Default::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            InMemoryDB::default(),
            Precompiles::base(SpecId::CANCUN),
        );

        let traces = inspector.traces.clone();

        Inspector::<BaseEvmTypes>::selfdestruct(
            &mut inspector,
            &Address::ZERO,
            &Address::ZERO,
            &U256::ZERO,
            &mut host,
        );

        assert_eq!(inspector.traces, traces);
    }

    #[test]
    fn regular_call_respects_next_log_index() {
        let mut inspector = TracingInspector::new(TracingInspectorConfig::none().record_logs());
        let mut host = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            Default::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            InMemoryDB::default(),
            Precompiles::base(SpecId::CANCUN),
        );
        inspector.start_trace_on_call(
            0,
            Address::ZERO,
            Bytes::new(),
            U256::ZERO,
            CallKind::Call,
            Address::ZERO,
            0,
            None,
            None,
        );
        let event = Log::default();
        for index in [5, 0] {
            inspector.set_next_log_index(index);
            Inspector::<BaseEvmTypes>::log(&mut inspector, &event, &mut host);
            host.log(event.clone());
        }
        let logs = &inspector.traces.nodes()[0].logs;
        assert_eq!([logs[0].index, logs[1].index], [5, 0]);
    }
}
