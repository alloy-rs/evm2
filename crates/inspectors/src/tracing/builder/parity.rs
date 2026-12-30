use crate::tracing::{
    config::TraceStyle,
    types::{CallKind, CallTraceNode, CallTraceStep, StepDelta, TraceMemberOrder},
    utils::load_account_code,
};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use alloy_primitives::{
    Address, Bytes, U64,
    map::{HashMap, HashSet},
};
use alloy_rpc_types_eth::TransactionInfo;
use alloy_rpc_types_trace::{geth::FlatCallConfig, parity::*};
use core::mem;
use evm2::{
    AccountInfo, EvmTypesHost, TxResultExt, TxResultWithState,
    evm::{DbResult, DynDatabase, PendingState},
    interpreter::InstrStop,
};

/// A type for creating parity style traces
///
/// Note: Parity style traces ignore calls to precompiles without value, see
/// [`PrecompileExclusion::ZeroValue`].
#[derive(Clone, Debug)]
pub struct ParityTraceBuilder {
    /// Recorded trace nodes
    nodes: Vec<CallTraceNode>,
    /// Marks the calls to precompiles left out of the traces, and everything they called; their
    /// parents no longer list them as children. Empty when all calls are included.
    excluded: Vec<bool>,
}

impl ParityTraceBuilder {
    /// Returns a new instance of the builder that leaves out the calls to precompiles selected by
    /// `exclusion`.
    pub fn new(mut nodes: Vec<CallTraceNode>, exclusion: PrecompileExclusion) -> Self {
        let Some(first) = nodes.iter().position(|node| exclusion.excludes(node)) else {
            return Self { nodes, excluded: Vec::new() };
        };
        // Parents always precede their children in the arena.
        let mut excluded = Vec::with_capacity(nodes.len());
        excluded.resize(first, false);
        for node in &nodes[first..] {
            excluded.push(exclusion.excludes(node) || node.parent.is_some_and(|p| excluded[p]));
        }

        for node in &mut nodes {
            // Calls appear in `ordering` in the order of `children`.
            let mut kept = 0;
            node.ordering.retain_mut(|member| {
                let TraceMemberOrder::Call(position) = member else { return true };
                let keep = !excluded[node.children[*position]];
                if keep {
                    *position = kept;
                    kept += 1;
                }
                keep
            });
            node.children.retain(|&child| !excluded[child]);
        }

        Self { nodes, excluded }
    }

    /// Returns a list of all addresses that appeared as callers.
    pub fn callers(&self) -> HashSet<Address> {
        self.nodes.iter().map(|node| node.trace.caller).collect()
    }

    /// Manually set the gas used of the root trace.
    ///
    /// The root trace's gasUsed should mirror the actual gas used by the transaction.
    ///
    /// This allows setting it manually by consuming the execution result's gas for example. The
    /// root then reports `gas_used` as is, without leaving out state gas drawn from execution gas.
    #[inline]
    pub fn set_transaction_gas_used(&mut self, gas_used: u64) {
        if let Some(node) = self.nodes.first_mut() {
            node.trace.gas_used = gas_used;
            node.trace.state_gas_spilled = 0;
        }
    }

    /// Convenience function for [ParityTraceBuilder::set_transaction_gas_used] that consumes the
    /// type.
    #[inline]
    pub fn with_transaction_gas_used(mut self, gas_used: u64) -> Self {
        self.set_transaction_gas_used(gas_used);
        self
    }

    /// Returns an iterator over all recorded traces  for `trace_transaction`
    pub fn into_localized_transaction_traces_iter(
        self,
        info: TransactionInfo,
    ) -> impl Iterator<Item = LocalizedTransactionTrace> {
        self.into_transaction_traces_iter().map(move |trace| localize(trace, info))
    }

    /// Returns all recorded traces for `trace_transaction`
    pub fn into_localized_transaction_traces(
        self,
        info: TransactionInfo,
    ) -> Vec<LocalizedTransactionTrace> {
        collect_traces(self.into_localized_transaction_traces_iter(info))
    }

    /// Consumes the inspector and returns the trace results according to the configured trace
    /// types.
    ///
    /// Warning: If `trace_types` contains [TraceType::StateDiff] the returned [StateDiff] will not
    /// be filled. Use [ParityTraceBuilder::into_trace_results_with_state] or
    /// [populate_state_diff] to populate the balance and nonce changes for the [StateDiff]
    /// using the pending state and the database for bytecode.
    pub fn into_trace_results<E>(
        self,
        res: &TxResultExt<E>,
        trace_types: &HashSet<TraceType>,
    ) -> TraceResults {
        let output = res.output.clone();

        let (trace, vm_trace, state_diff) = self.into_trace_type_traces(trace_types);

        TraceResults { output, trace: trace.unwrap_or_default(), vm_trace, state_diff }
    }

    /// Consumes the inspector and returns the trace results according to the configured trace
    /// types.
    ///
    /// This also takes the pending state and a database (used for bytecode) to populate the
    /// [StateDiff].
    ///
    /// Note: this is considered a convenience method that takes the state changes after inspecting
    /// a transaction with the [TracingInspector](crate::tracing::TracingInspector).
    ///
    /// Use [Self::into_trace_results_with_state_parts] when the result and state are borrowed
    /// separately.
    pub fn into_trace_results_with_state<T: EvmTypesHost>(
        self,
        res: &TxResultWithState<T>,
        trace_types: &HashSet<TraceType>,
        db: &mut dyn DynDatabase,
    ) -> DbResult<TraceResults> {
        self.into_trace_results_with_state_parts(&res.result, &res.pending_state, trace_types, db)
    }

    /// Consumes the inspector and returns traces from a separately borrowed execution result and
    /// state, without cloning the state into a result container.
    ///
    /// Populates state diffs when requested by `trace_types`. VM bytecode comes from the recorded
    /// frames. The database is only used to load bytecode by hash.
    pub fn into_trace_results_with_state_parts<E>(
        self,
        result: &TxResultExt<E>,
        state: &PendingState,
        trace_types: &HashSet<TraceType>,
        db: &mut dyn DynDatabase,
    ) -> DbResult<TraceResults> {
        let mut trace_res = self.into_trace_results(result, trace_types);

        // check the state diff case
        if let Some(ref mut state_diff) = trace_res.state_diff {
            populate_state_diff(state_diff, db, state)?;
        }

        Ok(trace_res)
    }

    /// Returns the tracing types that are configured in the set.
    ///
    /// Warning: if [TraceType::StateDiff] is provided this does __not__ fill the state diff, since
    /// this requires access to the account diffs.
    ///
    /// See [Self::into_trace_results_with_state] and [populate_state_diff].
    pub fn into_trace_type_traces(
        self,
        trace_types: &HashSet<TraceType>,
    ) -> (Option<Vec<TransactionTrace>>, Option<VmTrace>, Option<StateDiff>) {
        if trace_types.is_empty() || self.nodes.is_empty() {
            return (None, None, None);
        }

        let with_diff = trace_types.contains(&TraceType::StateDiff);

        // early return for StateDiff-only case
        if trace_types.len() == 1 && with_diff {
            return (None, None, Some(StateDiff::default()));
        }

        let vm_trace = trace_types.contains(&TraceType::VmTrace).then(|| self.vm_trace());

        let traces =
            trace_types.contains(&TraceType::Trace).then(|| self.into_transaction_traces());

        let diff = with_diff.then(StateDiff::default);

        (traces, vm_trace, diff)
    }

    /// Returns an iterator over all recorded traces for `trace_transaction`.
    pub fn into_transaction_traces_iter(self) -> impl Iterator<Item = TransactionTrace> {
        let count = self.nodes.len() - self.excluded.iter().filter(|&&excluded| excluded).count();
        let mut nodes = self.nodes.into_iter();
        let mut first = 0;
        TransactionTraceIter::new(nodes.len() == 0, count, move |idx, address| {
            // The recorder appends calls in visit order. Consume that prefix without writing
            // an empty CallTraceNode back into each slot. Manually assembled arenas can have
            // a different child order, and precompile filtering can leave holes.
            let mut node = if idx == first {
                first += 1;
                nodes.next().expect("missing trace node")
            } else if let Some(offset) = idx.checked_sub(first) {
                mem::take(&mut nodes.as_mut_slice()[offset])
            } else {
                CallTraceNode::default()
            };
            let mut trace = node.take_parity_transaction_trace(address);
            let last = selfdestruct_child(&node, &mut trace);
            (trace, node.children.into_iter(), last)
        })
    }

    /// Returns the raw traces of the transaction
    pub fn into_transaction_traces(self) -> Vec<TransactionTrace> {
        collect_traces(self.into_transaction_traces_iter())
    }

    /// Creates a VM trace by walking over `CallTraceNode`s
    ///
    /// Bytecode is included if it was recorded by the inspector.
    ///
    /// Top-level calls above depth zero, such as the calls of a batch transaction, have no common
    /// code. The trace then lists one entry without an opcode per call, which holds its trace.
    /// Excluded precompile calls have no entry.
    pub fn vm_trace(&self) -> VmTrace {
        self.nodes.first().map(|node| self.make_vm_trace(node)).unwrap_or_default()
    }

    /// Returns a VM trace with the recorded bytecode.
    ///
    /// Iteratively creates a VM trace by traversing the recorded nodes in the arena
    fn make_vm_trace(&self, start: &CallTraceNode) -> VmTrace {
        let mut child_idx_stack = Vec::with_capacity(self.nodes.len());
        let mut sub_stack = Vec::with_capacity(self.nodes.len());

        // Excluded precompile calls are not attached to their parent; collect them in call order.
        let mut precompiles = HashMap::<usize, Vec<&CallTraceNode>>::default();
        for (node, _) in self.nodes.iter().zip(&self.excluded).filter(|(_, excluded)| **excluded) {
            if let Some(parent) = node.parent
                && !self.excluded[parent]
            {
                precompiles.entry(parent).or_default().push(node);
            }
        }

        let mut current = start;
        let mut child_idx: usize = 0;

        // finds the deepest nested calls of each call frame and fills them up bottom to top
        let instructions = loop {
            match current.children.get(child_idx) {
                Some(child) => {
                    child_idx_stack.push(child_idx + 1);

                    child_idx = 0;
                    current = self.nodes.get(*child).expect("there should be a child");
                }
                None => {
                    let mut instructions = Vec::with_capacity(current.trace.steps.len());
                    // The subtraces of this frame's children are the last entries on the stack,
                    // in call order; those of earlier siblings stay queued for their parents.
                    let mut children =
                        sub_stack.split_off(sub_stack.len() - current.children.len());
                    let mut precompiles =
                        precompiles.remove(&current.idx).unwrap_or_default().into_iter();

                    // A child is recorded right after the step that called it, so a call step
                    // without a following child either halted or called an excluded precompile.
                    let mut ordering = current.ordering.iter().peekable();
                    let mut deltas = current.trace.step_deltas.iter().peekable();
                    while let Some(member) = ordering.next() {
                        let TraceMemberOrder::Step(step_idx) = *member else { continue };
                        let step = &current.trace.steps[step_idx];

                        let delta = deltas.next_if(|delta| delta.step == step_idx);
                        if !began_executing(step, current.trace.bytecode.as_ref()) {
                            continue;
                        }
                        let maybe_sub_call = if step.is_call_like_op() && !step.is_error() {
                            match ordering.next_if(|next| matches!(next, TraceMemberOrder::Call(_)))
                            {
                                Some(TraceMemberOrder::Call(child)) => {
                                    children.get_mut(*child).and_then(Option::take)
                                }
                                _ => precompiles
                                    .next()
                                    .filter(|node| entered_frame(node))
                                    .map(|_| VmTrace::default()),
                            }
                        } else {
                            None
                        };

                        instructions.push(self.make_instruction(step, delta, maybe_sub_call));
                    }

                    match current.parent {
                        Some(parent) => {
                            // A call or creation that failed its precheck entered no frame.
                            sub_stack.push(entered_frame(current).then(|| VmTrace {
                                code: current.trace.bytecode.clone().unwrap_or_default(),
                                ops: instructions,
                            }));

                            child_idx = child_idx_stack.pop().expect("there should be a child idx");

                            current = self.nodes.get(parent).expect("there should be a parent");
                        }
                        None => {
                            if current.is_implicit_root() {
                                instructions.extend(children.into_iter().map(|sub| {
                                    VmInstruction {
                                        cost: 0,
                                        ex: None,
                                        pc: 0,
                                        sub,
                                        op: None,
                                        idx: None,
                                    }
                                }));
                            }
                            break instructions;
                        }
                    }
                }
            }
        };

        VmTrace { code: start.trace.bytecode.clone().unwrap_or_default(), ops: instructions }
    }

    /// Creates a VM instruction from a [CallTraceStep] and a [VmTrace] for the subcall if there is
    /// one
    fn make_instruction(
        &self,
        step: &CallTraceStep,
        delta: Option<&StepDelta>,
        maybe_sub_call: Option<VmTrace>,
    ) -> VmInstruction {
        // A halted step has no effects to report, while a `REVERT` executes like any other step.
        let halted = step.status.is_some_and(|status| status.is_halt());
        let maybe_execution = (!halted).then(|| VmExecutedOperation {
            used: delta
                .and_then(|delta| delta.gas_remaining_after)
                .unwrap_or_else(|| step.gas_remaining.saturating_sub(step.gas_cost)),
            // Like ethereum/execution-apis#895, an empty reservoir is omitted.
            state_used: delta
                .and_then(|delta| delta.state_gas_reservoir_after)
                .or(step.state_gas_reservoir)
                .filter(|reservoir| *reservoir != 0),
            push: step.push_stack.clone().unwrap_or_default().into(),
            mem: delta.and_then(|delta| delta.memory.clone()),
            store: delta.and_then(|delta| delta.store),
        });

        VmInstruction {
            pc: step.pc as usize,
            // Unlike geth, Parity counts the gas a creation gives its child in the step cost.
            cost: step.gas_cost_with_forwarded().unwrap_or(step.gas_cost),
            // Only a nonzero charge is recorded, and a halted step reports no cost.
            state_gas_cost: step.state_gas_cost().filter(|_| !halted),
            ex: maybe_execution,
            sub: maybe_sub_call,
            op: Some(step.op.to_string()),
            idx: None,
        }
    }
}

/// Which calls to precompiles a [`ParityTraceBuilder`] leaves out of its traces.
///
/// A call is only left out if the inspector recorded it as a call to a precompile, see
/// [`TracingInspectorConfig::record_precompile_calls`](crate::tracing::TracingInspectorConfig::record_precompile_calls), and it is not the root call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrecompileExclusion {
    /// Keeps every call to a precompile.
    None,
    /// Leaves out calls of any kind that transfer no value, as Parity does.
    ZeroValue,
    /// Leaves out `CALL` and `STATICCALL` regardless of value and keeps `DELEGATECALL` and
    /// `CALLCODE`, as geth's flatCallTracer does.
    CallAndStaticCall,
}

impl PrecompileExclusion {
    pub(crate) fn for_flat_call(config: &FlatCallConfig) -> Self {
        if config.include_precompiles.unwrap_or_default() {
            Self::None
        } else {
            Self::CallAndStaticCall
        }
    }

    fn excludes(self, node: &CallTraceNode) -> bool {
        node.parent.is_some()
            && node.is_precompile()
            && match self {
                Self::None => false,
                Self::ZeroValue => node.trace.value.is_zero(),
                Self::CallAndStaticCall => {
                    matches!(node.kind(), CallKind::Call | CallKind::StaticCall)
                }
            }
    }
}

/// Returns whether a step began executing, excluding operations rejected before execution and
/// the synthetic `STOP` past the end of the recorded bytecode.
fn began_executing(step: &CallTraceStep, bytecode: Option<&Bytes>) -> bool {
    let rejected = matches!(
        step.status,
        Some(
            InstrStop::OpcodeNotFound
                | InstrStop::InvalidFEOpcode
                | InstrStop::NotActivated
                | InstrStop::InvalidImmediateEncoding
                | InstrStop::StackUnderflow
                | InstrStop::StackOverflow
        )
    );
    !rejected && bytecode.is_none_or(|code| (step.pc as usize) < code.len())
}

/// Returns whether a call or creation entered a frame rather than failing its depth, balance, or
/// nonce precheck. A creation that collided with an existing address still counts as entered.
const fn entered_frame(node: &CallTraceNode) -> bool {
    !matches!(
        node.status(),
        Some(InstrStop::CallTooDeep | InstrStop::OutOfFunds | InstrStop::NonceOverflow)
    )
}

/// Reserve the visible call count, including for single-call traces where the default minimum
/// vector growth would reserve several large RPC objects.
fn collect_traces<T>(iter: impl Iterator<Item = T>) -> Vec<T> {
    let mut traces = Vec::with_capacity(iter.size_hint().0);
    traces.extend(iter);
    traces
}

const fn localize(trace: TransactionTrace, info: TransactionInfo) -> LocalizedTransactionTrace {
    let TransactionInfo { hash, index, block_hash, block_number, .. } = info;
    LocalizedTransactionTrace {
        trace,
        transaction_position: index,
        transaction_hash: hash,
        block_number,
        block_hash,
    }
}

/// Materializes flatCallTracer output without cloning or mutating the shared recording.
pub(crate) fn flat_call_traces(
    nodes: &[CallTraceNode],
    config: &FlatCallConfig,
    gas_used: u64,
    info: TransactionInfo,
) -> Vec<LocalizedTransactionTrace> {
    let exclusion = PrecompileExclusion::for_flat_call(config);
    let filtering =
        exclusion != PrecompileExclusion::None && nodes.iter().any(|n| exclusion.excludes(n));
    let lower_bound = if filtering { 0 } else { nodes.len() };
    let convert = config.convert_parity_errors.unwrap_or_default();
    let iter = TransactionTraceIter::new(nodes.is_empty(), lower_bound, |idx, address| {
        let node = &nodes[idx];
        let children = node
            .children
            .iter()
            .copied()
            .filter(move |&i| !filtering || !exclusion.excludes(&nodes[i]));
        let mut trace = node.parity_transaction_trace(address);
        // The flat call tracer reports no EIP-8037 state gas, and a frame's `gasUsed` includes the
        // state gas it drew from execution gas.
        match &mut trace.action {
            Action::Call(action) => action.state_gas_reservoir = None,
            Action::Create(action) => action.state_gas_reservoir = None,
            _ => {}
        }
        let used = if idx == 0 { gas_used } else { node.trace.gas_used };
        match &mut trace.result {
            Some(TraceOutput::Call(CallOutput { gas_used, state_gas_used, .. }))
            | Some(TraceOutput::Create(CreateOutput { gas_used, state_gas_used, .. })) => {
                *gas_used = used;
                *state_gas_used = None;
            }
            None => {}
        }
        let error = node.trace.as_error_msg(TraceStyle::Geth);
        trace.error = if convert { error.map(convert_flat_error) } else { error };
        if filtering {
            trace.subtraces = children.clone().count();
        }
        let last = selfdestruct_child(node, &mut trace);
        (trace, children, last)
    });
    collect_traces(iter.map(|trace| localize(trace, info)))
}

/// Geth's flat tracer preserves native messages outside its explicit conversion table.
fn convert_flat_error(error: String) -> String {
    let parity = match error.as_str() {
        "contract creation code storage out of gas"
        | "out of gas"
        | "gas uint64 overflow"
        | "max code size exceeded" => "Out of gas",
        "invalid jump destination" => "Bad jump destination",
        // evm2 omits the opcode name for undefined, inactive and malformed instructions.
        "invalid opcode" => "Bad instruction",
        "execution reverted" => "Reverted",
        "return data out of bounds" => "Out of bounds",
        "stack limit reached 1024 (1023)" => "Out of stack",
        "precompiled failed" | "invalid input length" => "Built-in failed",
        e if e.starts_with("out of gas:") => "Out of gas",
        e if e.starts_with("invalid opcode:") => "Bad instruction",
        e if e.starts_with("stack underflow") => "Stack underflow",
        _ => return error,
    };
    parity.into()
}

fn selfdestruct_child(
    node: &CallTraceNode,
    trace: &mut TransactionTrace,
) -> Option<TransactionTrace> {
    if !node.is_selfdestruct() {
        return None;
    }
    let mut address = Vec::with_capacity(trace.trace_address.len() + 1);
    address.extend_from_slice(&trace.trace_address);
    address.push(trace.subtraces);
    let child = node.parity_selfdestruct_trace(address)?;
    trace.subtraces += 1;
    Some(child)
}

/// Walks visible children in trace address order. A selfdestruct is the last child of its call.
struct TransactionTraceIter<F, I> {
    frame: F,
    root: Option<usize>,
    /// Lower bound on the number of visible calls remaining.
    remaining: usize,
    parents: Vec<(I, usize)>,
    selfdestructs: Vec<(usize, TransactionTrace)>,
}

impl<F, I> TransactionTraceIter<F, I>
where
    F: FnMut(usize, Vec<usize>) -> (TransactionTrace, I, Option<TransactionTrace>),
    I: Iterator<Item = usize>,
{
    fn new(empty: bool, remaining: usize, frame: F) -> Self {
        Self {
            frame,
            root: (!empty).then_some(0),
            remaining,
            parents: Vec::new(),
            selfdestructs: Vec::new(),
        }
    }
}

impl<F, I> Iterator for TransactionTraceIter<F, I>
where
    F: FnMut(usize, Vec<usize>) -> (TransactionTrace, I, Option<TransactionTrace>),
    I: Iterator<Item = usize>,
{
    type Item = TransactionTrace;

    fn next(&mut self) -> Option<Self::Item> {
        let idx = if let Some(root) = self.root.take() {
            root
        } else {
            loop {
                let (children, visited) = self.parents.last_mut()?;
                if let Some(child) = children.next() {
                    *visited += 1;
                    break child;
                }
                let depth = self.parents.len();
                self.parents.pop();
                if let Some((_, trace)) = self.selfdestructs.pop_if(|(parent, _)| *parent == depth)
                {
                    return Some(trace);
                }
            }
        };

        let address = self.parents.iter().map(|(_, visited)| visited - 1).collect();
        let (trace, children, last) = (self.frame)(idx, address);
        if let Some(last) = last {
            self.selfdestructs.push((self.parents.len() + 1, last));
        }
        if trace.subtraces != 0 {
            self.parents.push((children, 0));
        }
        self.remaining = self.remaining.saturating_sub(1);
        Some(trace)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining + self.selfdestructs.len(), None)
    }
}

/// Populates [StateDiff] given the [PendingState] of a transaction and a database.
///
/// Loops over all state accounts in the accounts diff that contains all accounts that are included
/// in the [PendingState] and compares the balance and nonce against the account as it was at the
/// start of the transaction, which the pending state records. The `db` is only used to load
/// bytecode by hash.
pub fn populate_state_diff(
    state_diff: &mut StateDiff,
    db: &mut dyn DynDatabase,
    pending: &PendingState,
) -> DbResult<()> {
    let absent = AccountInfo::default();
    for changed_acc in pending.account_changes() {
        let addr = &changed_acc.address;
        // An account created and destroyed in this transaction has no net change unless it
        // already existed, for example with a prefunded balance.
        if changed_acc.current.is_none() && changed_acc.original.is_none() {
            continue;
        }

        let existed = changed_acc.original.is_some();
        let original = changed_acc.original.unwrap_or(&absent);
        let entry = state_diff.entry(*addr).or_default();

        // Use the finalized account state: selfdestruct can preserve a balance-only account.
        if changed_acc.current.is_none() {
            entry.balance = Delta::Removed(original.balance);
            entry.nonce = Delta::Removed(U64::from(original.nonce));
            entry.code = Delta::Removed(load_account_code(db, original)?.unwrap_or_default());
            // Deletion wipes all storage, which the removed account implies. PendingState
            // holds only accessed slots, so listing them would produce a partial diff.
            continue;
        }

        let info = changed_acc.current.expect("deleted accounts handled above");

        // An absent prestate account is added if it has nonempty final state or
        // the EVM marked it created (which can preserve an empty account).
        if !existed && (changed_acc.created || !info.is_empty()) {
            entry.balance = Delta::Added(info.balance);
            entry.nonce = Delta::Added(U64::from(info.nonce));

            // Empty code is still marked as added for a new account.
            let account_code = load_account_code(db, info)?.unwrap_or_default();
            entry.code = Delta::Added(account_code);

            // Only changed slots are added; unchanged zero-valued slots are omitted.
            for (key, slot) in changed_acc.storage.changed_slots() {
                entry.storage.insert((*key).into(), Delta::Added(slot.current.into()));
            }
        } else {
            // EIP-7702 can change code without creating the account, even if execution reverts.
            if original.code_hash != info.code_hash {
                let original_account_code = load_account_code(db, original)?.unwrap_or_default();
                let present_account_code = load_account_code(db, info)?.unwrap_or_default();
                entry.code = Delta::changed(original_account_code, present_account_code);
            }

            // update _changed_ storage values
            for (key, slot) in changed_acc.storage.changed_slots() {
                entry.storage.insert(
                    (*key).into(),
                    Delta::changed(slot.original.into(), slot.current.into()),
                );
            }

            // check if the account was changed at all
            if entry.storage.is_empty() && original == info && !changed_acc.selfdestructed {
                // clear the entry if the account was not changed
                state_diff.remove(addr);
                continue;
            }

            entry.balance = if original.balance == info.balance {
                Delta::Unchanged
            } else {
                Delta::changed(original.balance, info.balance)
            };

            // this is relevant for the caller and contracts
            entry.nonce = if original.nonce == info.nonce {
                Delta::Unchanged
            } else {
                Delta::changed(U64::from(original.nonce), U64::from(info.nonce))
            };
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracing::types::{CallTrace, SelfdestructTrace};
    use alloc::{boxed::Box, vec};
    use alloy_primitives::U256;

    #[test]
    fn test_parity_suicide_simple_call() {
        let nodes = vec![CallTraceNode {
            trace: CallTrace {
                kind: CallKind::Call,
                selfdestruct: Some(Box::new(SelfdestructTrace {
                    refund_target: Some(Address::ZERO),
                    ..Default::default()
                })),
                ..Default::default()
            },
            ..Default::default()
        }];

        let traces = ParityTraceBuilder::new(nodes, PrecompileExclusion::ZeroValue)
            .into_transaction_traces();

        assert_eq!(traces.len(), 2);
        assert_eq!(traces[0].trace_address.len(), 0);
        assert!(traces[0].action.is_call());
        assert_eq!(traces[1].trace_address, vec![0]);
        assert!(traces[1].action.is_selfdestruct());
    }

    #[test]
    fn test_parity_suicide_with_subsequent_calls() {
        /*
        contract Foo {
            function foo() public {}
            function close(Foo f) public {
                f.foo();
                selfdestruct(payable(msg.sender));
            }
        }

        contract Bar {
            Foo foo1;
            Foo foo2;

            constructor() {
                foo1 = new Foo();
                foo2 = new Foo();
            }

            function close() public {
                foo1.close(foo2);
            }
        }
        */

        let nodes = vec![
            CallTraceNode {
                parent: None,
                children: vec![1],
                idx: 0,
                trace: CallTrace { depth: 0, ..Default::default() },
                ..Default::default()
            },
            CallTraceNode {
                parent: Some(0),
                idx: 1,
                children: vec![2],
                trace: CallTrace {
                    depth: 1,
                    kind: CallKind::Call,
                    selfdestruct: Some(Box::new(SelfdestructTrace {
                        refund_target: Some(Address::ZERO),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                ..Default::default()
            },
            CallTraceNode {
                parent: Some(1),
                idx: 2,
                trace: CallTrace { depth: 2, ..Default::default() },
                ..Default::default()
            },
        ];

        let traces = ParityTraceBuilder::new(nodes, PrecompileExclusion::ZeroValue)
            .into_transaction_traces();

        assert_eq!(traces.len(), 4);

        // [] call
        assert_eq!(traces[0].trace_address.len(), 0);
        assert_eq!(traces[0].subtraces, 1);
        assert!(traces[0].action.is_call());

        // [0] call
        assert_eq!(traces[1].trace_address, vec![0]);
        assert_eq!(traces[1].subtraces, 2);
        assert!(traces[1].action.is_call());

        // [0, 0] call
        assert_eq!(traces[2].trace_address, vec![0, 0]);
        assert!(traces[2].action.is_call());

        // [0, 1] suicide
        assert_eq!(traces[3].trace_address, vec![0, 1]);
        assert!(traces[3].action.is_selfdestruct());
    }

    #[test]
    fn nested_selfdestructs_follow_their_own_children() {
        let mut nodes = vec![CallTraceNode::default(); 4];
        // The child lists are in execution order even when the arena is stored differently.
        for (idx, parent) in [(2, 0), (1, 2), (3, 0)] {
            nodes[idx].idx = idx;
            nodes[idx].parent = Some(parent);
            nodes[parent].children.push(idx);
        }
        for node in &mut nodes[..3] {
            node.trace.status = Some(InstrStop::SelfDestruct);
        }
        let traces = ParityTraceBuilder::new(nodes, PrecompileExclusion::None)
            .into_transaction_traces_iter()
            .map(|trace| (trace.trace_address, trace.subtraces, trace.action.is_selfdestruct()))
            .collect::<Vec<_>>();
        assert_eq!(
            traces,
            [
                (vec![], 3, false),
                (vec![0], 2, false),
                (vec![0, 0], 1, false),
                (vec![0, 0, 0], 0, true),
                (vec![0, 1], 0, true),
                (vec![1], 0, false),
                (vec![2], 0, true),
            ]
        );
    }

    #[test]
    fn excluded_precompile_calls_take_their_nested_calls_along() {
        let precompile = CallTrace {
            depth: 1,
            kind: CallKind::Call,
            value: U256::from(1),
            maybe_precompile: Some(true),
            ..Default::default()
        };
        let nodes = vec![
            CallTraceNode {
                children: vec![1, 3],
                idx: 0,
                trace: CallTrace { depth: 0, ..Default::default() },
                ordering: vec![TraceMemberOrder::Call(0), TraceMemberOrder::Call(1)],
                ..Default::default()
            },
            CallTraceNode {
                parent: Some(0),
                children: vec![2],
                idx: 1,
                trace: precompile,
                ordering: vec![TraceMemberOrder::Call(0)],
                ..Default::default()
            },
            CallTraceNode {
                parent: Some(1),
                idx: 2,
                trace: CallTrace { depth: 2, ..Default::default() },
                ..Default::default()
            },
            CallTraceNode {
                parent: Some(0),
                idx: 3,
                trace: CallTrace { depth: 1, ..Default::default() },
                ..Default::default()
            },
        ];

        for include_precompiles in [false, true] {
            let config = FlatCallConfig {
                include_precompiles: Some(include_precompiles),
                ..Default::default()
            };
            let info = TransactionInfo::default();
            let expected =
                ParityTraceBuilder::new(nodes.clone(), PrecompileExclusion::for_flat_call(&config))
                    .with_transaction_gas_used(12345)
                    .into_localized_transaction_traces(info);
            assert_eq!(flat_call_traces(&nodes, &config, 12345, info), expected);
        }

        let traces = ParityTraceBuilder::new(nodes, PrecompileExclusion::CallAndStaticCall)
            .into_transaction_traces();

        let addresses: Vec<_> = traces.iter().map(|trace| trace.trace_address.clone()).collect();
        assert_eq!(addresses, [vec![], vec![0]]);
        assert_eq!(traces[0].subtraces, 1);
    }

    #[test]
    fn flat_error_conversion_is_opt_in() {
        for (status, native, converted) in [
            (InstrStop::Revert, "execution reverted", "Reverted"),
            (InstrStop::InvalidJump, "invalid jump destination", "Bad jump destination"),
            (InstrStop::OpcodeNotFound, "invalid opcode", "Bad instruction"),
            (InstrStop::InvalidFEOpcode, "invalid opcode: INVALID", "Bad instruction"),
            (InstrStop::NotActivated, "invalid opcode", "Bad instruction"),
            (InstrStop::InvalidImmediateEncoding, "invalid opcode", "Bad instruction"),
            (InstrStop::OutOfGas, "out of gas", "Out of gas"),
            (
                InstrStop::ReentrancySentryOOG,
                "out of gas: not enough gas for reentrancy sentry",
                "Out of gas",
            ),
            (InstrStop::StackUnderflow, "stack underflow", "Stack underflow"),
            (InstrStop::OutOfOffset, "return data out of bounds", "Out of bounds"),
            (InstrStop::PrecompileError, "precompiled failed", "Built-in failed"),
            (InstrStop::CreateContractSizeLimit, "max code size exceeded", "Out of gas"),
            (
                InstrStop::CreateInitCodeSizeLimit,
                "max initcode size exceeded",
                "max initcode size exceeded",
            ),
            (
                InstrStop::OutOfFunds,
                "insufficient balance for transfer",
                "insufficient balance for transfer",
            ),
        ] {
            let mut node = CallTraceNode::default();
            node.trace.status = Some(status);
            for (option, expected) in
                [(None, native), (Some(false), native), (Some(true), converted)]
            {
                let opts = FlatCallConfig { convert_parity_errors: option, ..Default::default() };
                let result = flat_call_traces(
                    core::slice::from_ref(&node),
                    &opts,
                    0,
                    TransactionInfo::default(),
                );
                assert_eq!(result[0].trace.error.as_deref(), Some(expected));
            }
        }
    }
}
