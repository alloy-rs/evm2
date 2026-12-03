use crate::tracing::utils::step_cost;
use alloc::{string::ToString, vec::Vec};
use alloy_primitives::map::HashMap;
use alloy_rpc_types_trace::opcode::OpcodeGas;
use evm2::{
    EvmTypesHost, Inspector,
    interpreter::{
        Interpreter, Message, MessageKind, MessageResult,
        opcode::{OpCode, op},
    },
    version::GasId,
};

#[derive(Clone, Copy, Debug)]
struct PendingOpcodeGas {
    opcode: Option<OpCode>,
    gas_remaining: u64,
    child_gas_used: u64,
    /// Gas the child received for free with a value transfer, which the caller never paid.
    child_stipend: u64,
}

/// An Inspector that counts opcodes and measures gas usage per opcode.
#[derive(Clone, Debug, Default)]
pub struct OpcodeGasInspector {
    /// Map of opcode counts per transaction.
    opcode_counts: HashMap<OpCode, u64>,
    /// Map of total gas used per opcode.
    opcode_gas: HashMap<OpCode, u64>,
    /// Tracks opcodes waiting for `step_end`.
    pending_steps: Vec<PendingOpcodeGas>,
    /// The number of pending steps when each active frame started.
    frame_starts: Vec<usize>,
}

impl OpcodeGasInspector {
    /// Creates a new instance of the inspector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the opcode counts collected during transaction execution.
    pub const fn opcode_counts(&self) -> &HashMap<OpCode, u64> {
        &self.opcode_counts
    }

    /// Returns the opcode gas usage collected during transaction execution.
    pub const fn opcode_gas(&self) -> &HashMap<OpCode, u64> {
        &self.opcode_gas
    }

    /// Returns an iterator over all opcodes with their count and combined gas usage.
    ///
    /// Note: this returns in no particular order.
    pub fn opcode_iter(&self) -> impl Iterator<Item = (OpCode, (u64, u64))> + '_ {
        self.opcode_counts.iter().map(move |(&opcode, &count)| {
            let gas = self.opcode_gas.get(&opcode).copied().unwrap_or_default();
            (opcode, (count, gas))
        })
    }

    /// Returns an iterator over all opcodes with their count and combined gas usage.
    ///
    /// Note: this returns in no particular order.
    pub fn opcode_gas_iter(&self) -> impl Iterator<Item = OpcodeGas> + '_ {
        self.opcode_iter().map(|(opcode, (count, gas_used))| OpcodeGas {
            opcode: opcode.to_string(),
            count,
            gas_used,
        })
    }

    /// Helper function to exclude child gas from opcode gas tracking.
    /// This prevents call/create opcodes from including the gas consumed within the call/create.
    fn exclude_child_gas(&mut self, opcode_value: u8, child_gas_used: u64, child_stipend: u64) {
        let Some(opcode) = OpCode::new(opcode_value) else {
            return;
        };
        if let Some(pending) = self.pending_steps.last_mut()
            && pending.opcode == Some(opcode)
        {
            pending.child_gas_used = pending.child_gas_used.saturating_add(child_gas_used);
            pending.child_stipend = pending.child_stipend.saturating_add(child_stipend);
        }
    }

    /// Drops the steps a frame that ended left pending.
    ///
    /// A step that an inspector stopped in `step` never receives `step_end`, so it would pair
    /// with a step of the parent frame.
    fn end_frame(&mut self) {
        if let Some(pending_steps) = self.frame_starts.pop() {
            self.pending_steps.truncate(pending_steps);
        }
    }
}

impl<T: EvmTypesHost> Inspector<T> for OpcodeGasInspector {
    fn step(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        let opcode_value = interp.opcode();
        let opcode = OpCode::new(opcode_value);
        if let Some(opcode) = opcode {
            // keep track of opcode counts
            *self.opcode_counts.entry(opcode).or_default() += 1;
        }

        // Undefined opcodes also receive step_end and must not pop a parent's step.
        self.pending_steps.push(PendingOpcodeGas {
            opcode,
            gas_remaining: interp.gas().remaining(),
            child_gas_used: 0,
            child_stipend: 0,
        });
    }

    fn step_end(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        // update gas usage for the last opcode
        if let Some(pending) = self.pending_steps.pop()
            && let Some(opcode) = pending.opcode
        {
            let gas_cost = step_cost(
                interp.result(),
                pending.gas_remaining,
                pending.gas_remaining.saturating_sub(interp.gas().remaining()),
            )
            .saturating_add(pending.child_stipend)
            .saturating_sub(pending.child_gas_used);
            *self.opcode_gas.entry(opcode).or_default() += gas_cost;
        }
    }

    fn call(
        &mut self,
        _interp: &mut Interpreter<'_, '_, T>,
        _message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        self.frame_starts.push(self.pending_steps.len());
        None
    }

    fn create(
        &mut self,
        _interp: &mut Interpreter<'_, '_, T>,
        _message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        self.frame_starts.push(self.pending_steps.len());
        None
    }

    fn call_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        self.end_frame();
        if message.depth == 0 {
            // skip the root call
            return;
        }

        // for accurate call opcode gas tracking, we need to deduct the child gas from the opcode
        // gas, because otherwise the call opcodes would include the total gas consumed within the
        // call itself, but we want to track how much gas the call opcode itself consumes.
        let opcode = match message.kind {
            MessageKind::Call => op::CALL,
            MessageKind::CallCode => op::CALLCODE,
            MessageKind::DelegateCall => op::DELEGATECALL,
            MessageKind::StaticCall => op::STATICCALL,
            MessageKind::Create | MessageKind::Create2 => return,
            _ => return,
        };
        // The child's gas limit includes the stipend of a value transfer, which the caller did not
        // pay, so the gas the caller gets back is the stipend larger than it forwarded.
        let stipend = if matches!(message.kind, MessageKind::Call | MessageKind::CallCode)
            && !message.value.is_zero()
        {
            interp.version().gas_params.get(GasId::CallStipend)
        } else {
            0
        };
        self.exclude_child_gas(opcode, result.gas.spent(), stipend);
    }

    fn create_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, T>,
        message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        self.end_frame();
        if message.depth == 0 {
            // skip the root create
            return;
        }

        // for accurate create opcode gas tracking, we need to deduct the child gas from the opcode
        // gas, because otherwise the create opcodes would include the total gas consumed within the
        // create itself, but we want to track how much gas the create opcode itself consumes.
        let opcode = match message.kind {
            MessageKind::Create => op::CREATE,
            MessageKind::Create2 => op::CREATE2,
            _ => return,
        };
        self.exclude_child_gas(opcode, result.gas.spent(), 0);
    }
}

/// Returns the immediate byte size for an opcode.
pub fn immediate_size(opcode: u8) -> u8 {
    OpCode::new(opcode).map_or(0, OpCode::immediate_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Bytes;
    use evm2::{BaseEvmTypes, bytecode::Bytecode};

    #[test]
    fn test_opcode_counter_inspector() {
        let mut opcode_counter = OpcodeGasInspector::new();

        let opcodes = [op::ADD, op::ADD, op::ADD, op::BYTE];

        let message = Message::<BaseEvmTypes> {
            code: Bytecode::new_legacy(Bytes::from(opcodes)),
            ..Message::<BaseEvmTypes>::default()
        };
        let mut interp = Interpreter::<BaseEvmTypes>::new(&message);

        for _ in &opcodes {
            opcode_counter.step(&mut interp);
        }
    }

    #[test]
    fn test_with_variety_of_opcodes() {
        let mut opcode_counter = OpcodeGasInspector::new();

        let opcodes = [op::PUSH1, op::PUSH1, op::ADD, op::PUSH1, op::SSTORE, op::STOP];

        let message = Message::<BaseEvmTypes> {
            code: Bytecode::new_legacy(Bytes::from(opcodes)),
            ..Message::<BaseEvmTypes>::default()
        };
        let mut interp = Interpreter::<BaseEvmTypes>::new(&message);

        for _ in &opcodes {
            opcode_counter.step(&mut interp);
        }
    }
}
