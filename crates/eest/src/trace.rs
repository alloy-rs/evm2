//! EIP-3155 execution tracer.
//!
//! Streams one JSON struct log per executed opcode to a writer (stdout by
//! default), matching the [EIP-3155] `debug_traceTransaction` line format used
//! by `geth --json` and `evmone`. A trailing summary line carries the final
//! output, gas used, and post-state root.
//!
//! Tracing is driven through the [`evm2::Inspector`] `step`/`step_end` hooks, so
//! it only observes execution under the interpreter backend; the JIT/AOT runners
//! bypass instruction-level dispatch.
//!
//! [EIP-3155]: https://eips.ethereum.org/EIPS/eip-3155

use alloy_primitives::{B256, Bytes, U256};
use evm2::{
    EvmTypes, EvmTypesHost, Inspector,
    interpreter::{InstrStop, Interpreter, Message, MessageResult, opcode::OpCode},
};
use serde_json::json;
use std::io::{self, Write};

/// Per-opcode state captured in `step`, emitted in `step_end`.
struct PendingStep {
    pc: usize,
    op: u8,
    /// Gas remaining before the opcode executes.
    gas: u64,
    stack: Vec<U256>,
    depth: u16,
    mem_size: usize,
    /// Transaction-wide refund counter before the opcode executes.
    refund: i64,
}

/// EIP-3155 struct-log tracer.
///
/// Attach with [`evm2::Evm::set_inspector`] before `transact`; call
/// [`write_summary`] after execution to emit the trailing summary line.
pub(crate) struct Eip3155Tracer<W = io::Stdout> {
    out: W,
    pending: Option<PendingStep>,
}

impl Eip3155Tracer<io::Stdout> {
    /// Creates a tracer that writes struct logs to standard output.
    pub(crate) fn to_stdout() -> Self {
        Self::new(io::stdout())
    }
}

impl<W: Write> Eip3155Tracer<W> {
    /// Creates a tracer that writes struct logs to `out`.
    pub(crate) const fn new(out: W) -> Self {
        Self { out, pending: None }
    }

    /// Emits the pending step, if any, with a gas cost derived from `interp`'s
    /// remaining gas.
    ///
    /// Frame-spawning opcodes (CALL/CREATE families) never reach `step_end`:
    /// dispatch unwinds into the frame machinery instead, so the pending step
    /// is flushed from the `call`/`create` hooks, which fire on the spawning
    /// frame before the child executes. The gas cost then covers everything
    /// charged so far, including the gas forwarded to the child.
    fn flush_pending<T: EvmTypesHost>(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        let Some(step) = self.pending.take() else {
            return;
        };
        // An out-of-gas step consumes the whole remainder it started with.
        let gas_cost = if interp.result().is_err_and(InstrStop::is_out_of_gas) {
            step.gas
        } else {
            step.gas.saturating_sub(interp.gas().remaining())
        };
        self.emit(&step, gas_cost);
    }

    fn emit(&mut self, step: &PendingStep, gas_cost: u64) {
        let value = json!({
            "pc": step.pc,
            "op": step.op,
            "gas": hex_u64(step.gas),
            "gasCost": hex_u64(gas_cost),
            "stack": step.stack,
            "depth": u64::from(step.depth) + 1,
            "returnData": "0x",
            "refund": hex_u64(step.refund.max(0) as u64),
            "memSize": step.mem_size,
            "opName": OpCode::new_or_unknown(step.op).as_str(),
        });
        // Tracing is best-effort diagnostic output; a broken pipe must not abort
        // execution.
        let _ = writeln!(self.out, "{value}");
    }
}

impl<W: Write, T: EvmTypes> Inspector<T> for Eip3155Tracer<W> {
    fn step(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        let frame_refunded = interp.gas().refunded();
        self.pending = Some(PendingStep {
            pc: interp.pc(),
            op: interp.opcode(),
            gas: interp.gas().remaining(),
            stack: interp.stack().as_slice().to_vec(),
            depth: interp.message().depth,
            mem_size: interp.memory().len(),
            refund: interp.host().tx_refunded(frame_refunded),
        });
    }

    fn step_end(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        self.flush_pending(interp);
    }

    fn call(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        _message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        self.flush_pending(interp);
        None
    }

    fn create(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        _message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        self.flush_pending(interp);
        None
    }
}

/// Writes the EIP-3155 summary line (final output, gas used, post-state root).
pub(crate) fn write_summary<W: Write>(
    out: &mut W,
    output: &Bytes,
    gas_used: u64,
    state_root: B256,
) {
    let value = json!({
        "stateRoot": state_root,
        "output": output,
        "gasUsed": hex_u64(gas_used),
    });
    let _ = writeln!(out, "{value}");
}

/// Formats a `u64` as a `0x`-prefixed minimal hex quantity.
fn hex_u64(value: u64) -> String {
    format!("{value:#x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, TxKind};
    use evm2::{
        BaseEvmTypes, Evm, Precompiles, SpecId,
        bytecode::Bytecode,
        env::BlockEnvExt,
        ethereum::{TxEnvelope, ethereum_tx_registry},
        evm::{AccountInfo, InMemoryDB},
        interpreter::op,
    };

    #[test]
    fn summary_line_is_valid_json_with_hex_gas() {
        let mut buf = Vec::new();
        write_summary(&mut buf, &Bytes::from_static(&[0x01, 0x02]), 21_000, B256::ZERO);
        let line = String::from_utf8(buf).unwrap();
        let value: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(value["gasUsed"], "0x5208");
        assert_eq!(value["output"], "0x0102");
        assert_eq!(
            value["stateRoot"],
            "0x0000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn hex_u64_is_minimal_quantity() {
        assert_eq!(hex_u64(0), "0x0");
        assert_eq!(hex_u64(255), "0xff");
    }

    #[test]
    fn refund_is_transaction_wide() {
        let caller = Address::with_last_byte(0x10);
        let parent = Address::with_last_byte(0x20);
        let child = Address::with_last_byte(0x30);

        // The parent clears slot 0, which refunds 4800, and delegate-calls code that restores the
        // slot, which removes that refund and adds 2800.
        let mut parent_code = vec![op::PUSH1, 0, op::PUSH1, 0, op::SSTORE];
        parent_code.extend([op::PUSH0, op::PUSH0, op::PUSH0, op::PUSH0, op::PUSH20]);
        parent_code.extend(child.as_slice());
        parent_code.extend([op::GAS, op::DELEGATECALL, op::STOP]);
        let child_code = vec![op::PUSH1, 1, op::PUSH1, 0, op::SSTORE, op::STOP];

        let mut db = InMemoryDB::default();
        db.insert_account_info(&caller, AccountInfo::default().with_balance(U256::from(u64::MAX)));
        for (address, code) in [(parent, parent_code), (child, child_code)] {
            db.insert_account_info(
                &address,
                AccountInfo::default().with_nonce(1).with_code(Bytecode::new_legacy(code.into())),
            );
        }
        db.insert_account_storage(&parent, &U256::ZERO, &U256::ONE);
        let spec = SpecId::CANCUN;
        let mut evm = Evm::<BaseEvmTypes>::new(
            spec,
            BlockEnvExt::default(),
            ethereum_tx_registry(spec),
            db,
            Precompiles::base(spec),
        );
        let tx = Recovered::new_unchecked(
            TxEnvelope::Legacy(TxLegacy {
                gas_limit: 1_000_000,
                to: TxKind::Call(parent),
                ..Default::default()
            }),
            caller,
        );
        let mut tracer = Eip3155Tracer::new(Vec::new());
        let result = evm.transact_with_inspector(&tx, &mut tracer).unwrap().discard();
        assert!(result.is_success());

        let steps = String::from_utf8(tracer.out).unwrap();
        let child_refunds = steps
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|step| step["depth"] == 2)
            .map(|step| (step["opName"].clone(), step["refund"].clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            child_refunds,
            [
                (json!("PUSH1"), json!(hex_u64(4800))),
                (json!("PUSH1"), json!(hex_u64(4800))),
                (json!("SSTORE"), json!(hex_u64(4800))),
                (json!("STOP"), json!(hex_u64(2800))),
            ]
        );
    }
}
