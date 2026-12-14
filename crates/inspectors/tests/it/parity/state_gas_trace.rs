//! EIP-8037 state gas in parity traces, as specified by ethereum/execution-apis#895.
//!
//! Every call and create frame reports `action.stateGasReservoir`, the reservoir at entry, and
//! `result.stateGasUsed`, the signed net state gas of the frame and its descendants, zero on
//! revert. `result.gasUsed` is execution gas only. A `vmTrace` op reports its state charge in
//! `stateGasCost` and the reservoir left after it in `ex.stateUsed`, both omitted when zero.

use super::*;
use alloy_rpc_types_trace::parity::{CallOutput, TraceOutput, VmInstruction};
use serde_json::json;

/// The SSTORE of a new slot: 64 state bytes at 1,530 gas each.
const NEW_SLOT_STATE_GAS: i64 = 64 * 1_530;
/// Transaction gas limit that leaves a reservoir of [`FULL_RESERVOIR`] gas: the gas above the
/// 2^24 transaction cap.
const FULL_RESERVOIR_GAS_LIMIT: u64 = 20_000_000;
const FULL_RESERVOIR: u64 = FULL_RESERVOIR_GAS_LIMIT - (1 << 24);

/// `SSTORE(0, 42)`, which creates a slot.
const SSTORE_NEW_SLOT: &[u8] = &hex!("602a5f5500");
/// `SSTORE(0, 42)` followed by a `DELEGATECALL` to `0x43`.
const SSTORE_THEN_DELEGATECALL: &[u8] = &hex!("602a5f555f5f5f5f60435af400");
/// `CALL` to `0x43` with all the gas.
const CALL_CHILD: &[u8] = &hex!("5f5f5f5f5f60435af100");

fn parity_config() -> TracingInspectorConfig {
    TracingInspectorConfig::from_parity_config(&HashSet::from_iter([
        TraceType::Trace,
        TraceType::VmTrace,
    ]))
}

/// Runs `code` at `0x42`, with `child` at `0x43`, and returns its call traces and vmTrace.
fn parity_traces(
    code: &[u8],
    child: &[u8],
    spec: SpecId,
    gas_limit: u64,
) -> (Vec<TransactionTrace>, VmTrace) {
    let builder =
        inspect_funded_code(code, child, spec, parity_config(), 0, gas_limit).into_parity_builder();
    let vm_trace = builder.vm_trace();
    (builder.into_transaction_traces(), vm_trace)
}

fn reservoir(trace: &TransactionTrace) -> Option<u64> {
    match &trace.action {
        Action::Call(action) => action.state_gas_reservoir,
        Action::Create(action) => action.state_gas_reservoir,
        _ => panic!("expected a call or create"),
    }
}

/// Returns `(gasUsed, stateGasUsed)` of a trace result.
const fn gas_used(trace: &TransactionTrace) -> (u64, Option<i64>) {
    match trace.result.as_ref().expect("expected a result") {
        TraceOutput::Call(output) => (output.gas_used, output.state_gas_used),
        TraceOutput::Create(output) => (output.gas_used, output.state_gas_used),
    }
}

const fn state_used(op: &VmInstruction) -> Option<u64> {
    op.ex.as_ref().unwrap().state_used
}

/// The `trace-call-amsterdam-state-gas` fixture of ethereum/execution-apis#895: a storage write
/// funded by execution gas, since the reservoir is empty.
#[test]
fn execution_apis_fixture() {
    let target = address!("0x7dcd17433742f4c0ca53122ab541d0ba67fc27df");
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &target,
        AccountInfo::default().with_code(Bytecode::new_raw(
            hex!("3680600080376000206000548082558060010160005560005263656d697460206000a2")
                .to_vec()
                .into(),
        )),
    );
    db.insert_account_storage(&target, &U256::ZERO, &U256::from(0x33));
    let mut evm = Context::mainnet()
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::AMSTERDAM)
        .with_db(db)
        .build_mainnet_with_inspector(TracingInspector::new(parity_config()));
    evm.inspect_tx(TxEnv {
        gas_limit: 1_000_000,
        kind: TransactTo::Call(target),
        data: hex!("01").to_vec().into(),
        ..Default::default()
    })
    .unwrap();
    let builder = evm.into_inspector().into_parity_builder();
    let vm_trace = builder.vm_trace();
    let traces = builder.into_transaction_traces();

    let trace = serde_json::to_value(&traces[0]).unwrap();
    assert_eq!(trace["action"]["stateGasReservoir"], json!("0x0"));
    assert_eq!(
        trace["result"],
        json!({ "gasUsed": "0x64b0", "stateGasUsed": "0x17e80", "output": "0x" })
    );

    // The fixture's ops without their remaining gas, which depends on the gas limit.
    let ops = serde_json::to_value(&vm_trace).unwrap()["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| {
            let mut op = op.clone();
            op["ex"].as_object_mut().unwrap().remove("used");
            op
        })
        .collect::<Vec<_>>();
    let expected = [
        ("CALLDATASIZE", 0, 2),
        ("DUP1", 1, 3),
        ("PUSH1", 2, 3),
        ("DUP1", 4, 3),
        ("CALLDATACOPY", 5, 9),
        ("PUSH1", 6, 3),
        ("KECCAK256", 8, 36),
        ("PUSH1", 9, 3),
        ("SLOAD", 11, 2100),
        ("DUP1", 12, 3),
        ("DUP3", 13, 3),
        ("SSTORE", 14, 12100),
        ("DUP1", 15, 3),
        ("PUSH1", 16, 3),
        ("ADD", 18, 3),
        ("PUSH1", 19, 3),
        ("SSTORE", 21, 10100),
        ("PUSH1", 22, 3),
        ("MSTORE", 24, 3),
        ("PUSH4", 25, 3),
        ("PUSH1", 30, 3),
        ("PUSH1", 32, 3),
        ("LOG2", 34, 1381),
    ];
    assert_eq!(ops.len(), expected.len());
    for (op, (name, pc, cost)) in ops.iter().zip(expected) {
        assert_eq!((op["op"].as_str().unwrap(), op["pc"].as_u64().unwrap()), (name, pc));
        assert_eq!(op["cost"], json!(cost), "{op}");
        // Only the first SSTORE creates a slot, and the reservoir stays empty.
        let state_gas_cost = (pc == 14).then_some(NEW_SLOT_STATE_GAS);
        assert_eq!(op.get("stateGasCost").and_then(|cost| cost.as_i64()), state_gas_cost, "{op}");
        assert!(op["ex"].get("stateUsed").is_none(), "{op}");
    }
    // `gasUsed` is the execution gas of the ops, without the state gas drawn from it.
    assert_eq!(vm_trace.ops.iter().map(|op| op.cost).sum::<u64>(), 0x64b0);
}

#[test]
fn gas_used_leaves_out_state_gas_drawn_from_execution_gas() {
    // An empty reservoir draws the state gas from execution gas, a full one does not. Either way
    // the execution gas is the same.
    for (gas_limit, entry) in [(1_000_000, 0), (FULL_RESERVOIR_GAS_LIMIT, FULL_RESERVOIR)] {
        let (traces, vm_trace) = parity_traces(SSTORE_NEW_SLOT, &[], SpecId::AMSTERDAM, gas_limit);
        assert_eq!(reservoir(&traces[0]), Some(entry));
        assert_eq!(gas_used(&traces[0]), (3 + 2 + 12_100, Some(NEW_SLOT_STATE_GAS)));
        assert_eq!(vm_trace.ops[2].state_gas_cost, Some(NEW_SLOT_STATE_GAS));

        // The reservoir is reported after each op until it is empty.
        let after = entry.saturating_sub(NEW_SLOT_STATE_GAS as u64);
        let expected = [entry, entry, after, after].map(|left| (left != 0).then_some(left));
        assert_eq!(vm_trace.ops.iter().map(state_used).collect::<Vec<_>>(), expected);
    }
}

#[test]
fn transaction_gas_used_override_is_kept() {
    let inspector =
        inspect_funded_code(SSTORE_NEW_SLOT, &[], SpecId::AMSTERDAM, parity_config(), 0, 1_000_000);
    let traces =
        inspector.into_parity_builder().with_transaction_gas_used(54_321).into_transaction_traces();
    assert_eq!(gas_used(&traces[0]), (54_321, Some(NEW_SLOT_STATE_GAS)));
}

#[test]
fn child_refill_reports_negative_state_gas() {
    // The child clears the slot the parent created in the same transaction, which refills the
    // parent's charge: the child's net state gas is negative, and the parent's is zero.
    for (gas_limit, entry) in [(1_000_000, 0), (FULL_RESERVOIR_GAS_LIMIT, FULL_RESERVOIR)] {
        let (traces, vm_trace) = parity_traces(
            SSTORE_THEN_DELEGATECALL,
            &hex!("5f5f5500"),
            SpecId::AMSTERDAM,
            gas_limit,
        );
        assert_eq!(traces.len(), 2);
        assert_eq!(gas_used(&traces[0]).1, Some(0));
        assert_eq!(gas_used(&traces[1]).1, Some(-NEW_SLOT_STATE_GAS));
        // The child starts with what the parent's SSTORE left.
        let after_sstore = entry.saturating_sub(NEW_SLOT_STATE_GAS as u64);
        assert_eq!(reservoir(&traces[1]), Some(after_sstore));

        let call = &vm_trace.ops[9];
        assert_eq!(call.op.as_deref(), Some("DELEGATECALL"));
        let child = &call.sub.as_ref().unwrap().ops;
        assert_eq!(child[2].state_gas_cost, Some(-NEW_SLOT_STATE_GAS));
        // The refill returns to the reservoir. Back in the parent it first repays the state gas
        // the parent drew from execution gas.
        assert_eq!(state_used(&child[2]), Some(after_sstore + NEW_SLOT_STATE_GAS as u64));
        assert_eq!(state_used(call), (entry != 0).then_some(entry));

        let json = serde_json::to_value(&traces[1]).unwrap();
        assert_eq!(json["result"]["stateGasUsed"], json!("-0x17e80"));
    }
}

#[test]
fn child_state_gas_is_part_of_the_parent() {
    let (traces, vm_trace) =
        parity_traces(CALL_CHILD, SSTORE_NEW_SLOT, SpecId::AMSTERDAM, FULL_RESERVOIR_GAS_LIMIT);
    assert_eq!(gas_used(&traces[0]).1, Some(NEW_SLOT_STATE_GAS));
    assert_eq!(gas_used(&traces[1]).1, Some(NEW_SLOT_STATE_GAS));
    assert_eq!(reservoir(&traces[1]), Some(FULL_RESERVOIR));
    // The CALL op charges no state gas itself; the reservoir after it reflects the child's.
    let call = &vm_trace.ops[7];
    assert_eq!(call.state_gas_cost, None);
    assert_eq!(state_used(call), Some(FULL_RESERVOIR - NEW_SLOT_STATE_GAS as u64));
}

#[test]
fn reverted_child_reports_zero_state_gas() {
    // The child creates a slot and reverts, which rolls back its state gas.
    let (traces, vm_trace) = parity_traces(
        CALL_CHILD,
        &hex!("602a5f555f5ffd"),
        SpecId::AMSTERDAM,
        FULL_RESERVOIR_GAS_LIMIT,
    );
    assert_eq!(traces[1].error.as_deref(), Some("Reverted"));
    assert_eq!(gas_used(&traces[1]).1, Some(0));
    assert_eq!(gas_used(&traces[0]).1, Some(0));
    let call = &vm_trace.ops[7];
    let child = &call.sub.as_ref().unwrap().ops;
    assert_eq!(child[2].state_gas_cost, Some(NEW_SLOT_STATE_GAS));
    assert_eq!(state_used(&child[2]), Some(FULL_RESERVOIR - NEW_SLOT_STATE_GAS as u64));
    // The reservoir is restored when the child reverts.
    assert_eq!(state_used(call), Some(FULL_RESERVOIR));
}

#[test]
fn halted_child_has_no_result() {
    // The child creates a slot and runs an invalid opcode.
    let (traces, _) =
        parity_traces(CALL_CHILD, &hex!("602a5f55fe"), SpecId::AMSTERDAM, FULL_RESERVOIR_GAS_LIMIT);
    assert!(traces[1].result.is_none());
    assert_eq!(reservoir(&traces[1]), Some(FULL_RESERVOIR));
    assert_eq!(gas_used(&traces[0]).1, Some(0));
}

#[test]
fn create_reports_code_deposit_as_state_gas() {
    // CREATE of the init code `60015ff3`, which returns one byte of code. The CREATE op charges
    // the account creation, and the created frame the per-byte code deposit.
    let code = hex!("6360015ff35f526004601c5ff000");
    let (traces, vm_trace) = parity_traces(&code, &[], SpecId::AMSTERDAM, FULL_RESERVOIR_GAS_LIMIT);
    let create = &traces[1];
    assert!(create.action.is_create());
    let after_create = FULL_RESERVOIR - NEW_ACCOUNT_STATE_GAS;
    assert_eq!(reservoir(create), Some(after_create));
    assert_eq!(gas_used(create).1, Some(1_530));
    assert_eq!(gas_used(&traces[0]).1, Some(NEW_ACCOUNT_STATE_GAS as i64 + 1_530));

    let op = &vm_trace.ops[6];
    assert_eq!(op.op.as_deref(), Some("CREATE"));
    assert_eq!(op.state_gas_cost, Some(NEW_ACCOUNT_STATE_GAS as i64));
    assert_eq!(state_used(op), Some(after_create - 1_530));
}

#[test]
fn state_gas_is_absent_before_amsterdam() {
    let (traces, vm_trace) = parity_traces(CALL_CHILD, SSTORE_NEW_SLOT, SpecId::PRAGUE, 1_000_000);
    for trace in &traces {
        assert_eq!(reservoir(trace), None);
        assert_eq!(gas_used(trace).1, None);
        let json = serde_json::to_value(trace).unwrap();
        assert!(json["action"].get("stateGasReservoir").is_none());
        assert!(json["result"].get("stateGasUsed").is_none());
    }
    let child = &vm_trace.ops[7].sub.as_ref().unwrap().ops;
    for op in vm_trace.ops.iter().chain(child) {
        assert_eq!((op.state_gas_cost, state_used(op)), (None, None));
    }
    // Prague's gas used includes the whole SSTORE cost.
    assert!(matches!(
        traces[1].result,
        Some(TraceOutput::Call(CallOutput { gas_used: 22_105, state_gas_used: None, .. }))
    ));
}
