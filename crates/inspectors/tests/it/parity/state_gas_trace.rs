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

    let traces =
        inspect_funded_code(SSTORE_NEW_SLOT, &[], SpecId::AMSTERDAM, parity_config(), 0, 1_000_000)
            .with_transaction_gas_used(54_321)
            .into_parity_builder()
            .into_transaction_traces();
    assert_eq!(gas_used(&traces[0]), (54_321, Some(NEW_SLOT_STATE_GAS)));
}

#[test]
fn child_refill_reports_negative_state_gas() {
    // The child clears the slot the parent created in the same transaction, which refills the
    // parent's charge: the child's net state gas is negative, and the parent's is zero.
    let mut parent_gas_used = Vec::new();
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
        parent_gas_used.push(gas_used(&traces[0]).0);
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
    // Whether the parent's SSTORE drew from execution gas or not, and the refill repaid it, the
    // parent's execution gas is the same.
    assert_eq!(parent_gas_used[0], parent_gas_used[1]);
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

/// Sends `value` from a funded caller to `to` in a signed-like transaction of `gas_limit`.
fn trace_transfer(to: Address, to_exists: bool, gas_limit: u64) -> Vec<TransactionTrace> {
    let caller = Address::with_last_byte(0xca);
    let mut db = InMemoryDB::default();
    db.insert_account_info(&caller, AccountInfo::default().with_balance(U256::from(u64::MAX)));
    if to_exists {
        db.insert_account_info(&to, AccountInfo::default().with_balance(U256::from(1)));
    }
    let mut evm = Context::mainnet()
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::AMSTERDAM)
        .with_db(db)
        .build_mainnet_with_inspector(TracingInspector::new(parity_config()));
    evm.inspect_tx(TxEnv {
        caller,
        gas_limit,
        kind: TransactTo::Call(to),
        value: U256::from(1_000_000_000),
        ..Default::default()
    })
    .unwrap();
    evm.into_inspector().into_parity_builder().into_transaction_traces()
}

/// The `trace-raw-transfer` fixture of ethereum/execution-apis#895: a 21,000 gas value transfer.
#[test]
fn execution_apis_raw_transfer_fixture() {
    let to = address!("0x0c2c51a0990aee1d73c1228de158688341557508");
    let traces = trace_transfer(to, true, 21_000);
    assert_eq!(traces.len(), 1);
    let trace = serde_json::to_value(&traces[0]).unwrap();
    assert_eq!(trace["action"]["gas"], json!("0x0"));
    assert_eq!(trace["action"]["stateGasReservoir"], json!("0x0"));
    assert_eq!(trace["action"]["value"], json!("0x3b9aca00"));
    assert_eq!(trace["result"], json!({ "gasUsed": "0x0", "stateGasUsed": "0x0", "output": "0x" }));
}

#[test]
fn root_leaves_out_pre_frame_state_gas() {
    // A transfer to a new account charges the account creation before the frame starts, so the
    // root frame reports none of it.
    let traces = trace_transfer(Address::with_last_byte(0x77), false, FULL_RESERVOIR_GAS_LIMIT);
    assert_eq!(traces.len(), 1);
    assert_eq!(gas_used(&traces[0]), (0, Some(0)));
    assert_eq!(reservoir(&traces[0]), Some(FULL_RESERVOIR - NEW_ACCOUNT_STATE_GAS));
}

#[test]
fn call_with_value_to_new_account_charges_the_call_op() {
    // CALL of 1 wei to the empty `0x44` with all the gas.
    let code = hex!("5f5f5f5f600160445af100");
    let inspector = inspect_funded_code(
        &code,
        &[],
        SpecId::AMSTERDAM,
        parity_config(),
        16,
        FULL_RESERVOIR_GAS_LIMIT,
    );
    let builder = inspector.into_parity_builder();
    let vm_trace = builder.vm_trace();
    let traces = builder.into_transaction_traces();
    assert_eq!(traces.len(), 2);
    // The CALL op charges the account creation before the child starts.
    let call = &vm_trace.ops[7];
    assert_eq!(call.op.as_deref(), Some("CALL"));
    assert_eq!(call.state_gas_cost, Some(NEW_ACCOUNT_STATE_GAS as i64));
    let after_call = FULL_RESERVOIR - NEW_ACCOUNT_STATE_GAS;
    assert_eq!(state_used(call), Some(after_call));
    assert_eq!(reservoir(&traces[1]), Some(after_call));
    assert_eq!(gas_used(&traces[1]).1, Some(0));
    assert_eq!(gas_used(&traces[0]).1, Some(NEW_ACCOUNT_STATE_GAS as i64));
}

#[test]
fn selfdestruct_to_new_account_is_the_frame_state_gas() {
    // SELFDESTRUCT sending the balance to the empty `0x44`.
    let inspector = inspect_funded_code(
        &hex!("6044ff"),
        &[],
        SpecId::AMSTERDAM,
        parity_config(),
        16,
        FULL_RESERVOIR_GAS_LIMIT,
    );
    let builder = inspector.into_parity_builder();
    let vm_trace = builder.vm_trace();
    let traces = builder.into_transaction_traces();
    assert!(traces[1].action.is_selfdestruct());
    assert_eq!(gas_used(&traces[0]).1, Some(NEW_ACCOUNT_STATE_GAS as i64));
    let selfdestruct = &vm_trace.ops[1];
    assert_eq!(selfdestruct.state_gas_cost, Some(NEW_ACCOUNT_STATE_GAS as i64));
    assert_eq!(state_used(selfdestruct), Some(FULL_RESERVOIR - NEW_ACCOUNT_STATE_GAS));
    // The selfdestruct trace has no state gas members of its own.
    let json = serde_json::to_value(&traces[1]).unwrap();
    assert!(json["action"].get("stateGasReservoir").is_none());
}

#[test]
fn precompile_call_reports_its_reservoir() {
    // CALL of 1 wei to the SHA-256 precompile, which Parity keeps since it transfers value. The
    // precompile has no account yet, so the CALL op charges its creation.
    let code = hex!("5f5f5f5f600160025af100");
    let (traces, vm_trace) = {
        let inspector = inspect_funded_code(
            &code,
            &[],
            SpecId::AMSTERDAM,
            parity_config(),
            16,
            FULL_RESERVOIR_GAS_LIMIT,
        );
        let builder = inspector.into_parity_builder();
        let vm_trace = builder.vm_trace();
        (builder.into_transaction_traces(), vm_trace)
    };
    assert_eq!(traces.len(), 2);
    assert_eq!(traces[1].action.as_call().unwrap().to, Address::with_last_byte(2));
    let after_call = FULL_RESERVOIR - NEW_ACCOUNT_STATE_GAS;
    assert_eq!(reservoir(&traces[1]), Some(after_call));
    // A precompile runs no code, so its frame has no state gas.
    assert_eq!(gas_used(&traces[1]).1, Some(0));
    assert_eq!(gas_used(&traces[0]).1, Some(NEW_ACCOUNT_STATE_GAS as i64));
    let call = &vm_trace.ops[7];
    assert_eq!(call.op.as_deref(), Some("CALL"));
    assert_eq!(call.state_gas_cost, Some(NEW_ACCOUNT_STATE_GAS as i64));
    assert_eq!(state_used(call), Some(after_call));
    // The precompile has an empty subtrace.
    assert_eq!(call.sub.as_ref().map(|sub| sub.ops.len()), Some(0));
}

/// The `trace-call-amsterdam-create-state-gas` fixture of ethereum/execution-apis#895: the
/// account-creation state gas of a CREATE is the `stateGasCost` of its step, and the code deposit
/// is the state gas of the created frame.
#[test]
fn execution_apis_create_fixture() {
    let mut evm = Context::mainnet()
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::AMSTERDAM)
        .with_db(InMemoryDB::default())
        .build_mainnet_with_inspector(TracingInspector::new(parity_config()));
    evm.inspect_tx(TxEnv {
        gas_limit: 0x927c0,
        kind: TransactTo::Create,
        data: hex!("6960fe60005360016000f3600052600a60166000f05000").to_vec().into(),
        ..Default::default()
    })
    .unwrap();
    let builder = evm.into_inspector().into_parity_builder();
    let vm_trace = builder.vm_trace();
    let traces = builder.into_transaction_traces();

    assert_eq!(
        serde_json::to_value(&traces).unwrap(),
        json!([
            {
                "action": {
                    "from": "0x0000000000000000000000000000000000000000",
                    "gas": "0x5fb9a",
                    "stateGasReservoir": "0x0",
                    "init": "0x6960fe60005360016000f3600052600a60166000f05000",
                    "value": "0x0",
                    "creationMethod": "create"
                },
                "result": {
                    "gasUsed": "0x2f11",
                    "stateGasUsed": "0x2d32a",
                    "address": "0xbd770416a3345f91e4b34576cb804a576fa48eb1",
                    "code": "0x"
                },
                "subtraces": 1,
                "traceAddress": [],
                "type": "create"
            },
            {
                "action": {
                    "from": "0xbd770416a3345f91e4b34576cb804a576fa48eb1",
                    "gas": "0x2f376",
                    "stateGasReservoir": "0x0",
                    "init": "0x60fe60005360016000f3",
                    "value": "0x0",
                    "creationMethod": "create"
                },
                "result": {
                    "gasUsed": "0x18",
                    "stateGasUsed": "0x5fa",
                    "address": "0xf4d9599afd90b5038b18e3b551bc21a97ed21c37",
                    "code": "0xfe"
                },
                "subtraces": 0,
                "traceAddress": [0],
                "type": "create"
            }
        ])
    );

    // `(op, pc, cost, stateGasCost, ex.used)`; no op reports `ex.stateUsed`, as the reservoir
    // stays empty.
    let ops = |ops: &[VmInstruction]| {
        ops.iter()
            .map(|op| {
                assert_eq!(state_used(op), None, "{op:?}");
                (
                    op.op.clone().unwrap(),
                    op.pc,
                    op.cost,
                    op.state_gas_cost,
                    op.ex.as_ref().unwrap().used,
                )
            })
            .collect::<Vec<_>>()
    };
    let op = |name: &str, pc, cost, state_gas_cost, used| {
        (name.to_string(), pc, cost, state_gas_cost, used)
    };
    // The fixture's CREATE step also counts the 0x2f376 gas forwarded to the child, which the
    // parity builder does not add yet.
    assert_eq!(
        ops(&vm_trace.ops),
        [
            op("PUSH10", 0, 3, None, 392_087),
            op("PUSH1", 11, 3, None, 392_084),
            op("MSTORE", 13, 6, None, 392_078),
            op("PUSH1", 14, 3, None, 392_075),
            op("PUSH1", 16, 3, None, 392_072),
            op("PUSH1", 18, 3, None, 392_069),
            op("CREATE", 20, 205_400 - 0x2f376, Some(NEW_ACCOUNT_STATE_GAS as i64), 194_913),
            op("POP", 21, 2, None, 194_911),
            op("STOP", 22, 0, None, 194_911),
        ]
    );
    assert_eq!(
        ops(&vm_trace.ops[6].sub.as_ref().unwrap().ops),
        [
            op("PUSH1", 0, 3, None, 193_395),
            op("PUSH1", 2, 3, None, 193_392),
            op("MSTORE8", 4, 6, None, 193_386),
            op("PUSH1", 5, 3, None, 193_383),
            op("PUSH1", 7, 3, None, 193_380),
            op("RETURN", 9, 0, None, 193_380),
        ]
    );
}

#[test]
fn call_trace_json_writes_the_builder_state_gas() {
    // The direct JSON encoding of plain call trees writes the bytes of the builder, with state gas
    // drawn from execution gas, a negative child, and a non-empty reservoir.
    for (code, child, gas_limit) in [
        (SSTORE_THEN_DELEGATECALL, &hex!("5f5f5500")[..], 1_000_000),
        (SSTORE_THEN_DELEGATECALL, &hex!("5f5f5500")[..], FULL_RESERVOIR_GAS_LIMIT),
        (CALL_CHILD, SSTORE_NEW_SLOT, 1_000_000),
    ] {
        let inspector =
            inspect_funded_code(code, child, SpecId::AMSTERDAM, parity_config(), 0, gas_limit);
        let expected = inspector
            .clone()
            .into_parity_builder()
            .with_transaction_gas_used(54_321)
            .into_transaction_traces();
        let json = String::from_utf8(inspector.into_parity_call_trace_json(54_321)).unwrap();
        assert_eq!(json, serde_json::to_string(&expected).unwrap());
        assert!(json.contains(r#""stateGasUsed":"#), "{json}");
    }
}
