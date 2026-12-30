//! The default struct logger writing its struct logs as JSON, compared with the typed struct logs.

use super::*;
use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::Log;
use evm2::{
    BaseEvmConfig, EvmConfig, NoopInspector, OpcodeConfig, TxResult, TxResultExt,
    ethereum::{TxEnvelope, execute_initial_frame, prepare_initial_frame},
    evm::precompile::PrecompileOutput,
    interpreter::{
        GasTracker, Host, InstrStop, Message, MessageExt, MessageKind, MessageResult,
        instructions as instr,
    },
    precompiles::{Precompile, PrecompileId},
    registry::{HandlerResult, TxRegistry, handler},
};
use evm2_inspectors::tracing::{
    DebugInspectorError, DebugTrace, RawDefaultFrame, RawStructLogInspector, StructLogMode,
    types::{CallKind, CallTraceNode, SelfdestructTrace},
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

const CALLER: Address = address!("1000000000000000000000000000000000000001");
const CONTRACT: Address = address!("1000000000000000000000000000000000000002");

/// Stores 2 in slot 1 and loads it.
const WRITER: u8 = 0xa1;
/// Returns a word of memory.
const RETURNER: u8 = 0xa2;
/// Reverts with a word of memory.
const REVERTER: u8 = 0xa3;
/// Runs the `INVALID` opcode.
const INVALID: u8 = 0xa4;
/// Loops until it runs out of gas.
const LOOPER: u8 = 0xa5;
/// Runs an opcode that is not defined.
const UNDEFINED: u8 = 0xa6;
/// Pops an empty stack.
const UNDERFLOW: u8 = 0xa7;
/// Calls the writer and the returner.
const NESTED: u8 = 0xa8;

/// Init code that stores 1 in slot 7 and deploys no code.
const INIT_CODE: [u8; 10] = hex!("600160075560006000f3");

/// Code that pushes all the remaining gas, to forward it to a call.
const ALL_GAS: &[u8] = &[op::GAS];
/// Code that pushes a bounded amount of gas, for a call that halts and so consumes it all.
const SOME_GAS: &[u8] = &[op::PUSH2, 0xff, 0xff];
/// Code that pushes little gas, for a call that loops until it runs out.
const LITTLE_GAS: &[u8] = &[op::PUSH2, 0x01, 0x00];

/// The state gas of a new storage slot at Amsterdam.
const SLOT_STATE_GAS: i64 = 64 * 1_530;
/// The state gas of a new account at Amsterdam.
const ACCOUNT_STATE_GAS: i64 = 183_600;

/// Returns the code that calls `target` with the gas that `gas` pushes and no input, output or
/// value, and pops the result.
fn call(opcode: u8, target: u8, gas: &[u8]) -> Vec<u8> {
    let mut code = vec![op::PUSH1, 0, op::PUSH1, 0, op::PUSH1, 0, op::PUSH1, 0];
    if matches!(opcode, op::CALL | op::CALLCODE) {
        code.extend([op::PUSH1, 0]);
    }
    code.extend([op::PUSH1, target]);
    code.extend(gas);
    code.extend([opcode, op::POP]);
    code
}

/// Returns the code that creates a contract from [`INIT_CODE`] with `opcode`.
fn create(opcode: u8) -> Vec<u8> {
    let mut code = vec![op::PUSH10];
    code.extend(INIT_CODE);
    code.extend([op::PUSH1, 0, op::MSTORE]);
    if opcode == op::CREATE2 {
        code.extend([op::PUSH1, 0]);
    }
    code.extend([op::PUSH1, 10, op::PUSH1, 22, op::PUSH1, 0, opcode, op::POP]);
    code
}

/// Returns a database with a funded caller, the contracts the tests call and `code` at
/// [`CONTRACT`].
fn db_with(code: Vec<u8>) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &CALLER,
        AccountInfo { balance: U256::from(u64::MAX), ..Default::default() },
    );
    let nested = [call(op::CALL, WRITER, ALL_GAS), call(op::CALL, RETURNER, ALL_GAS)].concat();
    for (address, code) in [
        (CONTRACT, code),
        (Address::with_last_byte(WRITER), hex!("600260015560015450").to_vec()),
        (Address::with_last_byte(RETURNER), hex!("602a60005260206000f3").to_vec()),
        (Address::with_last_byte(REVERTER), hex!("602a60005260206000fd").to_vec()),
        (Address::with_last_byte(INVALID), hex!("6001fe").to_vec()),
        (Address::with_last_byte(LOOPER), hex!("5b600056").to_vec()),
        (Address::with_last_byte(UNDEFINED), hex!("0c").to_vec()),
        (Address::with_last_byte(UNDERFLOW), hex!("01").to_vec()),
        (Address::with_last_byte(NESTED), nested),
    ] {
        db.insert_account_info(
            &address,
            AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
        );
    }
    db
}

/// Returns a transaction that calls [`CONTRACT`].
fn call_contract() -> TxEnv {
    TxEnv {
        caller: CALLER,
        gas_limit: 3_000_000,
        kind: TxKind::Call(CONTRACT),
        ..Default::default()
    }
}

/// Returns code that exercises every field of a struct log: memory, calls of every kind to
/// contracts that return, revert and halt, a call to a precompile, storage, a refund and creates.
fn busy_code() -> Vec<u8> {
    [
        vec![op::PUSH1, 0x2a, op::PUSH1, 0, op::MSTORE],
        // Call the identity precompile with a word of memory, which leaves return data.
        vec![op::PUSH1, 0x20, op::PUSH1, 0x20, op::PUSH1, 0x20, op::PUSH1, 0, op::PUSH1, 0],
        [&[op::PUSH1, 4], SOME_GAS, &[op::CALL, op::POP]].concat(),
        call(op::CALL, RETURNER, ALL_GAS),
        call(op::STATICCALL, RETURNER, ALL_GAS),
        call(op::CALL, REVERTER, ALL_GAS),
        call(op::CALL, INVALID, SOME_GAS),
        call(op::CALL, LOOPER, LITTLE_GAS),
        call(op::CALL, UNDEFINED, SOME_GAS),
        call(op::CALL, UNDERFLOW, SOME_GAS),
        call(op::DELEGATECALL, WRITER, ALL_GAS),
        // The write of a static call halts it.
        call(op::STATICCALL, WRITER, SOME_GAS),
        call(op::CALL, NESTED, ALL_GAS),
        call(op::CALLCODE, WRITER, ALL_GAS),
        // Load the slot the delegate call wrote, then clear it for a refund.
        vec![op::PUSH1, 1, op::SLOAD, op::POP, op::PUSH1, 0, op::PUSH1, 1, op::SSTORE],
        create(op::CREATE),
        create(op::CREATE2),
        vec![op::PUSH1, 0x20, op::PUSH1, 0, op::RETURN],
    ]
    .concat()
}

/// Traces `tx` with the default struct logger in `mode` and returns the JSON of its trace.
fn trace(
    db: &InMemoryDB,
    spec: SpecId,
    tx: &TxEnv,
    config: GethDefaultTracingOptions,
    mode: StructLogMode,
) -> String {
    let opts = GethDebugTracingOptions { config, ..Default::default() };
    let inspector = DebugInspector::new_with_struct_log_mode(opts, mode).unwrap();
    let mut evm = Context::mainnet()
        .with_db(db.clone())
        .modify_cfg_chained(|cfg| cfg.spec = spec)
        .build_mainnet_with_inspector(inspector);
    let result = evm.inspect_tx(tx.clone()).unwrap();
    let (ctx, inspector) = evm.ctx_inspector();
    let block = *ctx.block();
    let trace =
        inspector.get_trace(None, &tx.envelope(), &block, &result.tx_result, ctx.db_mut()).unwrap();
    assert_eq!(matches!(trace, DebugTrace::RawDefault(_)), mode == StructLogMode::Raw);
    serde_json::to_string(&trace).unwrap()
}

/// Asserts that the raw struct logs of `tx` serialize to the JSON of the typed ones under every
/// option, and returns the trace with every option enabled.
fn assert_modes_match(db: &InMemoryDB, spec: SpecId, tx: &TxEnv, limits: bool) -> Value {
    let all = GethDefaultTracingOptions {
        enable_memory: Some(true),
        enable_return_data: Some(true),
        ..Default::default()
    };
    for config in [
        GethDefaultTracingOptions::default(),
        GethDefaultTracingOptions {
            disable_stack: Some(true),
            disable_storage: Some(true),
            ..Default::default()
        },
        GethDefaultTracingOptions {
            disable_stack: Some(true),
            enable_memory: Some(true),
            ..Default::default()
        },
        GethDefaultTracingOptions {
            disable_storage: Some(true),
            enable_return_data: Some(true),
            ..Default::default()
        },
        all,
    ] {
        let typed = trace(db, spec, tx, config, StructLogMode::Typed);
        assert_eq!(trace(db, spec, tx, config, StructLogMode::Raw), typed, "{config:?}");
        if !limits {
            continue;
        }
        // The limit counts the bytes of JSON of the struct logs.
        let len = typed.len() as u64;
        for limit in [0, 1, 48, 49, len / 7, len / 3, len / 2, len] {
            let config = GethDefaultTracingOptions { limit: Some(limit), ..config };
            assert_eq!(
                trace(db, spec, tx, config, StructLogMode::Raw),
                trace(db, spec, tx, config, StructLogMode::Typed),
                "{config:?}"
            );
        }
    }
    serde_json::from_str(&trace(db, spec, tx, all, StructLogMode::Raw)).unwrap()
}

/// Returns the struct logs of `trace` that run `op`.
fn logs_of<'a>(trace: &'a Value, op: &str) -> Vec<&'a Value> {
    trace["structLogs"].as_array().unwrap().iter().filter(|log| log["op"] == op).collect()
}

fn state_gas_cost(log: &Value) -> Option<i64> {
    log.get("stateGasCost").and_then(Value::as_i64)
}

#[test]
fn raw_struct_logs_match_typed_struct_logs() {
    let db = db_with(busy_code());
    for spec in [SpecId::LONDON, SpecId::CANCUN, SpecId::OSAKA] {
        let trace = assert_modes_match(&db, spec, &call_contract(), true);
        assert_eq!(trace["failed"], false, "{spec:?}");

        // Guard that the code exercises what the comparison is meant to cover.
        let logs = trace["structLogs"].as_array().unwrap();
        for field in ["stack", "memory", "returnData", "storage", "refund", "error"] {
            assert!(logs.iter().any(|log| log.get(field).is_some()), "{spec:?} {field}");
        }
        assert!(logs.iter().any(|log| log["depth"] == 3), "{spec:?}");
        assert_eq!(logs_of(&trace, "opcode 0xc not defined").len(), 1, "{spec:?}");
        for op in ["CALL", "STATICCALL", "DELEGATECALL", "CALLCODE", "CREATE", "CREATE2"] {
            assert!(!logs_of(&trace, op).is_empty(), "{spec:?} {op}");
        }
        // A delegate call writes the storage of its caller, a static call writes none.
        let sstores = logs_of(&trace, "SSTORE");
        assert!(sstores.iter().any(|log| log["depth"] == 2 && log.get("storage").is_none()));
        assert!(sstores.iter().any(|log| log["depth"] == 2 && log.get("storage").is_some()));
    }
}

#[test]
fn raw_struct_logs_match_typed_struct_logs_of_roots() {
    // A root that halts.
    let halting = [vec![op::PUSH1, 1, op::PUSH1, 2, op::SSTORE], vec![op::INVALID]].concat();
    let trace = assert_modes_match(&db_with(halting), SpecId::OSAKA, &call_contract(), true);
    assert_eq!(trace["failed"], true);
    assert_eq!(logs_of(&trace, "INVALID")[0]["error"], "invalid opcode: INVALID");

    // A root without code runs no step.
    let trace = assert_modes_match(&db_with(Vec::new()), SpecId::OSAKA, &call_contract(), true);
    assert_eq!(trace["failed"], false);
    assert_eq!(trace["structLogs"], json!([]));

    // A root that creates a contract.
    let tx = TxEnv { kind: TxKind::Create, data: INIT_CODE.to_vec().into(), ..call_contract() };
    let trace = assert_modes_match(&db_with(Vec::new()), SpecId::OSAKA, &tx, true);
    assert_eq!(trace["failed"], false);
    assert_eq!(logs_of(&trace, "SSTORE").len(), 1);

    // A root that runs out of gas before it executes, on the state gas of the account it funds.
    let tx = TxEnv {
        kind: TxKind::Call(Address::with_last_byte(0xee)),
        value: U256::ONE,
        gas_limit: 200_000,
        ..call_contract()
    };
    let trace = assert_modes_match(&db_with(Vec::new()), SpecId::AMSTERDAM, &tx, true);
    assert_eq!(trace["failed"], true);
    assert_eq!(trace["structLogs"], json!([]));
}

#[test]
fn raw_struct_logs_match_typed_struct_logs_with_state_gas() {
    let code = [
        // Create state, in this contract and in nested calls, then refill it.
        vec![op::PUSH1, 1, op::PUSH1, 0, op::SSTORE],
        call(op::CALL, NESTED, ALL_GAS),
        call(op::CALL, WRITER, ALL_GAS),
        call(op::CALL, RETURNER, ALL_GAS),
        vec![op::PUSH1, 0, op::PUSH1, 0, op::SSTORE],
        create(op::CREATE),
        vec![op::STOP],
    ]
    .concat();
    let tx = TxEnv { gas_limit: 16_000_000, ..call_contract() };
    let trace = assert_modes_match(&db_with(code), SpecId::AMSTERDAM, &tx, true);
    assert_eq!(trace["failed"], false);
    for field in ["regularGasUsed", "stateGasUsed", "gasRefund"] {
        assert!(trace[field].as_u64().is_some(), "{field}");
    }
    assert!(trace.get("executionGasUsed").is_none());

    let logs = trace["structLogs"].as_array().unwrap();
    assert!(logs.iter().all(|log| log.get("stateGasReservoir") != Some(&json!(0))));
    // A call reports none of the state its callee creates, which the callee's SSTORE reports.
    let calls = logs_of(&trace, "CALL");
    assert_eq!(calls.len(), 5);
    assert!(calls.iter().all(|log| state_gas_cost(log).is_none()), "{calls:?}");
    let slot = Some(SLOT_STATE_GAS);
    let sstores: Vec<_> = logs_of(&trace, "SSTORE")
        .into_iter()
        .map(|log| (log["depth"].as_u64(), state_gas_cost(log)))
        .collect();
    assert_eq!(
        sstores,
        [
            (Some(1), slot),
            (Some(3), slot),
            (Some(2), None),
            (Some(1), Some(-SLOT_STATE_GAS)),
            (Some(2), slot),
        ]
    );
    // A create reports the account it creates, but not the slot its init code sets.
    assert_eq!(state_gas_cost(logs_of(&trace, "CREATE")[0]), Some(ACCOUNT_STATE_GAS));
}

#[test]
fn raw_struct_logs_report_state_gas_charged_before_a_failed_message() {
    // A create whose init code returns more code than a contract may hold.
    let create = hex!("65620100015ff35f526006601a5ff0505f5000");
    // A call that sends value this contract does not have to a new account.
    let call = hex!("5f5f5f5f600160ee5af15000");
    for (code, op) in [(&create[..], "CREATE"), (&call[..], "CALL")] {
        let trace =
            assert_modes_match(&db_with(code.to_vec()), SpecId::AMSTERDAM, &call_contract(), true);
        assert_eq!(trace["failed"], false, "{op}");
        // The message fails and the step's charge is refilled, but the step reports the charge.
        assert_eq!(state_gas_cost(logs_of(&trace, op)[0]), Some(ACCOUNT_STATE_GAS), "{op}");
    }
}
#[test]
fn raw_struct_logs_omit_an_empty_state_gas_reservoir() {
    // Two new slots: the reservoir pays for the first, and the second drains it.
    let code = hex!("6001600055600160015500").to_vec();
    // The gas above the 2^24 transaction gas cap fills the reservoir.
    let tx = TxEnv { gas_limit: 16_777_216 + 100_000, ..call_contract() };
    let trace = assert_modes_match(&db_with(code), SpecId::AMSTERDAM, &tx, true);
    let reservoirs: Vec<_> = trace["structLogs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|log| log.get("stateGasReservoir").and_then(Value::as_u64))
        .collect();
    let left = Some(100_000 - 64 * 1_530);
    let full = Some(100_000);
    assert_eq!(reservoirs, [full, full, full, left, left, left, None]);
}

#[test]
fn struct_logs_name_opcodes_by_fork() {
    let specs = (0..).map_while(SpecId::try_from_u32).collect::<Vec<_>>();
    // An opcode, the fork that defines it and its name there.
    for (opcode, since, name) in [
        (op::DELEGATECALL, SpecId::HOMESTEAD, "DELEGATECALL"),
        (op::SHL, SpecId::PETERSBURG, "SHL"),
        (op::CHAINID, SpecId::ISTANBUL, "CHAINID"),
        (op::PUSH0, SpecId::SHANGHAI, "PUSH0"),
        (op::CLZ, SpecId::OSAKA, "CLZ"),
        (op::SLOTNUM, SpecId::AMSTERDAM, "SLOTNUM"),
        (op::DUPN, SpecId::AMSTERDAM, "DUPN"),
        (op::SWAPN, SpecId::AMSTERDAM, "SWAPN"),
        (op::EXCHANGE, SpecId::AMSTERDAM, "EXCHANGE"),
    ] {
        for &spec in &specs {
            let trace = assert_modes_match(&db_with(vec![opcode]), spec, &call_contract(), true);
            let expected = if spec.enables(since) {
                name.into()
            } else {
                format!("opcode {opcode:#x} not defined")
            };
            assert_eq!(trace["structLogs"][0]["op"], expected, "{spec:?} {opcode:#x}");
        }
    }
    // `PREVRANDAO` replaces `DIFFICULTY` at Paris.
    for spec in specs {
        let trace =
            assert_modes_match(&db_with(vec![op::DIFFICULTY]), spec, &call_contract(), true);
        let expected = if spec.enables(SpecId::MERGE) { "PREVRANDAO" } else { "DIFFICULTY" };
        assert_eq!(trace["structLogs"][0]["op"], expected, "{spec:?}");
    }
}

#[test]
fn raw_struct_logs_are_reset_by_fuse() {
    let db = db_with(busy_code());
    let opts = GethDebugTracingOptions::default();
    let inspector = DebugInspector::new_with_struct_log_mode(opts, StructLogMode::Raw).unwrap();
    let mut evm = Context::mainnet()
        .with_db(db.clone())
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::OSAKA)
        .build_mainnet_with_inspector(inspector);
    // A transaction that runs out of gas, then a complete one.
    for gas_limit in [60_000, 3_000_000] {
        let tx = TxEnv { gas_limit, ..call_contract() };
        let result = evm.inspect_tx(tx.clone()).unwrap();
        let (ctx, inspector) = evm.ctx_inspector();
        let block = *ctx.block();
        let trace = inspector
            .get_trace(None, &tx.envelope(), &block, &result.tx_result, ctx.db_mut())
            .unwrap();
        assert_eq!(
            serde_json::to_string(&trace).unwrap(),
            self::trace(&db, SpecId::OSAKA, &tx, Default::default(), StructLogMode::Typed),
            "{gas_limit}"
        );
        // The struct logs are taken by the first call.
        let DebugTrace::RawDefault(frame) = inspector
            .get_trace(None, &tx.envelope(), &block, &result.tx_result, ctx.db_mut())
            .unwrap()
        else {
            panic!("expected a raw frame")
        };
        assert_eq!(frame.struct_logs.get(), "[]");
        assert!(matches!(
            inspector.get_result(None, &tx.envelope(), &block, &result.tx_result, ctx.db_mut()),
            Err(DebugInspectorError::RawStructLogs)
        ));
        inspector.fuse().unwrap();
    }
}

#[test]
fn raw_struct_logs_stop_at_the_byte_budget() {
    let db = db_with(busy_code());
    let tx = TxEnv { gas_limit: 16_000_000, ..call_contract() };
    let run_roots = |spec, limit, limits: Option<TraceLimits>, roots: &[Address]| {
        let opts = GethDebugTracingOptions {
            config: GethDefaultTracingOptions { limit, ..Default::default() },
            ..Default::default()
        };
        let mut inspector =
            DebugInspector::new_with_struct_log_mode(opts, StructLogMode::Raw).unwrap();
        if let Some(limits) = limits {
            inspector.set_limits(limits);
        }
        let mut evm = Context::mainnet()
            .with_db(db.clone())
            .modify_cfg_chained(|cfg| cfg.spec = spec)
            .build_mainnet_with_inspector(inspector);
        let mut result = None;
        for &address in roots {
            result =
                Some(evm.inspect_tx(TxEnv { kind: TxKind::Call(address), ..tx.clone() }).ok()?);
        }
        let (_, inspector) = evm.ctx_inspector();
        let DebugInspector::RawDefault(inspector) = inspector else {
            panic!("expected the raw struct logger")
        };
        let frame = inspector.take_frame(&result?.tx_result.result);
        let logs =
            serde_json::from_str::<Vec<Box<serde_json::value::RawValue>>>(frame.struct_logs.get())
                .unwrap();
        let logs = logs.iter().map(|log| log.get().to_owned()).collect::<Vec<_>>();
        Some((logs, inspector.limit_exceeded()))
    };

    let run = |spec, limit, limits| run_roots(spec, limit, limits, &[CONTRACT]);
    for spec in [SpecId::OSAKA, SpecId::AMSTERDAM] {
        let (full, exceeded) = run(spec, None, None).unwrap();
        assert!(!exceeded);
        let len = full.iter().map(String::len).sum::<usize>();
        let limits = |bytes| TraceLimits::default().set_max_recorded_bytes(Some(bytes));
        assert_eq!(run(spec, None, Some(limits(len))).unwrap(), (full.clone(), false));
        if spec == SpecId::AMSTERDAM {
            let create = full.iter().position(|log| log.contains(r#""op":"CREATE""#)).unwrap();
            let prefix = &full[..=create];
            let through_create = prefix.iter().map(String::len).sum::<usize>();
            let limit = Some(through_create as u64 - 1);
            for behavior in [TraceLimitBehavior::Skip, TraceLimitBehavior::Halt] {
                let budget = limits(through_create).set_behavior(behavior);
                assert_eq!(run(spec, limit, Some(budget)), Some((prefix.to_vec(), false)));
            }
            // A second root may use all the bytes beyond the first root's final geth prefix.
            let second = Address::with_last_byte(RETURNER);
            let (expected, _) = run_roots(spec, limit, None, &[second]).unwrap();
            let exact = through_create + expected.iter().map(String::len).sum::<usize>();
            for bytes in [exact, exact + 1] {
                let budget = limits(bytes).set_behavior(TraceLimitBehavior::Halt);
                assert_eq!(
                    run_roots(spec, limit, Some(budget), &[CONTRACT, second]),
                    Some((expected.clone(), false))
                );
            }
            let halt = |bytes| Some(limits(bytes).set_behavior(TraceLimitBehavior::Halt));
            assert_eq!(run(spec, limit, halt(through_create - 1)), None);
            assert_eq!(run(spec, Some(through_create as u64), halt(through_create)), None);
        }
        for budget in [0, 48, 1000, len / 2, len - 1] {
            let (limited, exceeded) = run(spec, None, Some(limits(budget))).unwrap();
            assert!(exceeded);
            let mut remaining = budget;
            let count = full
                .iter()
                .take_while(|log| {
                    if let Some(left) = remaining.checked_sub(log.len()) {
                        remaining = left;
                        true
                    } else {
                        false
                    }
                })
                .count();
            assert_eq!(limited, full[..count], "{spec:?}, {budget}");
            assert_eq!(
                run(spec, None, Some(limits(budget).set_behavior(TraceLimitBehavior::Halt))),
                None
            );
        }
    }
}

#[derive(Default)]
struct CountLogs(usize);

impl Inspector<BaseEvmTypes> for CountLogs {
    fn log(&mut self, _log: &Log, _host: &mut Evm<'_, BaseEvmTypes>) {
        self.0 += 1;
    }
}

#[test]
fn an_over_budget_log_halts_before_the_opcode_runs() {
    let mut db = db_with(call(op::CALL, WRITER, ALL_GAS));
    // Set up LOG0's operands, expand memory to 4 KiB, then emit the log.
    db.insert_account_info(
        &Address::with_last_byte(WRITER),
        AccountInfo {
            code: Some(Bytecode::new_raw(hex!("5f5f5f610fe052a000").into())),
            ..Default::default()
        },
    );
    let run = |db: &InMemoryDB, enable_memory, limit, budget| {
        let config = GethDefaultTracingOptions {
            enable_memory: Some(enable_memory),
            limit,
            ..Default::default()
        };
        let mut tracer = DebugInspector::new_with_struct_log_mode(
            GethDebugTracingOptions { config, ..Default::default() },
            StructLogMode::Raw,
        )
        .unwrap()
        .with_limits(
            TraceLimits::default()
                .set_max_recorded_bytes(budget)
                .set_behavior(TraceLimitBehavior::Halt),
        );
        let mut observer = CountLogs::default();
        let spec = SpecId::OSAKA;
        let mut evm = Evm::<BaseEvmTypes>::new(
            spec,
            Default::default(),
            ethereum_tx_registry(spec),
            db.clone(),
            Precompiles::base(spec),
        );
        evm.set_inspector((&mut tracer, &mut observer));
        let result = evm.transact(&call_contract().envelope()).ok().map(|res| res.detach());
        drop(evm);
        let DebugInspector::RawDefault(mut raw) = tracer else { unreachable!() };
        let logs = result.map(|res| {
            serde_json::from_str::<Vec<Box<serde_json::value::RawValue>>>(
                raw.take_frame(&res.result).struct_logs.get(),
            )
            .unwrap()
        });
        (observer.0, logs)
    };
    let (count, logs) = run(&db, true, None, None);
    assert_eq!(count, 1);
    let before = logs
        .unwrap()
        .iter()
        .take_while(|log| !log.get().contains(r#""op":"LOG0""#))
        .map(|log| log.get().len())
        .sum::<usize>();
    let (count, result) = run(&db, true, Some(before as u64 + 1024), Some(before + 2048));
    assert!(result.is_none());
    assert_eq!(count, 0);

    // With no memory snapshots, the next log's header and stack alone exceed the budget.
    let db = db_with(hex!("5f5fa000").to_vec());
    let (count, logs) = run(&db, false, None, None);
    assert_eq!(count, 1);
    let logs = logs.unwrap();
    let prefix = logs[..2].iter().map(|log| log.get().len()).sum::<usize>();
    let mut minimum = serde_json::from_str::<Value>(logs[2].get()).unwrap();
    minimum["gasCost"] = json!(0);
    let minimum = serde_json::to_vec(&minimum).unwrap().len();
    for bytes in [prefix, prefix + minimum - 1] {
        let (count, result) = run(&db, false, None, Some(bytes));
        assert!(result.is_none());
        assert_eq!(count, 0);
    }
}

/// Runs a raw or typed tracer composed with another inspector.
fn trace_with_hooks(
    code: &[u8],
    depth: u16,
    mode: StructLogMode,
    limit: Option<u64>,
    hooks: (impl Inspector<BaseEvmTypes>, impl Inspector<BaseEvmTypes>),
    precompiles: Precompiles,
) -> Value {
    let spec = SpecId::OSAKA;
    let mut inspector = DebugInspector::new_with_struct_log_mode(
        GethDebugTracingOptions {
            config: GethDefaultTracingOptions { limit, ..Default::default() },
            ..Default::default()
        },
        mode,
    )
    .unwrap();
    let mut db = db_with(code.to_vec());
    let block = Default::default();
    let tx = call_contract().envelope();
    let mut evm =
        Evm::<BaseEvmTypes>::new(spec, block, ethereum_tx_registry(spec), db.clone(), precompiles);
    evm.set_initial_call_depth(depth);
    evm.set_inspector(((hooks.0, &mut inspector), hooks.1));
    let result = evm.transact(&tx).unwrap().detach();
    drop(evm);
    let trace = inspector.get_trace(None, &tx, &block, &result, &mut db).unwrap();
    serde_json::to_value(trace).unwrap()
}

struct StopOnPush;

impl Inspector<BaseEvmTypes> for StopOnPush {
    fn step(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        if interp.opcode() == op::PUSH0 {
            interp.set_stop(InstrStop::Stop);
        }
    }
}

/// Edits a native subcall after the tracer has observed its entry.
struct EditSubcallDepth;

impl Inspector<BaseEvmTypes> for EditSubcallDepth {
    fn call(
        &mut self,
        _interp: &mut Interpreter<'_, '_, BaseEvmTypes>,
        message: &mut Message,
    ) -> Option<MessageResult> {
        if message.destination == Address::with_last_byte(RETURNER) {
            message.depth += 1;
        }
        None
    }
}

#[test]
fn raw_struct_logs_follow_only_visible_frames_and_keep_stopped_steps() {
    let native = 0x42;
    let code = [call(op::CALL, native, SOME_GAS), vec![op::PUSH0, op::INVALID]].concat();
    let run = |depth, mode, limit| {
        let mut precompiles = Precompiles::base(SpecId::OSAKA);
        precompiles.as_map_mut().insert(Precompile::new(
            Address::with_last_byte(native),
            PrecompileId::custom("SUBCALL"),
            |host: &mut Evm<'_, BaseEvmTypes>, parent: &Message, _gas: &mut GasTracker| {
                let target = Address::with_last_byte(RETURNER);
                let mut child = MessageExt {
                    kind: MessageKind::StaticCall,
                    depth: parent.depth + 1,
                    caller: parent.destination,
                    destination: target,
                    call_target: target,
                    code_address: target,
                    code: host.load_account(&target, true, false)?.code,
                    gas_limit: parent.gas_limit,
                    ..Default::default()
                };
                let result = host.execute_message(&mut child)?;
                assert!(result.is_success());
                Ok(PrecompileOutput::new(result.output))
            },
        ));
        trace_with_hooks(&code, depth, mode, limit, (StopOnPush, EditSubcallDepth), precompiles)
    };
    for depth in [0, 7] {
        let raw = run(depth, StructLogMode::Raw, None);
        assert_eq!(raw, run(depth, StructLogMode::Typed, None));
        let logs = raw["structLogs"].as_array().unwrap();
        assert!(logs.iter().all(|log| log["depth"] == depth + 1));
        assert_eq!(logs.last().unwrap()["op"], "PUSH0");
        assert_eq!(logs.last().unwrap()["gasCost"], 0);
        // Hidden child steps still count toward the typed inspector's capture limit.
        for limit in (450..1200).step_by(17) {
            assert_eq!(
                run(depth, StructLogMode::Raw, Some(limit)),
                run(depth, StructLogMode::Typed, Some(limit)),
                "depth {depth}, limit {limit}"
            );
        }
    }
}

#[test]
fn typed_struct_logs_stop_copying_memory_at_the_limit() {
    // Expand the memory to 256 KiB, then keep writing to it.
    let memory = [hex!("5f6203ffe052").to_vec(), hex!("5f5f52").repeat(600)].concat();
    // Grow the stack without touching the memory.
    let stack = vec![op::PUSH0; 80];
    for (code, limit, expected_logs, expected_steps) in
        [(memory, 65_536, 4, 4), (stack, 1_000, 11, 12)]
    {
        let config = GethDefaultTracingOptions {
            enable_memory: Some(true),
            limit: Some(limit),
            ..Default::default()
        };
        let inspector = TracingInspector::new(TracingInspectorConfig::from_geth_config(&config));
        let mut evm =
            Context::mainnet().with_db(db_with(code)).build_mainnet_with_inspector(inspector);
        assert!(evm.inspect_tx(call_contract()).unwrap().result.is_success());
        let (_, inspector) = evm.ctx_inspector();
        let logs = inspector.geth_builder().geth_traces(0, false, Bytes::new(), config).struct_logs;
        assert_eq!(logs.len(), expected_logs);
        assert_eq!(inspector.traces().nodes()[0].trace.steps.len(), expected_steps);
    }
}

#[test]
fn typed_struct_logs_skip_hidden_frames_under_a_limit() {
    // Expand the memory to 256 KiB, then keep writing to it.
    let code = [hex!("5f6203ffe052").to_vec(), hex!("5f5f52").repeat(600)].concat();
    let spec = SpecId::CANCUN;
    for (limit, expected_steps) in [(Some(65_536), 0), (None, 1_804)] {
        let config =
            GethDefaultTracingOptions { enable_memory: Some(true), limit, ..Default::default() };
        let mut inspector =
            TracingInspector::new(TracingInspectorConfig::from_geth_config(&config));
        let mut evm = Evm::<BaseEvmTypes>::new(
            spec,
            Default::default(),
            ethereum_tx_registry(spec),
            db_with(Vec::new()),
            Precompiles::base(spec),
        );
        evm.set_inspector(&mut inspector);
        // The struct logs end with the root, which makes no call that could start the next message.
        for (depth, code) in [(0, vec![op::STOP]), (1, code.clone())] {
            let mut message = MessageExt {
                depth,
                destination: CONTRACT,
                code: Bytecode::new_raw(code.into()),
                gas_limit: 2_000_000,
                ..Default::default()
            };
            assert!(evm.execute_message(&mut message).unwrap().is_success());
        }
        drop(evm);
        let logs = inspector.geth_builder().geth_traces(0, false, Bytes::new(), config).struct_logs;
        assert_eq!(logs.len(), 1);
        assert_eq!(inspector.traces().nodes()[1].trace.steps.len(), expected_steps);
    }
}

#[test]
fn a_limit_keeps_the_steps_of_a_message_attached_to_the_root() {
    // The root ends with a call that fails before it enters a child, so the struct logs show the
    // next message above depth zero, which the arena attaches to the root, as that child.
    let run = |limit| {
        let spec = SpecId::CANCUN;
        let config = GethDefaultTracingOptions { limit, ..Default::default() };
        let mut inspector =
            TracingInspector::new(TracingInspectorConfig::from_geth_config(&config));
        let mut evm = Evm::<BaseEvmTypes>::new(
            spec,
            Default::default(),
            ethereum_tx_registry(spec),
            db_with(Vec::new()),
            Precompiles::base(spec),
        );
        evm.set_inspector(&mut inspector);
        for (depth, code) in [(0, vec![op::CALL]), (1, vec![op::PUSH0, op::STOP])] {
            let mut message = MessageExt {
                depth,
                destination: CONTRACT,
                code: Bytecode::new_raw(code.into()),
                gas_limit: 100_000,
                ..Default::default()
            };
            evm.execute_message(&mut message).unwrap();
        }
        drop(evm);
        inspector.geth_builder().geth_traces(0, false, Bytes::new(), config).struct_logs
    };
    let expected = run(None);
    assert_eq!(expected.iter().map(|log| &*log.op).collect::<Vec<_>>(), ["CALL", "PUSH0", "STOP"]);
    assert_eq!(run(Some(10_000)), expected);
}

#[test]
fn raw_frame_serializes_its_actual_field_count() {
    for mask in 0..8 {
        let frame = RawDefaultFrame {
            failed: false,
            gas: 21_000,
            execution_gas_used: (mask & 1 != 0).then_some(0),
            state_gas_used: (mask & 2 != 0).then_some(0),
            gas_refund: (mask & 4 != 0).then_some(0),
            return_value: Bytes::new(),
            struct_logs: serde_json::value::RawValue::from_string("[]".into()).unwrap(),
        };
        let bytes = rmp_serde::to_vec_named(&frame).unwrap();
        rmp_serde::from_slice::<serde::de::IgnoredAny>(&bytes).unwrap();
    }
}

fn struct_logger(mode: StructLogMode, limit: Option<u64>) -> DebugInspector {
    let config = GethDefaultTracingOptions { limit, ..Default::default() };
    let opts = GethDebugTracingOptions { config, ..Default::default() };
    DebugInspector::new_with_struct_log_mode(opts, mode).unwrap()
}

/// Runs messages without a parent, each given as its depth and code, in one transaction and returns
/// their struct logs. The tracer is reset for the next transaction.
fn struct_logs_of_messages(tracer: &mut DebugInspector, messages: &[(u16, &[u8])]) -> Value {
    let spec = SpecId::OSAKA;
    let mut evm = Evm::<BaseEvmTypes>::new(
        spec,
        Default::default(),
        ethereum_tx_registry(spec),
        db_with(Vec::new()),
        Precompiles::base(spec),
    );
    evm.set_inspector(&mut *tracer);
    for &(depth, code) in messages {
        let mut message = MessageExt {
            depth,
            destination: CONTRACT,
            caller: CALLER,
            call_target: CONTRACT,
            code_address: CONTRACT,
            code: Bytecode::new_raw(code.to_vec().into()),
            gas_limit: 2_000_000,
            ..Default::default()
        };
        assert!(evm.execute_message(&mut message).unwrap().is_success());
    }
    drop(evm);
    let logs = match tracer {
        DebugInspector::Default(inspector, config) => serde_json::to_value(
            inspector.geth_builder().geth_traces(0, false, Bytes::new(), *config).struct_logs,
        ),
        DebugInspector::RawDefault(inspector) => serde_json::from_str(
            inspector.take_frame(&TxResult::<BaseEvmTypes>::default()).struct_logs.get(),
        ),
        _ => unreachable!(),
    };
    tracer.fuse().unwrap();
    logs.unwrap()
}

#[test]
fn a_second_root_replaces_the_first_roots_steps_and_storage() {
    let first = [call(op::CALL, WRITER, ALL_GAS), hex!("600260015500").to_vec()].concat();
    let second = [call(op::CALL, RETURNER, ALL_GAS), hex!("60075400").to_vec()].concat();
    let run = |mode, limit, include_first: bool| {
        let roots = [(0, &first[..]), (0, &second[..])];
        let roots = &roots[usize::from(!include_first)..];
        struct_logs_of_messages(&mut struct_logger(mode, limit), roots)
    };
    let expected = run(StructLogMode::Typed, None, false);
    for mode in [StructLogMode::Typed, StructLogMode::Raw] {
        assert_eq!(run(mode, None, true), expected);
    }
    for limit in (48..4_000).step_by(50) {
        assert_eq!(
            run(StructLogMode::Raw, Some(limit), true),
            run(StructLogMode::Typed, Some(limit), true),
            "{limit}"
        );
    }
}

#[test]
fn struct_logs_follow_every_call_of_a_batch() {
    // The calls access the storage of different contracts, since struct logs list all the slots of
    // a contract accessed so far.
    let first = call(op::CALL, WRITER, ALL_GAS);
    let second = [call(op::CALL, RETURNER, ALL_GAS), hex!("600260015500").to_vec()].concat();
    let roots = [(0, &first[..]), (0, &second[..])];
    // The calls of a batch start above depth zero without a parent.
    let batch = [(3, &first[..]), (3, &second[..])];

    // Roots replace each other, so these are the struct logs of one call each.
    let mut tracer = struct_logger(StructLogMode::Typed, None);
    let logs = [1, 2].map(|calls| struct_logs_of_messages(&mut tracer, &roots[..calls]));
    let mut expected =
        logs.iter().flat_map(|logs| logs.as_array().unwrap()).cloned().collect::<Vec<_>>();
    for log in &mut expected {
        log["depth"] = json!(log["depth"].as_u64().unwrap() + 3);
    }
    for mode in [StructLogMode::Typed, StructLogMode::Raw] {
        let mut tracer = struct_logger(mode, None);
        // Messages that follow a root are not part of its struct logs.
        let after_root = struct_logs_of_messages(&mut tracer, &[roots[1], batch[0]]);
        assert_eq!(after_root, logs[1], "{mode:?}");
        assert_eq!(struct_logs_of_messages(&mut tracer, &batch), json!(expected), "{mode:?}");
    }

    // The limit spans the calls.
    let json_len = |logs: &[Value]| logs.iter().map(|log| log.to_string().len()).sum::<usize>();
    for limit in (48..json_len(&expected) + 100).step_by(50) {
        let end = (0..expected.len()).find(|&end| json_len(&expected[..end]) > limit);
        let expected = json!(expected[..end.unwrap_or(expected.len())]);
        for mode in [StructLogMode::Typed, StructLogMode::Raw] {
            let mut tracer = struct_logger(mode, Some(limit as u64));
            let logs = struct_logs_of_messages(&mut tracer, &batch);
            assert_eq!(logs, expected, "{mode:?}, limit {limit}");
        }
    }
}

#[test]
fn struct_logs_of_a_batch_keep_the_storage_of_earlier_calls() {
    // The first call stores 2 in slot 1, the second call loads slot 7 of the same contract.
    let batch = [(1, &hex!("6002600155")[..]), (1, &hex!("600754")[..])];
    for mode in [StructLogMode::Typed, StructLogMode::Raw] {
        let logs = struct_logs_of_messages(&mut struct_logger(mode, None), &batch);
        let load = logs.as_array().unwrap().iter().find(|log| log["op"] == "SLOAD").unwrap();
        assert_eq!(
            load["storage"],
            json!({
                format!("{:#066x}", 1): format!("{:#066x}", 2),
                format!("{:#066x}", 7): format!("{:#066x}", 0),
            }),
            "{mode:?}"
        );
    }
}

/// Traces a transaction that runs `calls`, each given as its target and input, as an atomic batch:
/// one level below the transaction, without a parent and until one fails. [`CONTRACT`] has the
/// [`busy_code`].
fn trace_batch(
    tracer: &mut DebugInspector,
    spec: SpecId,
    calls: &[(TxKind, Bytes)],
) -> HandlerResult<Value> {
    let calls = calls.to_vec();
    let execute = move |host: &mut Evm<'_, BaseEvmTypes>| {
        let checkpoint = host.state().checkpoint();
        host.set_initial_call_depth(1);
        let mut gas = GasTracker::new(16_000_000);
        let mut stop = InstrStop::Stop;
        for (to, input) in &calls {
            let gas_limit = gas.remaining();
            let frame = prepare_initial_frame(host, CALLER, 0, *to, input, U256::ZERO, &mut gas)?;
            stop = execute_initial_frame(host, frame, &mut gas, gas_limit, 0)?.stop;
            if !stop.is_success() {
                let features = host.version().features;
                host.state_mut().rollback(checkpoint, features);
                break;
            }
        }
        host.set_initial_call_depth(0);
        Ok(TxResult::<BaseEvmTypes> { status: stop.is_success(), stop, ..Default::default() })
    };
    let mut evm = Evm::<BaseEvmTypes>::new(
        spec,
        Default::default(),
        TxRegistry::new().with_handler(
            0,
            TxEnvelope::as_legacy,
            handler(|_| Ok(()), move |req, ()| execute(req.host)),
        ),
        db_with(busy_code()),
        Precompiles::base(spec),
    );
    let tx = Recovered::new_unchecked(TxEnvelope::Legacy(TxLegacy::default()), CALLER);
    let result = evm.transact_with_inspector(&tx, &mut *tracer)?.detach();
    let block = *evm.block();
    let trace = tracer.get_trace(None, &tx, &block, &result, &mut InMemoryDB::default()).unwrap();
    Ok(serde_json::to_value(&trace).unwrap())
}

#[test]
fn struct_logs_of_an_atomic_batch() {
    let call = |target| (TxKind::Call(Address::with_last_byte(target)), Bytes::new());
    // The identity precompile runs no opcodes, and the call after the reverted one does not run.
    let calls =
        [(TxKind::Create, INIT_CODE.into()), call(4), call(NESTED), call(REVERTER), call(RETURNER)];
    let [typed, raw] = [StructLogMode::Typed, StructLogMode::Raw]
        .map(|mode| trace_batch(&mut struct_logger(mode, None), SpecId::OSAKA, &calls).unwrap());
    assert_eq!(raw, typed);
    assert_eq!(raw["failed"], true);

    let expected = [
        (2, "PUSH1 PUSH1 SSTORE PUSH1 PUSH1 RETURN"),
        (2, "PUSH1 PUSH1 PUSH1 PUSH1 PUSH1 PUSH1 GAS CALL"),
        (3, "PUSH1 PUSH1 SSTORE PUSH1 SLOAD POP STOP"),
        (2, "POP PUSH1 PUSH1 PUSH1 PUSH1 PUSH1 PUSH1 GAS CALL"),
        (3, "PUSH1 PUSH1 MSTORE PUSH1 PUSH1 RETURN"),
        (2, "POP STOP"),
        (2, "PUSH1 PUSH1 MSTORE PUSH1 PUSH1 REVERT"),
    ];
    let expected = expected
        .iter()
        .flat_map(|&(depth, ops)| ops.split(' ').map(move |op| json!([depth, op])))
        .collect::<Vec<_>>();
    let steps = raw["structLogs"].as_array().unwrap().iter();
    let steps = steps.map(|log| json!([log["depth"], log["op"]])).collect::<Vec<_>>();
    assert_eq!(steps, expected);
}

#[test]
fn the_byte_budget_spans_the_calls_of_a_batch() {
    let calls = [CONTRACT, Address::with_last_byte(RETURNER)]
        .map(|target| (TxKind::Call(target), Bytes::new()));
    // At Amsterdam, the state gas costs of creates are added to the struct logs at the end.
    for spec in [SpecId::OSAKA, SpecId::AMSTERDAM] {
        let run = |max_bytes| {
            let limits = TraceLimits::default()
                .set_max_recorded_bytes(max_bytes)
                .set_behavior(TraceLimitBehavior::Halt);
            let mut tracer = struct_logger(StructLogMode::Raw, None).with_limits(limits);
            trace_batch(&mut tracer, spec, &calls)
        };
        let full = run(None).unwrap();
        let logs = full["structLogs"].as_array().unwrap();
        let bytes = logs.iter().map(|log| log.to_string().len()).sum::<usize>();
        assert_eq!(run(Some(bytes)).unwrap(), full, "{spec:?}");
        assert_eq!(
            run(Some(bytes - 1)).unwrap_err().to_string(),
            "fatal error: trace recorded byte limit exceeded",
            "{spec:?}"
        );
    }
}

struct OverrideCreatedAddress;

impl Inspector<BaseEvmTypes> for OverrideCreatedAddress {
    fn create_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, BaseEvmTypes>,
        _message: &Message,
        result: &mut MessageResult,
    ) {
        result.created_address = Some(CONTRACT);
    }
}

#[test]
fn storage_tracks_the_account_that_ran_the_initcode() {
    let code =
        [hex!("6002600155").to_vec(), create(op::CREATE), hex!("60015400").to_vec()].concat();
    for mode in [StructLogMode::Typed, StructLogMode::Raw] {
        let frame = trace_with_hooks(
            &code,
            0,
            mode,
            None,
            (OverrideCreatedAddress, NoopInspector::default()),
            Precompiles::base(SpecId::OSAKA),
        );
        let stores = logs_of(&frame, "SSTORE");
        assert_eq!(stores[1]["depth"], 2);
        let slot = |key, value| json!({format!("{:#066x}", key): format!("{:#066x}", value)});
        assert_eq!(stores[1]["storage"], slot(7, 1));
        assert_eq!(logs_of(&frame, "SLOAD")[0]["storage"], slot(1, 2));
    }
}

struct RedirectStorage(Address);

impl Inspector<BaseEvmTypes> for RedirectStorage {
    fn create(
        &mut self,
        _interp: &mut Interpreter<'_, '_, BaseEvmTypes>,
        message: &mut Message,
    ) -> Option<MessageResult> {
        message.destination = self.0;
        None
    }

    fn call(
        &mut self,
        _interp: &mut Interpreter<'_, '_, BaseEvmTypes>,
        message: &mut Message,
    ) -> Option<MessageResult> {
        if message.destination == Address::with_last_byte(WRITER) {
            message.destination = self.0;
        }
        None
    }
}

#[test]
fn redirected_create_and_call_share_the_destination_storage() {
    let code = [create(op::CREATE), call(op::CALL, WRITER, ALL_GAS)].concat();
    for mode in [StructLogMode::Raw, StructLogMode::Typed] {
        let frame = trace_with_hooks(
            &code,
            0,
            mode,
            None,
            (NoopInspector::default(), RedirectStorage(Address::with_last_byte(0xb2))),
            Precompiles::base(SpecId::OSAKA),
        );
        let stores = logs_of(&frame, "SSTORE");
        assert_eq!(stores.len(), 2);
        assert_eq!(
            stores[1]["storage"],
            json!({
                format!("{:#066x}", 7): format!("{:#066x}", 1),
                format!("{:#066x}", 1): format!("{:#066x}", 2),
            }),
            "{mode:?}"
        );
    }
}

#[test]
fn cloning_a_raw_debug_inspector_starts_a_new_recording() {
    let config = GethDefaultTracingOptions { disable_stack: Some(true), ..Default::default() };
    let opts = GethDebugTracingOptions { config, ..Default::default() };
    let limit = TraceLimits::default().set_max_recorded_bytes(Some(128));
    let raw = DebugInspector::new_with_struct_log_mode(opts, StructLogMode::Raw)
        .unwrap()
        .with_limits(limit);
    let ctx = Context::mainnet().with_db(db_with(busy_code()));
    let mut first = ctx.clone().build_mainnet_with_inspector(raw);
    let tx = call_contract();
    let first_res = first.inspect_tx(tx.clone()).unwrap();
    let mut second = ctx.build_mainnet_with_inspector(first.inspector().try_clone().unwrap());
    let second_res = second.inspect_tx(tx).unwrap();
    let frame = |inspector: &mut DebugInspector, result: &evm2::TxResult| {
        let DebugInspector::RawDefault(raw) = inspector else { unreachable!() };
        assert!(raw.limit_exceeded());
        raw.take_frame(result)
    };
    let expected = frame(first.inspector(), &first_res.tx_result.result);
    assert_ne!(expected.struct_logs.get(), "[]");
    assert_eq!(
        frame(second.inspector(), &second_res.tx_result.result).struct_logs.get(),
        expected.struct_logs.get()
    );
}

#[derive(Default)]
struct SentryAfterCall {
    child_returned: bool,
}

impl Inspector<BaseEvmTypes> for SentryAfterCall {
    fn call_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, BaseEvmTypes>,
        message: &Message,
        _result: &mut MessageResult,
    ) {
        self.child_returned = message.depth == 1;
    }

    fn step_end(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        if core::mem::take(&mut self.child_returned) {
            interp.set_stop(InstrStop::ReentrancySentryOOG);
        }
    }
}

#[test]
fn call_stopped_after_its_child_has_zero_sentry_cost() {
    let code = call(op::CALL, RETURNER, SOME_GAS);
    let run = |mode| {
        trace_with_hooks(
            &code,
            0,
            mode,
            None,
            (SentryAfterCall::default(), NoopInspector::default()),
            Precompiles::base(SpecId::OSAKA),
        )
    };
    let raw = run(StructLogMode::Raw);
    assert_eq!(raw, run(StructLogMode::Typed));
    let call = logs_of(&raw, "CALL")[0];
    assert_eq!(call["gasCost"], 0);
    assert_eq!(call["error"], "out of gas: not enough gas for reentrancy sentry");
}

#[test]
fn raw_struct_logs_count_their_json_bytes() {
    let db = db_with(busy_code());
    let tx = call_contract();
    let limits = TraceLimits::default().set_max_recorded_bytes(Some(1 << 30));
    let opts = GethDebugTracingOptions::default();
    let inspector = DebugInspector::new_with_struct_log_mode(opts, StructLogMode::Raw)
        .unwrap()
        .with_limits(limits);
    let mut evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::OSAKA)
        .build_mainnet_with_inspector(inspector);
    let result = evm.inspect_tx(tx.clone()).unwrap();
    let (ctx, inspector) = evm.ctx_inspector();
    let block = *ctx.block();
    let DebugTrace::RawDefault(frame) =
        inspector.get_trace(None, &tx.envelope(), &block, &result.tx_result, ctx.db_mut()).unwrap()
    else {
        panic!("expected a raw frame")
    };
    let logs =
        serde_json::from_str::<Vec<&serde_json::value::RawValue>>(frame.struct_logs.get()).unwrap();
    assert!(logs.len() > 100);
    let json = logs.iter().map(|log| log.get().len()).sum::<usize>();
    assert_eq!(inspector.recorded_bytes(), json);
    inspector.fuse().unwrap();
    assert_eq!(inspector.recorded_bytes(), 0);
}

#[test]
fn default_frame_failed_follows_the_transaction_above_depth_zero() {
    // A top-level call above depth zero, such as a call of a batch transaction, hangs under an
    // empty root, so whether it failed comes from the transaction's outcome.
    let returns = hex!("602a60005260206000f3");
    let reverts = hex!("602a60005260206000fd");
    let halts = hex!("fe");
    for depth in [0, 1] {
        for mode in [StructLogMode::Typed, StructLogMode::Raw] {
            for (code, failed) in [(&returns[..], false), (&reverts[..], true), (&halts[..], true)]
            {
                let trace = trace_with_hooks(
                    code,
                    depth,
                    mode,
                    None,
                    (NoopInspector::default(), NoopInspector::default()),
                    Precompiles::base(SpecId::OSAKA),
                );
                assert_eq!(trace["failed"], failed, "depth {depth}, {mode:?}");
            }
        }
    }
}

#[test]
fn raw_stacks_match_typed_stacks_of_random_programs() {
    let mut rng = StdRng::seed_from_u64(7);
    let tx = call_contract();
    for max_depth in [4, 17, 40, 300] {
        // Each contract calls the next from the middle of its code, so that consecutive steps
        // move between frames with different stacks.
        let children = [0xb1, 0xb2, 0xb3];
        let mut db = db_with(random_stack_code(&mut rng, max_depth, Some(children[0])));
        for (index, &child) in children.iter().enumerate() {
            let code = random_stack_code(&mut rng, max_depth, children.get(index + 1).copied());
            db.insert_account_info(
                &Address::with_last_byte(child),
                AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
            );
        }
        let traced = assert_modes_match(&db, SpecId::OSAKA, &tx, max_depth <= 40);
        let logs = traced["structLogs"].as_array().unwrap();
        assert!(logs.iter().any(|log| log["depth"] == 4), "{max_depth}");
        let deepest = logs.iter().map(|log| log["stack"].as_array().unwrap().len()).max();
        assert!(deepest.is_some_and(|deepest| deepest >= max_depth), "{max_depth}");

        // The byte budget charges the stack the bytes it writes.
        let full = raw_logs_within(&db, &tx, 1 << 30);
        let unlimited = trace(&db, SpecId::OSAKA, &tx, Default::default(), StructLogMode::Raw);
        let unlimited =
            serde_json::from_str::<BTreeMap<String, Box<serde_json::value::RawValue>>>(&unlimited);
        assert_eq!(unlimited.unwrap()["structLogs"].get(), format!("[{}]", full.join(",")));
        let len = full.iter().map(String::len).sum::<usize>();
        for bytes in [0, len / 3, len - 1, len] {
            let mut left = bytes;
            let fits = full
                .iter()
                .take_while(|log| left.checked_sub(log.len()).map(|rest| left = rest).is_some())
                .count();
            assert_eq!(raw_logs_within(&db, &tx, bytes), full[..fits], "{max_depth} {bytes}");
        }
    }
}

/// Returns code that runs random stack operations on up to `max_depth` words, calls `child` in
/// between if given, and stops.
fn random_stack_code(rng: &mut StdRng, max_depth: usize, child: Option<u8>) -> Vec<u8> {
    let mut code = Vec::new();
    let mut depth = 0;
    for step in 0..400 {
        if step == 200
            && let Some(child) = child
        {
            // The call pushes seven words and pops the one it leaves.
            code.extend(call(op::CALL, child, ALL_GAS));
        }
        match rng.random_range(0..8) {
            0 | 1 if depth < max_depth => {
                // `PUSH0` to `PUSH32`, so that every hex length occurs.
                let len = rng.random_range(0..33);
                code.push(op::PUSH0 + len as u8);
                code.extend((0..len).map(|_| rng.random::<u8>()));
                depth += 1;
            }
            2 if depth > 0 => {
                code.push(op::POP);
                depth -= 1;
            }
            3 if depth >= 2 => {
                code.push([op::ADD, op::MUL, op::SUB, op::XOR, op::LT][rng.random_range(0..5)]);
                depth -= 1;
            }
            4 if depth > 0 && depth < max_depth => {
                code.push(op::DUP1 + rng.random_range(0..depth.min(16)) as u8);
                depth += 1;
            }
            5 if depth >= 2 => {
                code.push(op::SWAP1 + rng.random_range(0..(depth - 1).min(16)) as u8)
            }
            6 if depth > 0 => code.push([op::NOT, op::ISZERO][rng.random_range(0..2)]),
            _ => code.push(op::JUMPDEST),
        }
    }
    // Fill the stack, so that every program reaches its maximum depth.
    code.resize(code.len() + max_depth - depth, op::PUSH0);
    code.push(op::STOP);
    code
}

/// Returns the raw struct logs of `tx` under a byte budget of `bytes`, one string for each.
fn raw_logs_within(db: &InMemoryDB, tx: &TxEnv, bytes: usize) -> Vec<String> {
    let opts = GethDebugTracingOptions::default();
    let limits = TraceLimits::default().set_max_recorded_bytes(Some(bytes));
    let inspector = DebugInspector::new_with_struct_log_mode(opts, StructLogMode::Raw)
        .unwrap()
        .with_limits(limits);
    let mut evm = Context::mainnet()
        .with_db(db.clone())
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::OSAKA)
        .build_mainnet_with_inspector(inspector);
    let result = evm.inspect_tx(tx.clone()).unwrap();
    let (ctx, inspector) = evm.ctx_inspector();
    let block = *ctx.block();
    let DebugTrace::RawDefault(frame) =
        inspector.get_trace(None, &tx.envelope(), &block, &result.tx_result, ctx.db_mut()).unwrap()
    else {
        panic!("expected a raw frame")
    };
    let logs =
        serde_json::from_str::<Vec<&serde_json::value::RawValue>>(frame.struct_logs.get()).unwrap();
    logs.iter().map(|log| log.get().to_owned()).collect()
}

/// Counts step callbacks, and requests the steps it is given independently of the tracer.
struct StepHookCounter {
    steps: OpcodeSet,
    count: u64,
}

impl Inspector<BaseEvmTypes> for StepHookCounter {
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::new().with_steps(self.steps)
    }

    fn step(&mut self, _interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        self.count += 1;
    }
}

/// Traces a transaction to each of `roots` with the raw struct logger next to a counter that
/// requests `counter_steps`, and returns the trace of the last root, the number of step callbacks
/// and the steps the logger requests at the end. Asserts that the logger requests every step again
/// after it is fused.
fn trace_with_step_count(
    db: &InMemoryDB,
    spec: SpecId,
    roots: &[Address],
    config: GethDefaultTracingOptions,
    limits: TraceLimits,
    counter_steps: OpcodeSet,
) -> (Value, u64, OpcodeSet) {
    let opts = GethDebugTracingOptions { config, ..Default::default() };
    let inspector = DebugInspector::new_with_struct_log_mode(opts, StructLogMode::Raw)
        .unwrap()
        .with_limits(limits);
    let mut inspectors = (inspector, StepHookCounter { steps: counter_steps, count: 0 });
    let mut evm = Context::mainnet()
        .with_db(db.clone())
        .modify_cfg_chained(|cfg| cfg.spec = spec)
        .build_mainnet_with_inspector(&mut inspectors);
    let mut traced = None;
    for &root in roots {
        let tx = TxEnv { kind: TxKind::Call(root), ..call_contract() };
        let result = evm.inspect_tx(tx.clone()).unwrap();
        traced = Some((tx, result));
    }
    let (tx, result) = traced.unwrap();
    let (ctx, (inspector, counter)) = evm.ctx_inspector();
    let block = *ctx.block();
    let steps = Inspector::<BaseEvmTypes>::inspector_config(inspector).steps();
    let trace =
        inspector.get_trace(None, &tx.envelope(), &block, &result.tx_result, ctx.db_mut()).unwrap();
    let trace = serde_json::to_value(trace).unwrap();
    inspector.fuse().unwrap();
    assert_eq!(Inspector::<BaseEvmTypes>::inspector_config(inspector).steps(), OpcodeSet::ALL);
    (trace, counter.count, steps)
}

#[test]
fn raw_struct_logs_stop_requesting_steps_after_recording_limits() {
    // The transaction calls a contract that loops until it runs out of gas.
    let db = db_with(call(op::CALL, LOOPER, ALL_GAS));
    for (config, limits, steps) in [
        (
            GethDefaultTracingOptions { limit: Some(1), ..Default::default() },
            TraceLimits::default(),
            OpcodeSet::EMPTY,
        ),
        (
            GethDefaultTracingOptions::default(),
            TraceLimits::default().set_max_recorded_bytes(Some(0)),
            OpcodeSet::EMPTY,
        ),
        // A halting budget needs the hooks that halt.
        (
            GethDefaultTracingOptions { limit: Some(1), ..Default::default() },
            TraceLimits::default()
                .set_max_recorded_bytes(Some(1 << 30))
                .set_behavior(TraceLimitBehavior::Halt),
            OpcodeSet::ALL,
        ),
    ] {
        let run =
            |steps| trace_with_step_count(&db, SpecId::OSAKA, &[CONTRACT], config, limits, steps);
        let (trace, count, requested) = run(OpcodeSet::EMPTY);
        let (forced, forced_count, _) = run(OpcodeSet::ALL);
        assert_eq!(trace, forced);
        assert_eq!(requested, steps);
        // The logger is not asked for steps once the callee starts, only for the 8 of its caller
        // up to the call.
        if steps == OpcodeSet::EMPTY {
            assert_eq!(count, 8);
            assert!(count < forced_count);
        } else {
            assert_eq!(count, forced_count);
        }
    }
}

#[test]
fn raw_struct_logs_count_steps_while_a_pending_create_can_clear_the_budget() {
    // The first root creates a contract whose init code calls the looper.
    let init = call(op::CALL, LOOPER, LITTLE_GAS);
    let create = [op::PUSH1, 0, op::MSTORE, op::PUSH1, 17, op::PUSH1, 15, op::PUSH1, 0, op::CREATE];
    let db = db_with([&[op::PUSH17][..], &init, &create].concat());
    let roots = [CONTRACT, Address::with_last_byte(RETURNER)];
    let run = |roots, config, limits, steps| {
        trace_with_step_count(&db, SpecId::AMSTERDAM, roots, config, limits, steps).0
    };
    let len = |logs: &[Value]| logs.iter().map(|log| log.to_string().len()).sum::<usize>();

    let options = GethDefaultTracingOptions::default();
    let first = run(&roots[..1], options, TraceLimits::default(), OpcodeSet::ALL);
    let first = first["structLogs"].as_array().unwrap();
    let second = run(&roots[1..], options, TraceLimits::default(), OpcodeSet::ALL);
    let call = first.iter().position(|log| log["op"] == "CALL").unwrap();
    let through = len(&first[..call]);

    // The budget omits the CALL of the init code, which is past the geth limit once the CREATE
    // has its state gas cost. That clears the budget, with room for a log of the second root.
    let config = GethDefaultTracingOptions { limit: Some(through as u64 - 1), ..options };
    let budget = through + len(&second["structLogs"].as_array().unwrap()[..1]);
    let limits = TraceLimits::default().set_max_recorded_bytes(Some(budget));
    // The looper uses up the capture limit either way, so the second root records nothing.
    let forced = run(&roots, config, limits, OpcodeSet::ALL);
    assert_eq!(forced["structLogs"], json!([]));
    assert_eq!(run(&roots, config, limits, OpcodeSet::EMPTY), forced);
}

/// Asserts that the call trace JSON entry points write the bytes of the typed builders.
fn assert_call_trace_json_matches_the_builders<E>(
    inspector: &TracingInspector,
    tx_result: &TxResultExt<E>,
) {
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    for config in [
        CallConfig::default(),
        CallConfig::default().with_log(),
        CallConfig::default().only_top_call(),
    ] {
        let expected = inspector.geth_builder().geth_call_traces_with_result_gas(config, tx_result);
        assert_eq!(
            text(inspector.geth_call_trace_json(config, tx_result)),
            text(serde_json::to_vec(&expected).unwrap())
        );
    }
    let gas = tx_result.tx_gas_used();
    let expected = inspector
        .clone()
        .into_parity_builder()
        .with_transaction_gas_used(gas)
        .into_transaction_traces();
    assert_eq!(
        text(inspector.clone().into_parity_call_trace_json(gas)),
        text(serde_json::to_vec(&expected).unwrap())
    );
}

#[test]
fn call_trace_json_matches_the_builders() {
    for spec in [SpecId::CANCUN, SpecId::AMSTERDAM] {
        let logging =
            [vec![op::PUSH1, 0, op::PUSH1, 0, op::LOG0], call(op::CALL, RETURNER, ALL_GAS)]
                .concat();
        for code in [call(op::CALL, RETURNER, ALL_GAS), logging, busy_code(), vec![op::INVALID]] {
            let config = TracingInspectorConfig::default_parity().record_logs();
            let mut evm = Context::mainnet()
                .with_db(db_with(code))
                .modify_cfg_chained(|cfg| cfg.spec = spec)
                .build_mainnet_with_inspector(TracingInspector::new(config));
            let result = evm.inspect_tx(call_contract()).unwrap();
            assert_call_trace_json_matches_the_builders(&evm.inspector, &result.tx_result.result);
        }
    }
}

#[test]
fn call_trace_json_matches_the_builders_for_edited_success_trees() {
    let precompile = call(op::CALL, 4, ALL_GAS);
    // Frames 1 to 6: a static call, a call with two nested calls, a delegate call and a call code.
    let calls = [
        call(op::STATICCALL, RETURNER, ALL_GAS),
        call(op::CALL, NESTED, ALL_GAS),
        call(op::DELEGATECALL, WRITER, ALL_GAS),
        call(op::CALLCODE, RETURNER, ALL_GAS),
    ]
    .concat();
    let edits: [fn(&mut Vec<CallTraceNode>); 10] = [
        // unedited.
        |_| {},
        // values around u64.
        |nodes| {
            nodes[2].trace.value = U256::MAX;
            nodes[5].trace.value = U256::from(u64::MAX) + U256::from(1);
            nodes[6].trace.value = U256::from(u64::MAX);
        },
        // swapped child lists.
        |nodes| nodes[0].children.swap(0, 1),
        // parent link elsewhere.
        |nodes| nodes[4].parent = Some(0),
        // selfdestruct.
        |nodes| {
            nodes[3].trace.selfdestruct = Some(Box::new(SelfdestructTrace {
                address: Some(CONTRACT),
                refund_target: Some(CALLER),
                transferred_value: Some(U256::from(1)),
            }));
        },
        // create.
        |nodes| nodes[3].trace.kind = CallKind::Create,
        // auth call.
        |nodes| nodes[3].trace.kind = CallKind::AuthCall,
        // orphan frame.
        |nodes| {
            nodes[2].children.pop();
        },
        // revert status.
        |nodes| nodes[3].trace.status = Some(InstrStop::Revert),
        // failure without status.
        |nodes| {
            nodes[4].trace.success = false;
            nodes[4].trace.output = hex!(
                "08c379a0000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000017800000000000000000000000000000000000000000000000000000000000000"
            )
            .into();
        },
    ];
    // The Parity builder leaves out the precompile call. It does not support edited child lists
    // around it.
    for (code, edits) in [(calls.clone(), &edits[..]), ([calls, precompile].concat(), &edits[..1])]
    {
        for &edit in edits {
            let inspector = TracingInspector::new(TracingInspectorConfig::default_parity());
            let mut evm = Context::mainnet()
                .with_db(db_with(code.clone()))
                .modify_cfg_chained(|cfg| cfg.spec = SpecId::CANCUN)
                .build_mainnet_with_inspector(inspector);
            let result = evm.inspect_tx(call_contract()).unwrap();
            edit(evm.inspector.traces_mut().nodes_mut());
            assert_call_trace_json_matches_the_builders(&evm.inspector, &result.tx_result.result);
        }
    }
}

#[test]
fn standalone_json_matches_the_typed_frame_on_reuse() {
    let tx = call_contract();
    for spec in [SpecId::CANCUN, SpecId::AMSTERDAM] {
        let all = GethDefaultTracingOptions {
            enable_memory: Some(true),
            enable_return_data: Some(true),
            ..Default::default()
        };
        // The limit cuts the logs to none, to one log, and in the middle of the trace.
        for config in [
            all,
            GethDefaultTracingOptions { disable_stack: Some(true), ..all },
            GethDefaultTracingOptions { limit: Some(1), ..all },
            GethDefaultTracingOptions { limit: Some(5_000), ..all },
        ] {
            let mut recorder = RawStructLogInspector::new(config);
            let mut buffer = Vec::new();
            for code in [busy_code(), vec![], vec![op::INVALID], busy_code()] {
                let db = db_with(code);
                let expected: Value =
                    serde_json::from_str(&trace(&db, spec, &tx, config, StructLogMode::Typed))
                        .unwrap();
                buffer = recorder
                    .trace_transaction_json(&mut evm(db, spec), &tx.envelope(), buffer)
                    .unwrap();
                assert_eq!(serde_json::from_slice::<Value>(&buffer).unwrap(), expected);
            }
        }
    }
}

#[test]
fn standalone_json_follows_the_byte_budget_and_recovers_from_a_halt() {
    let db = db_with(busy_code());
    let tx = call_contract();
    let limits = |bytes, behavior| {
        TraceLimits::default().set_max_recorded_bytes(Some(bytes)).set_behavior(behavior)
    };
    let mut recorder = RawStructLogInspector::new(Default::default());
    let mut buffer = Vec::new();
    for bytes in [0, 100, 5_000, 1 << 30] {
        recorder.set_limits(limits(bytes, TraceLimitBehavior::Skip));
        buffer = recorder
            .trace_transaction_json(&mut evm(db.clone(), SpecId::OSAKA), &tx.envelope(), buffer)
            .unwrap();
        let expected =
            format!(r#"{{"structLogs":[{}]"#, raw_logs_within(&db, &tx, bytes).join(","));
        assert!(String::from_utf8(buffer.clone()).unwrap().starts_with(&expected), "{bytes}");
    }

    // A halt leaves the recorder usable as an inspector of the next transaction.
    recorder.set_limits(limits(100, TraceLimitBehavior::Halt));
    let mut halted = evm(db.clone(), SpecId::OSAKA);
    assert!(recorder.trace_transaction_json(&mut halted, &tx.envelope(), buffer).is_err());
    recorder.set_limits(limits(1 << 30, TraceLimitBehavior::Halt));
    let result = evm(db.clone(), SpecId::OSAKA)
        .transact_with_inspector(&tx.envelope(), &mut recorder)
        .unwrap()
        .discard();
    let typed = trace(&db, SpecId::OSAKA, &tx, Default::default(), StructLogMode::Typed);
    assert_eq!(
        serde_json::to_value(recorder.take_frame(&result)).unwrap(),
        serde_json::from_str::<Value>(&typed).unwrap()
    );
}

/// The base config with `SLOAD` replaced by `ORIGIN`, which pushes the caller without popping the
/// key.
struct OriginSloadConfig;

impl EvmConfig<BaseEvmTypes> for OriginSloadConfig {
    const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
    const OPCODE_CONFIG: &'static OpcodeConfig<BaseEvmTypes> = &{
        let mut config =
            OpcodeConfig::<BaseEvmTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
        config.set_instruction::<instr::origin<BaseEvmTypes>>(op::SLOAD, 100);
        config
    };
}

#[test]
fn standalone_json_reads_the_storage_of_a_replaced_sload_from_the_database() {
    let mut db = db_with(vec![op::PUSH1, 5, op::SLOAD, op::STOP]);
    db.insert_account_storage(&CONTRACT, &U256::from(5), &U256::from(0xdead_beef_u64));
    let tx = call_contract();
    let config = GethDefaultTracingOptions::default();
    let custom_evm = || {
        Evm::<BaseEvmTypes>::new_with_execution_config(
            ExecutionConfig::for_config::<OriginSloadConfig>(),
            SpecId::OSAKA,
            *Context::mainnet().block(),
            ethereum_tx_registry(SpecId::OSAKA),
            db.clone(),
            Precompiles::base(SpecId::OSAKA),
        )
    };

    let mut recorder = RawStructLogInspector::new(config);
    let result =
        custom_evm().transact_with_inspector(&tx.envelope(), &mut recorder).unwrap().discard();
    let expected = serde_json::to_value(recorder.take_frame(&result)).unwrap();
    let sload = logs_of(&expected, "SLOAD")[0];
    assert_eq!(
        sload["storage"].as_object().unwrap().values().next().unwrap(),
        &json!(format!("{:#066x}", 0xdead_beef_u64))
    );

    let mut recorder = RawStructLogInspector::new(config);
    let json = recorder.trace_transaction_json(&mut custom_evm(), &tx.envelope(), Vec::new());
    assert_eq!(serde_json::from_slice::<Value>(&json.unwrap()).unwrap(), expected);
}

fn evm(db: InMemoryDB, spec: SpecId) -> Evm<'static, BaseEvmTypes> {
    Evm::new(
        spec,
        *Context::mainnet().block(),
        ethereum_tx_registry(spec),
        db,
        Precompiles::base(spec),
    )
}
