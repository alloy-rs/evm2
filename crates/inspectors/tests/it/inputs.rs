//! Recording inputs is optional and does not affect execution.

use crate::utils::{AccountInfo, Bytecode, SpecId, TransactTo, TxEnv};
use alloy_primitives::{Address, Bytes, U256, bytes, hex};
use alloy_rpc_types_trace::{
    geth::{CallConfig, GethDebugTracingOptions},
    parity::TraceType,
};
use evm2::{
    BaseEvmConfig, BaseEvmTypes, Evm, EvmConfig, ExecutionConfig, Inspector, OpcodeConfig,
    Precompiles,
    constants::CALL_DEPTH_LIMIT,
    ethereum::ethereum_tx_registry,
    evm::{InMemoryDB, precompile::PrecompileOutput},
    interpreter::{
        GasInstructionCx, GasTracker, Hookable, Hooked, Hooks, Host, InstrStop, Message,
        MessageExt, MessageKind, instructions::jumpdest, opcode::op,
    },
    precompiles::{Precompile, PrecompileId},
};
use evm2_inspectors::{
    access_list::AccessListInspector,
    opcode::OpcodeGasInspector,
    otterscan::InternalOperationsInspector,
    tracing::{
        DebugInspector, TraceLimitBehavior, TraceLimits, TracingInspector, TracingInspectorConfig,
        types::{CallTrace, CallTraceStepExtra},
    },
    transfer::TransferInspector,
};

/// A single `CALL` passing 64 KiB of memory as calldata, which evm2 copies into a
/// separate input buffer for the child message.
///
/// `PUSH0 PUSH0 PUSH3 0x010000 PUSH0 PUSH0 PUSH1 0x43 PUSH2 0xffff CALL STOP`
const ONE_BIG_CALL: &[u8] = &hex!("5f5f620100005f5f604361fffff100");
const TWO_BIG_CALLS: &[u8] = &hex!("5f5f620100005f5f604361fffff15f5f620100005f5f604361fffff100");
const BIG_CALL_INPUT_LEN: usize = 65536;

/// Runs `code` with the given config, calling into a `STOP`-only child at `0x43`.
fn inspect(code: &[u8], config: TracingInspectorConfig) -> TracingInspector {
    inspect_with_data(code, Bytes::new(), config)
}

/// As [`inspect`], with `data` as the transaction calldata.
fn inspect_with_data(code: &[u8], data: Bytes, config: TracingInspectorConfig) -> TracingInspector {
    let (inspector, completed) = inspect_with_limits(code, data, config, TraceLimits::default());
    assert!(completed);
    inspector
}

fn inspect_with_limits(
    code: &[u8],
    data: Bytes,
    config: TracingInspectorConfig,
    limits: TraceLimits,
) -> (TracingInspector, bool) {
    let target = Address::with_last_byte(0x42);
    let mut db = InMemoryDB::default();
    for (address, code) in [(target, code), (Address::with_last_byte(0x43), &hex!("00")[..])] {
        db.insert_account_info(
            &address,
            AccountInfo::default().with_code(Bytecode::new_raw(code.to_vec().into())),
        );
    }
    let mut inspector = TracingInspector::new(config).with_limits(limits);
    let mut evm = Evm::<BaseEvmTypes>::new(
        SpecId::PRAGUE,
        Default::default(),
        ethereum_tx_registry(SpecId::PRAGUE),
        db,
        Precompiles::base(SpecId::PRAGUE),
    );
    evm.set_inspector(&mut inspector);
    let tx = TxEnv::builder()
        .gas_limit(1_000_000)
        .kind(TransactTo::Call(target))
        .data(data)
        .build_fill();
    let completed = evm.transact(&tx.envelope()).is_ok();
    drop(evm);
    (inspector, completed)
}

#[test]
fn child_and_transaction_inputs_are_optional() {
    for record_inputs in [false, true] {
        let inspector = inspect_with_data(
            ONE_BIG_CALL,
            Bytes::from_static(&[1, 2, 3, 4]),
            TracingInspectorConfig::none().set_record_inputs(record_inputs),
        );
        let nodes = inspector.traces().nodes();
        assert_eq!(nodes.len(), 2);
        assert!(nodes.iter().all(|node| node.trace.success));
        assert_eq!(nodes[0].trace.data.len(), if record_inputs { 4 } else { 0 });
        assert_eq!(nodes[1].trace.data.len(), if record_inputs { BIG_CALL_INPUT_LEN } else { 0 });
    }
}

#[test]
fn creation_input_is_optional() {
    // Store init code that returns one byte of runtime code, then CREATE with those 10 bytes.
    let code = hex!("6960fe5f5360015ff300005f52600a60165ff000");
    for record_inputs in [false, true] {
        let inspector =
            inspect(&code, TracingInspectorConfig::none().set_record_inputs(record_inputs));
        let nodes = inspector.traces().nodes();
        assert_eq!(nodes.len(), 2);
        let trace = &nodes[1].trace;
        assert!(trace.kind.is_any_create());
        assert!(trace.success);
        assert_eq!(trace.output.as_ref(), &[0xfe]);
        assert_eq!(trace.data.len(), if record_inputs { 10 } else { 0 });
    }
}

#[test]
fn disabling_recording_preserves_calldata_execution() {
    // Return the first calldata word.
    let code = hex!("5f355f5260205ff3");
    let data = Bytes::from(vec![7; 32]);
    for record_inputs in [false, true] {
        let inspector = inspect_with_data(
            &code,
            data.clone(),
            TracingInspectorConfig::none().set_record_inputs(record_inputs),
        );
        let trace = &inspector.traces().nodes()[0].trace;
        assert!(trace.success);
        assert_eq!(trace.output, data);
        assert_eq!(trace.data.len(), if record_inputs { 32 } else { 0 });
    }
}

#[test]
fn byte_budget_skips_child_input_and_preserves_execution() {
    let config = TracingInspectorConfig::none().set_record_inputs(true);
    for limit in [BIG_CALL_INPUT_LEN - 1, BIG_CALL_INPUT_LEN] {
        let (mut inspector, completed) = inspect_with_limits(
            ONE_BIG_CALL,
            Bytes::new(),
            config,
            TraceLimits::default().set_max_recorded_bytes(Some(limit)),
        );
        assert!(completed);
        assert_eq!(inspector.recorded_bytes(), if limit == BIG_CALL_INPUT_LEN { limit } else { 0 });
        assert_eq!(inspector.limit_exceeded(), limit < BIG_CALL_INPUT_LEN);
        assert_eq!(
            inspector.traces().nodes()[1].trace.data.len(),
            if limit == BIG_CALL_INPUT_LEN { BIG_CALL_INPUT_LEN } else { 0 },
        );
        inspector.fuse();
        assert_eq!(inspector.recorded_bytes(), 0);
        assert!(!inspector.limit_exceeded());
    }
}

#[test]
fn byte_budget_can_halt_execution() {
    let (inspector, completed) = inspect_with_limits(
        ONE_BIG_CALL,
        Bytes::new(),
        TracingInspectorConfig::none().set_record_inputs(true),
        TraceLimits::default()
            .set_max_recorded_bytes(Some(BIG_CALL_INPUT_LEN - 1))
            .set_behavior(TraceLimitBehavior::Halt),
    );
    assert!(!completed);
    assert!(inspector.limit_exceeded());
    assert_eq!(inspector.recorded_bytes(), 0);
}

/// Makes a call and ignores its error.
fn ignore_error(host: &mut Evm<'_, BaseEvmTypes>, parent_depth: u16) {
    let mut child = MessageExt {
        kind: MessageKind::Call,
        depth: parent_depth + 1,
        input: Bytes::from_static(&[0]).into(),
        ..Default::default()
    };
    assert!(host.execute_message(&mut child).is_err());
}

/// A hook that runs [`ignore_error`] and, with `END`, ends the frame.
struct IgnoreError<const END: bool>;

impl<I: Hookable<BaseEvmTypes>, const END: bool> Hooks<BaseEvmTypes, I> for IgnoreError<END> {
    const HOOKED: bool = true;

    fn before(
        cx: &mut GasInstructionCx<'_, '_, '_, BaseEvmTypes>,
        _: &mut I::Inputs,
    ) -> evm2::interpreter::Result {
        let depth = cx.state.message().depth;
        ignore_error(cx.state.host(), depth);
        if END { Err(InstrStop::Stop) } else { Ok(()) }
    }
}

const IGNORE_ERROR: u8 = 0xb0;
const IGNORE_ERROR_AND_END: u8 = 0xb1;

/// The base config with two no-ops that run [`IgnoreError`].
struct IgnoreErrorConfig;

impl EvmConfig<BaseEvmTypes> for IgnoreErrorConfig {
    const BASE_SPEC_ID: SpecId = SpecId::PRAGUE;
    const OPCODE_CONFIG: &'static OpcodeConfig<BaseEvmTypes> = &{
        type IgnoreErrorOp<const END: bool> = Hooked<jumpdest<BaseEvmTypes>, IgnoreError<END>>;
        let mut config =
            OpcodeConfig::<BaseEvmTypes>::base::<BaseEvmConfig<{ SpecId::PRAGUE as u32 }>>();
        config.set_instruction::<IgnoreErrorOp<false>>(IGNORE_ERROR, 1);
        config.set_instruction::<IgnoreErrorOp<true>>(IGNORE_ERROR_AND_END, 1);
        config
    };
}

#[test]
fn byte_budget_halts_an_execution_that_ignores_the_error() {
    let target = Address::with_last_byte(0x42);
    let precompile = Address::with_last_byte(0x43);
    for opcode in [IGNORE_ERROR, IGNORE_ERROR_AND_END] {
        let code = Bytes::from(vec![opcode, op::PUSH0, op::PUSH0, op::LOG0, op::STOP]);
        for (kind, data) in [
            (TransactTo::Call(target), Bytes::new()),
            (TransactTo::Create, code.clone()),
            (TransactTo::Call(precompile), Bytes::new()),
        ] {
            for only_top_call in [false, true] {
                let mut db = InMemoryDB::default();
                db.insert_account_info(
                    &target,
                    AccountInfo::default().with_code(Bytecode::new_raw(code.clone())),
                );
                let mut precompiles = Precompiles::base(SpecId::PRAGUE);
                precompiles.as_map_mut().insert(Precompile::new(
                    precompile,
                    PrecompileId::custom("IGNORE_ERROR"),
                    |host: &mut Evm<'_, BaseEvmTypes>, message: &Message, _gas: &mut GasTracker| {
                        ignore_error(host, message.depth);
                        Ok(PrecompileOutput::new(Bytes::new()))
                    },
                ));
                let mut evm = Evm::<BaseEvmTypes>::new_with_execution_config(
                    ExecutionConfig::for_config::<IgnoreErrorConfig>(),
                    SpecId::PRAGUE,
                    Default::default(),
                    ethereum_tx_registry(SpecId::PRAGUE),
                    db,
                    precompiles,
                );
                let config =
                    CallConfig { only_top_call: Some(only_top_call), with_log: Some(true) };
                let mut inspector =
                    DebugInspector::new(GethDebugTracingOptions::call_tracer(config))
                        .unwrap()
                        .with_limits(
                            TraceLimits::default()
                                .set_max_recorded_bytes(Some(0))
                                .set_behavior(TraceLimitBehavior::Halt),
                        );
                let tx = TxEnv::builder().gas_limit(100_000).kind(kind).data(data.clone());
                let error = evm
                    .transact_with_inspector(&tx.build_fill().envelope(), &mut inspector)
                    .err()
                    .unwrap();
                assert_eq!(error.to_string(), "fatal error: trace recorded byte limit exceeded");
                // Neither the frame's log nor its result is recorded.
                let DebugInspector::CallTracer(inspector, _) = inspector else { unreachable!() };
                for node in inspector.traces().nodes() {
                    assert!(node.logs.is_empty());
                    assert_eq!(node.trace.status, None);
                }
            }
        }
    }
}

#[test]
fn halting_in_a_child_step_completes_the_parent_call_step() {
    let config = |opcodes: &[u8]| TracingInspectorConfig {
        record_opcodes_filter: Some(opcodes.iter().copied().collect()),
        ..TracingInspectorConfig::none().set_steps(true)
    };
    let unlimited = inspect(ONE_BIG_CALL, config(&[op::CALL]));
    // The budget holds the `CALL`, but not the `STOP` of its child.
    let (halted, completed) = inspect_with_limits(
        ONE_BIG_CALL,
        Bytes::new(),
        config(&[op::CALL, op::STOP]),
        TraceLimits::default()
            .set_max_recorded_bytes(Some(unlimited.recorded_bytes()))
            .set_behavior(TraceLimitBehavior::Halt),
    );
    assert!(!completed);
    let [unlimited, halted] = [&unlimited, &halted].map(|inspector| {
        let nodes = inspector.traces().nodes();
        assert_eq!(nodes[0].trace.steps.len(), 1);
        assert!(nodes[1].trace.steps.is_empty());
        &nodes[0].trace.steps[0]
    });
    assert_eq!(halted.gas_cost, unlimited.gas_cost);
    assert_eq!(halted.status, Some(InstrStop::FatalExternalError));
}

#[test]
fn byte_budget_stops_retaining_later_child_inputs() {
    let (inspector, completed) = inspect_with_limits(
        TWO_BIG_CALLS,
        Bytes::new(),
        TracingInspectorConfig::none().set_record_inputs(true),
        TraceLimits::default().set_max_recorded_bytes(Some(BIG_CALL_INPUT_LEN)),
    );
    assert!(completed);
    assert!(inspector.limit_exceeded());
    assert_eq!(inspector.recorded_bytes(), BIG_CALL_INPUT_LEN);
    let nodes = inspector.traces().nodes();
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[1].trace.data.len(), BIG_CALL_INPUT_LEN);
    assert!(nodes[2].trace.data.is_empty());
}

/// Returns the bytes the budget charges for recording one step without stack snapshots.
fn step_record_bytes(config: TracingInspectorConfig) -> usize {
    let (inspector, completed) =
        inspect_with_limits(&hex!("00"), Bytes::new(), config, TraceLimits::default());
    assert!(completed);
    assert_eq!(inspector.traces().nodes()[0].trace.steps.len(), 1);
    inspector.recorded_bytes()
}

#[test]
fn byte_budget_counts_memory_snapshots() {
    // MSTORE expands memory to 32 bytes, so the STOP step takes a 32-byte snapshot.
    let code = hex!("60015f5200");
    let config = TracingInspectorConfig::none().steps().memory_snapshots();
    let step = step_record_bytes(config);
    let (inspector, completed) = inspect_with_limits(
        &code,
        Bytes::new(),
        config,
        TraceLimits::default().set_max_recorded_bytes(Some(4 * step + 31)),
    );
    assert!(completed);
    assert!(inspector.limit_exceeded());
    assert_eq!(inspector.recorded_bytes(), 4 * step);
}

#[test]
fn byte_budget_covers_immediates_and_memory_deltas() {
    let code = hex!("60015f5200");
    // The PUSH1 immediate is charged after the first step, the MSTORE delta after the third. The
    // PUSH1 step record also boxes its immediate.
    for (config, steps, boxed, extra) in [
        (
            TracingInspectorConfig::none().steps().record_immediate_bytes(),
            1,
            size_of::<CallTraceStepExtra>(),
            0,
        ),
        (TracingInspectorConfig::none().steps().set_step_deltas(true), 3, 0, 31),
    ] {
        let step = step_record_bytes(config);
        let (inspector, completed) = inspect_with_limits(
            &code,
            Bytes::new(),
            config,
            TraceLimits::default().set_max_recorded_bytes(Some(steps * step + boxed + extra)),
        );
        assert!(completed);
        assert!(inspector.limit_exceeded());
        assert_eq!(inspector.recorded_bytes(), steps * step + boxed);
    }
}

#[test]
fn byte_budget_counts_the_boxed_cost_of_a_creation() {
    // A CREATE boxes its cost with the gas it forwards. Its empty initcode runs no steps.
    let config = TracingInspectorConfig::none().steps();
    let inspector = inspect(&hex!("5f5f5ff000"), config);
    assert_eq!(
        inspector.recorded_bytes(),
        5 * step_record_bytes(config) + size_of::<CallTraceStepExtra>()
    );
}

#[test]
fn byte_budget_counts_steps_and_stack_snapshots() {
    let code = hex!("60015f5200");
    for config in [
        TracingInspectorConfig::none().steps(),
        TracingInspectorConfig::none().steps().stack_snapshots(),
    ] {
        let (unlimited, completed) =
            inspect_with_limits(&code, Bytes::new(), config, TraceLimits::default());
        assert!(completed);
        assert!(!unlimited.limit_exceeded());
        assert!(unlimited.recorded_bytes() > 0);

        let (inspector, completed) = inspect_with_limits(
            &code,
            Bytes::new(),
            config,
            TraceLimits::default().set_max_recorded_bytes(Some(unlimited.recorded_bytes() - 1)),
        );
        assert!(completed);
        assert!(inspector.limit_exceeded());
        assert_eq!(inspector.traces().nodes()[0].trace.steps.len(), 3);
    }
    // Full stack snapshots of the same steps cost more than the steps alone.
    let plain = step_record_bytes(TracingInspectorConfig::none().steps());
    let (with_stack, _) = inspect_with_limits(
        &code,
        Bytes::new(),
        TracingInspectorConfig::none().steps().stack_snapshots(),
        TraceLimits::default(),
    );
    assert_eq!(with_stack.recorded_bytes(), 4 * plain + (1 + 2) * 32);
}

/// `JUMPDEST PUSH0 JUMP` loops until it runs out of gas without touching memory, so only the
/// step records bound a parity `vmTrace` of it.
#[test]
fn byte_budget_bounds_vm_trace_of_a_loop() {
    let code = hex!("5b5f56");
    let config =
        TracingInspectorConfig::from_parity_config(&[TraceType::VmTrace].into_iter().collect());
    let (unlimited, _) = inspect_with_limits(&code, Bytes::new(), config, TraceLimits::default());
    let unlimited_steps = unlimited.traces().nodes()[0].trace.steps.len();
    assert!(unlimited_steps > 100_000);

    let limit = 64 * 1024;
    let (skipped, _) = inspect_with_limits(
        &code,
        Bytes::new(),
        config,
        TraceLimits::default().set_max_recorded_bytes(Some(limit)),
    );
    assert!(skipped.limit_exceeded());
    assert!(skipped.recorded_bytes() <= limit);
    let steps = skipped.traces().nodes()[0].trace.steps.len();
    assert!(steps > 0 && steps < unlimited_steps / 100);
    let vm_trace = skipped.into_parity_builder().vm_trace();
    assert_eq!(vm_trace.ops.len(), steps);

    let (halted, completed) = inspect_with_limits(
        &code,
        Bytes::new(),
        config,
        TraceLimits::default()
            .set_max_recorded_bytes(Some(limit))
            .set_behavior(TraceLimitBehavior::Halt),
    );
    assert!(!completed);
    assert!(halted.limit_exceeded());
    assert_eq!(halted.traces().nodes()[0].trace.steps.len(), steps);
}

#[test]
fn byte_budget_can_halt_from_a_step() {
    let (inspector, completed) = inspect_with_limits(
        &hex!("600100"),
        Bytes::new(),
        TracingInspectorConfig::none().steps().record_immediate_bytes(),
        TraceLimits::default()
            .set_max_recorded_bytes(Some(0))
            .set_behavior(TraceLimitBehavior::Halt),
    );
    assert!(!completed);
    assert!(inspector.limit_exceeded());
}

#[test]
fn byte_budget_halt_before_sload_records_no_storage_access() {
    // The memory snapshot of the SLOAD step, the fifth step, exceeds the budget, which halts
    // before the SLOAD runs.
    let config = TracingInspectorConfig::none().steps().memory_snapshots().set_state_diffs(true);
    let step = step_record_bytes(config);
    let (inspector, completed) = inspect_with_limits(
        &hex!("600060015f525400"),
        Bytes::new(),
        config,
        TraceLimits::default()
            .set_max_recorded_bytes(Some(5 * step + 31))
            .set_behavior(TraceLimitBehavior::Halt),
    );
    assert!(!completed);
    let step = inspector.traces().nodes()[0].trace.steps.last().unwrap();
    assert_eq!(step.op.get(), op::SLOAD);
    assert!(step.storage_change.is_none());
}

#[test]
fn byte_budget_halt_before_sstore_reports_no_store_delta() {
    // The MSTORE delta takes 32 bytes, so the memory snapshot of the SSTORE step, the sixth
    // step, exceeds the budget, which halts before it runs.
    let config = TracingInspectorConfig::none().steps().memory_snapshots().set_step_deltas(true);
    let step = step_record_bytes(config);
    let (inspector, completed) = inspect_with_limits(
        &hex!("6001600060015f525500"),
        Bytes::new(),
        config,
        TraceLimits::default()
            .set_max_recorded_bytes(Some(6 * step + 32))
            .set_behavior(TraceLimitBehavior::Halt),
    );
    assert!(!completed);
    let trace = &inspector.traces().nodes()[0].trace;
    assert_eq!(trace.steps.last().unwrap().op.get(), op::SSTORE);
    assert!(trace.step_deltas.iter().all(|delta| delta.store.is_none()));
}

#[test]
fn nested_roots_match_revm_inspectors() {
    let caller = Address::repeat_byte(0xaa);
    let child = Address::with_last_byte(0x43);
    // Send 1 wei to a child that executes STOP.
    let code = bytes!("5f5f5f5f600160435af100");
    for initial_call_depth in [0, 7, u16::MAX - CALL_DEPTH_LIMIT - 1] {
        for kind in [TransactTo::Call(Address::with_last_byte(0x42)), TransactTo::Create] {
            let target = kind.into_to().unwrap_or_else(|| caller.create(0));
            let data = if kind.is_create() { code.clone() } else { Bytes::from_static(&[1, 2]) };
            let run = |inspector: &mut dyn Inspector<BaseEvmTypes>| {
                let mut db = InMemoryDB::default();
                db.insert_account_info(
                    &caller,
                    AccountInfo::default().with_balance(U256::from(100)),
                );
                db.insert_account_info(
                    &child,
                    AccountInfo::default().with_code(Bytecode::new_raw(bytes!("00"))),
                );
                if !kind.is_create() {
                    db.insert_account_info(
                        &target,
                        AccountInfo::default().with_code(Bytecode::new_raw(code.clone())),
                    );
                }
                let mut evm = Evm::<BaseEvmTypes>::new(
                    SpecId::CANCUN,
                    Default::default(),
                    ethereum_tx_registry(SpecId::CANCUN),
                    db,
                    Precompiles::base(SpecId::CANCUN),
                );
                evm.set_initial_call_depth(initial_call_depth);
                evm.set_inspector(inspector);
                let tx = TxEnv {
                    caller,
                    kind,
                    value: U256::from(7),
                    gas_limit: 100_000,
                    data: data.clone(),
                    ..Default::default()
                };
                assert!(evm.transact(&tx.envelope()).unwrap().result().is_success());
            };
            let mut tracer = TracingInspector::new(
                TracingInspectorConfig::default_geth().set_record_inputs(true),
            )
            .with_limits(TraceLimits::default().set_max_recorded_bytes(Some(0)));
            run(&mut tracer);
            let nodes = tracer.traces().nodes();
            // Like revm-inspectors, a top-level call above depth zero hangs under an empty root.
            let root = usize::from(initial_call_depth > 0);
            assert_eq!(nodes.len(), 2 + root);
            if root == 1 {
                assert_eq!(nodes[0].trace, CallTrace::default());
                assert_eq!(nodes[0].children, [1]);
            }
            assert_eq!(nodes[root].parent, root.checked_sub(1));
            assert_eq!(nodes[root].trace.depth, initial_call_depth);
            assert_eq!(nodes[root].trace.data, data);
            assert_eq!(nodes[root].children, [root + 1]);
            assert_eq!(nodes[root + 1].parent, Some(root));
            assert_eq!(nodes[root + 1].trace.depth, initial_call_depth + 1);
            // A zero budget records no steps, so the struct logs come from an unlimited run.
            let mut tracer = TracingInspector::new(TracingInspectorConfig::default_geth());
            run(&mut tracer);
            let geth =
                tracer.geth_builder().geth_traces(0, false, Bytes::new(), Default::default());
            if root == 1 {
                // As with revm-inspectors, struct logs only follow the root's own steps.
                assert!(geth.struct_logs.is_empty());
            } else {
                assert_eq!(geth.struct_logs[0].depth, u64::from(initial_call_depth) + 1);
                assert!(
                    geth.struct_logs
                        .iter()
                        .any(|log| log.depth == u64::from(initial_call_depth) + 2)
                );
            }

            // Like revm-inspectors, only a call at depth zero counts as top-level.
            let mut access = AccessListInspector::default();
            run(&mut access);
            assert_eq!(access.excluded().contains(&caller), root == 0);
            assert_eq!(access.excluded().contains(&target), root == 0);
            assert!(access.touched_slots().contains_key(&child));
            let mut operations = InternalOperationsInspector::default();
            run(&mut operations);
            let operations = &operations.operations()[root..];
            assert_eq!(operations.len(), 1);
            assert_eq!(operations[0].from, target);
            assert_eq!(operations[0].to, child);
            let mut transfers = TransferInspector::internal_only();
            run(&mut transfers);
            let transfers = &transfers.transfers()[root..];
            assert_eq!(transfers.len(), 1);
            assert_eq!(transfers[0].from, target);
            assert_eq!(transfers[0].to, child);
            let mut opcodes = OpcodeGasInspector::new();
            run(&mut opcodes);
            assert!(
                opcodes
                    .opcode_iter()
                    .any(|(op, (count, gas))| op.get() == 0xf1 && count == 1 && gas > 0)
            );
        }
    }
}
