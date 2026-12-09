use super::*;
use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::Log;
use alloy_rpc_types_trace::geth::CallFrame;
use evm2::{
    TxResult,
    ethereum::TxEnvelope,
    interpreter::{Host, InstrStop, Message},
    registry::{TxRegistry, handler},
};

const SENDER: Address = Address::with_last_byte(100);
const TOKEN: Address = Address::with_last_byte(101);
const REGISTRY: Address = Address::with_last_byte(102);
const FIRST_INDEX: u64 = 7;

fn trace_handler(
    config: CallConfig,
    collect: bool,
    execute: impl Fn(&mut Evm<'_, BaseEvmTypes>) -> InstrStop + Send + Sync + 'static,
) -> (CallFrame, Vec<Log>) {
    let (trace, logs) = trace_with(GethDebugTracingOptions::call_tracer(config), collect, execute);
    let GethTrace::CallTracer(frame) = trace else { panic!("expected a call trace") };
    (frame, logs)
}

fn trace_with(
    opts: GethDebugTracingOptions,
    collect: bool,
    execute: impl Fn(&mut Evm<'_, BaseEvmTypes>) -> InstrStop + Send + Sync + 'static,
) -> (GethTrace, Vec<Log>) {
    let registry = TxRegistry::new().with_handler(
        0,
        TxEnvelope::as_legacy,
        handler(
            |_| Ok(()),
            move |req, ()| {
                let stop = execute(req.host);
                Ok(TxResult::<BaseEvmTypes> {
                    status: stop.is_success(),
                    stop,
                    ..Default::default()
                })
            },
        ),
    );
    let spec = evm2::SpecId::CANCUN;
    let mut version = Version::new(spec);
    version.features.set(EvmFeatures::LOG_COLLECTION, collect);
    let mut host = Evm::new_with_execution_config(
        ExecutionConfig::for_spec_and_version(spec, version),
        spec,
        Default::default(),
        registry,
        InMemoryDB::default(),
        Precompiles::base(spec),
    );
    let mut tracer = DebugInspector::new(opts).unwrap();
    tracer.set_next_log_index(FIRST_INDEX as usize);
    let tx = Recovered::new_unchecked(TxEnvelope::Legacy(TxLegacy::default()), SENDER);
    let result = host.transact_with_inspector(&tx, &mut tracer).unwrap().detach();
    let trace = tracer
        .get_result::<BaseEvmTypes>(None, &tx, host.block(), &result, &mut InMemoryDB::default())
        .unwrap();
    (trace, result.result.logs)
}

fn emit(host: &mut Evm<'_, BaseEvmTypes>, address: Address) {
    host.log(Log::new_unchecked(address, vec![], Bytes::new()));
}

fn call(host: &mut Evm<'_, BaseEvmTypes>, depth: u16, code: &[u8]) -> InstrStop {
    let mut msg = Message::<BaseEvmTypes> {
        depth,
        caller: SENDER,
        destination: TOKEN,
        call_target: TOKEN,
        code_address: TOKEN,
        gas_limit: 100_000,
        code: evm2::bytecode::Bytecode::new_legacy(Bytes::copy_from_slice(code)),
        ..Default::default()
    };
    Host::execute_message(host, &mut msg).unwrap().stop
}

fn frame_logs(frame: &CallFrame) -> Vec<(Address, u64, u64)> {
    frame
        .logs
        .iter()
        .map(|log| (log.address.unwrap(), log.index.unwrap(), log.position.unwrap()))
        .collect()
}

#[test]
fn handler_logs_around_atomic_batch() {
    for collect in [false, true] {
        for only_top in [false, true] {
            for (rollback, restore) in [(false, false), (true, false), (false, true)] {
                for settlement in [false, true] {
                    let config = CallConfig { with_log: Some(true), only_top_call: Some(only_top) };
                    let (frame, receipt) = trace_handler(config, collect, move |host| {
                        emit(host, REGISTRY);
                        let checkpoint = host.state().checkpoint();
                        let snapshot = restore.then(|| host.state().snapshot());
                        assert_eq!(
                            call(host, 1, &[op::PUSH0, op::PUSH0, op::LOG0, op::STOP]),
                            InstrStop::Stop
                        );
                        let stop = if rollback {
                            let stop = call(host, 1, &[op::PUSH0, op::PUSH0, op::REVERT]);
                            assert_eq!(stop, InstrStop::Revert);
                            let features = host.version().features;
                            host.state_mut().rollback(checkpoint, features);
                            stop
                        } else {
                            // A restore that keeps the logs emitted since discards none of them.
                            if let Some(snapshot) = snapshot {
                                let state = host.state_mut();
                                let count = state.observed_log_count();
                                let logs = core::mem::take(state.logs_mut());
                                let db = core::mem::replace(
                                    &mut state.overlay_db_mut().db,
                                    Box::new(InMemoryDB::default()),
                                );
                                *state = snapshot.into_state(db);
                                *state.logs_mut() = logs;
                                state.set_observed_log_count(count);
                            }
                            InstrStop::Stop
                        };
                        // Deliberately identical to the child log, including its emitter.
                        if settlement {
                            emit(host, TOKEN);
                        }
                        stop
                    });
                    let mut expected = vec![(REGISTRY, FIRST_INDEX, 0)];
                    if settlement {
                        let position = if only_top { 0 } else { 1 + u64::from(rollback) };
                        expected.push((TOKEN, FIRST_INDEX + 1 + u64::from(!rollback), position));
                    }
                    assert_eq!(frame_logs(&frame), expected);
                    if only_top {
                        assert!(frame.calls.is_empty());
                    } else {
                        assert_eq!(frame.calls.len(), 1 + usize::from(rollback));
                        let expected =
                            if rollback { vec![] } else { vec![(TOKEN, FIRST_INDEX + 1, 0)] };
                        assert_eq!(frame_logs(&frame.calls[0]), expected);
                    }
                    let mut expected_receipt = vec![];
                    if collect {
                        expected_receipt.push(REGISTRY);
                        if !rollback {
                            expected_receipt.push(TOKEN);
                        }
                        if settlement {
                            expected_receipt.push(TOKEN);
                        }
                    }
                    assert_eq!(
                        receipt.iter().map(|l| l.address).collect::<Vec<_>>(),
                        expected_receipt
                    );
                }
            }
        }
    }
}

#[test]
fn depth_zero_fee_after_revert_or_selfdestruct() {
    for with_log in [false, true] {
        for only_top in [false, true] {
            for stop in [InstrStop::Revert, InstrStop::SelfDestruct] {
                let config = CallConfig { with_log: Some(with_log), only_top_call: Some(only_top) };
                let (frame, receipt) = trace_handler(config, true, move |host| {
                    let code = if stop == InstrStop::Revert {
                        &[op::PUSH0, op::PUSH0, op::LOG0, op::PUSH0, op::PUSH0, op::REVERT][..]
                    } else {
                        &[op::PUSH0, op::SELFDESTRUCT][..]
                    };
                    assert_eq!(call(host, 0, code), stop);
                    emit(host, TOKEN);
                    stop
                });
                assert_eq!(receipt.len(), 1);
                let selfdestruct = stop == InstrStop::SelfDestruct && !only_top;
                let expected = if with_log {
                    vec![(TOKEN, FIRST_INDEX, u64::from(selfdestruct))]
                } else {
                    vec![]
                };
                assert_eq!(frame_logs(&frame), expected);
                assert_eq!(frame.calls.len(), usize::from(selfdestruct));
            }
        }
    }

    // `erc7562Tracer` adds no SELFDESTRUCT child, so the fee log stays at position zero.
    let config = Erc7562Config { with_log: Some(true), ..Default::default() };
    let (trace, _) = trace_with(GethDebugTracingOptions::erc7562_tracer(config), true, |host| {
        let stop = call(host, 0, &[op::PUSH0, op::SELFDESTRUCT]);
        emit(host, TOKEN);
        stop
    });
    let GethTrace::Erc7562Tracer(frame) = trace else { panic!("expected an ERC-7562 trace") };
    assert!(frame.calls.is_empty());
    assert_eq!(frame.logs.len(), 1);
    assert_eq!(frame.logs[0].position, Some(0));

    // A handler rollback after the fee also discards the call's log, which the tracer recorded
    // before any handler log, and handler logs that a new depth-zero root left out of the trace.
    for before in [false, true] {
        for only_top in [false, true] {
            let config = CallConfig { with_log: Some(true), only_top_call: Some(only_top) };
            let (frame, receipt) = trace_handler(config, true, move |host| {
                let checkpoint = host.state().checkpoint();
                if before {
                    emit(host, REGISTRY);
                    emit(host, REGISTRY);
                }
                let code = [op::PUSH0, op::PUSH0, op::LOG0, op::STOP];
                assert_eq!(call(host, 0, &code), InstrStop::Stop);
                emit(host, TOKEN);
                let features = host.version().features;
                host.state_mut().rollback(checkpoint, features);
                emit(host, REGISTRY);
                InstrStop::Stop
            });
            assert_eq!(receipt.iter().map(|log| log.address).collect::<Vec<_>>(), [REGISTRY]);
            assert_eq!(frame_logs(&frame), [(REGISTRY, FIRST_INDEX, 0)]);
        }
    }
}

#[test]
fn failed_message_preserves_committed_siblings() {
    // An already registered account emits no registration event. This handler allows a failed
    // sibling without undoing its predecessor, as distinct from Tempo's atomic batch.
    let config = CallConfig { with_log: Some(true), ..Default::default() };
    let (frame, receipt) = trace_handler(config, true, |host| {
        assert_eq!(call(host, 1, &[op::PUSH0, op::PUSH0, op::LOG0, op::STOP]), InstrStop::Stop);
        let stop = call(host, 1, &[op::PUSH0, op::PUSH0, op::REVERT]);
        emit(host, TOKEN);
        stop
    });
    assert_eq!(receipt.len(), 2);
    assert_eq!(frame_logs(&frame.calls[0]), [(TOKEN, FIRST_INDEX, 0)]);
    assert!(frame.calls[1].logs.is_empty());
    assert_eq!(frame_logs(&frame), [(TOKEN, FIRST_INDEX + 1, 2)]);
}
