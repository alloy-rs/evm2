//! Geth tests

mod consistency;
#[cfg(feature = "serde")]
mod raw_struct_logs;
mod refund_counter;
mod runtime_oog;

use crate::utils::{
    AccountInfo, Bytecode, Context, ETH_TRANSFER_LOG_ADDRESS, SpecId, TransactTo, TxEnv,
    deploy_contract, op,
};
use alloy_consensus::crypto::secp256k1::sign_message;
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{
    Address, B256, Bytes, TxKind, U256, address, bytes, hex, keccak256, map::HashMap,
};
use alloy_rpc_types_eth::TransactionInfo;
use alloy_rpc_types_trace::{
    geth::{
        CallConfig, FlatCallConfig, GethDebugBuiltInTracerType, GethDebugTracerConfig,
        GethDebugTracerType, GethDebugTracingOptions, GethDefaultTracingOptions, GethTrace,
        PreStateConfig, PreStateFrame, StateGasTrace,
        erc7562::{AccessedSlots, Erc7562Config},
        mux::MuxConfig,
    },
    parity::{Action, CallType},
};
use evm2::{
    AnyError, BaseEvmTypes, DatabaseError, Evm, EvmFeatures, ExecutionConfig, Inspector,
    InspectorConfig, OpcodeSet, Precompiles, Version,
    ethereum::ethereum_tx_registry,
    evm::{DbResult, DynDatabase, InMemoryDB},
    interpreter::{Interpreter, Word},
};
use evm2_inspectors::tracing::{
    DebugInspector, Erc7562Error, Erc7562Inspector, KECCAK256_PREIMAGE_TRACER,
    Keccak256PreimageInspector, MEMORY_PAD_LIMIT, MuxInspector, TraceLimitBehavior, TraceLimits,
    TracingInspector, TracingInspectorConfig,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[test]
fn test_calltracer_invalid_opcode_errors() {
    let account = address!("1000000000000000000000000000000000000001");
    let parent = address!("2000000000000000000000000000000000000002");
    for (opcode, expected) in [
        (op::INVALID, "invalid opcode: INVALID"),
        (0x0c, "invalid opcode"),
        (op::PUSH0, "invalid opcode"),
    ] {
        for nested in [false, true] {
            let options =
                serde_json::from_value(serde_json::json!({"tracer": "callTracer"})).unwrap();
            let mut inspector = DebugInspector::new(options).unwrap();
            let mut db = InMemoryDB::default();
            db.insert_account_info(
                &account,
                AccountInfo {
                    code: Some(Bytecode::new_raw(Bytes::from(vec![opcode]))),
                    ..Default::default()
                },
            );
            let parent_code = [
                &hex!("60006000600060006000")[..],
                &[op::PUSH20][..],
                account.as_slice(),
                &hex!("61fffff15000")[..],
            ]
            .concat();
            db.insert_account_info(
                &parent,
                AccountInfo {
                    code: Some(Bytecode::new_raw(parent_code.into())),
                    ..Default::default()
                },
            );
            let mut evm = Context::mainnet()
                .with_db(db)
                .modify_cfg_chained(|cfg| cfg.spec = SpecId::LONDON)
                .build_mainnet()
                .with_inspector(&mut inspector);
            let result = evm
                .inspect_tx(TxEnv {
                    gas_limit: 150000,
                    kind: TransactTo::Call(if nested { parent } else { account }),
                    ..Default::default()
                })
                .unwrap();
            let (ctx, inspector) = evm.ctx_inspector();
            let tx = ctx.tx().envelope();
            let block = *ctx.block();
            let trace =
                inspector.get_result(None, &tx, &block, &result.tx_result, ctx.db_mut()).unwrap();
            let trace = serde_json::to_value(trace).unwrap();
            let frame = if nested { &trace["calls"][0] } else { &trace };
            assert_eq!(frame["error"], expected, "opcode={opcode:#x}, nested={nested}");
        }
    }
}

#[test]
fn test_calltracer_eip7702_call_targets() {
    let parent = address!("1000000000000000000000000000000000000001");
    let target = address!("2000000000000000000000000000000000000002");
    let implementation = address!("3000000000000000000000000000000000000003");
    for opcode in [op::CALL, op::CALLCODE, op::DELEGATECALL, op::STATICCALL] {
        let trace = |tracer: &str| {
            let mut db = InMemoryDB::default();
            db.insert_account_info(
                &target,
                AccountInfo {
                    code: Some(Bytecode::new_eip7702(implementation)),
                    ..Default::default()
                },
            );
            db.insert_account_info(
                &implementation,
                AccountInfo {
                    code: Some(Bytecode::new_raw(bytes!("602a60005260206000f3"))),
                    ..Default::default()
                },
            );
            let mut code = hex!("6000600060006000").to_vec();
            if matches!(opcode, op::CALL | op::CALLCODE) {
                code.extend_from_slice(&[op::PUSH1, 0]);
            }
            code.push(op::PUSH20);
            code.extend_from_slice(target.as_slice());
            code.extend_from_slice(&[op::PUSH2, 0xff, 0xff, opcode, op::STOP]);
            db.insert_account_info(
                &parent,
                AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
            );
            let options = serde_json::from_value(serde_json::json!({"tracer": tracer})).unwrap();
            let mut inspector = DebugInspector::new(options).unwrap();
            let mut evm =
                Context::mainnet().with_db(db).build_mainnet().with_inspector(&mut inspector);
            let result = evm
                .inspect_tx(TxEnv {
                    gas_limit: 150000,
                    kind: TransactTo::Call(parent),
                    ..Default::default()
                })
                .unwrap();
            assert!(result.result.is_success());
            let (ctx, inspector) = evm.ctx_inspector();
            let tx = ctx.tx().envelope();
            let block = *ctx.block();
            let trace =
                inspector.get_result(None, &tx, &block, &result.tx_result, ctx.db_mut()).unwrap();
            serde_json::to_value(trace).unwrap()
        };
        let geth = trace("callTracer");
        assert_eq!(geth["calls"][0]["to"], serde_json::json!(target), "opcode={opcode:#x}");
        assert_eq!(
            geth["calls"][0]["output"],
            format!("{:#066x}", U256::from(42)),
            "opcode={opcode:#x}"
        );
        let parity = trace("flatCallTracer");
        assert_eq!(parity[1]["action"]["to"], serde_json::json!(target), "opcode={opcode:#x}");
        #[cfg(feature = "js-tracer")]
        {
            let js = trace(
                r#"{
                targets: [], step: function() {}, fault: function() {},
                enter: function(frame) { this.targets.push(toHex(frame.getTo())); },
                exit: function() {}, result: function() { return this.targets; }
            }"#,
            );
            assert_eq!(
                js.as_array().unwrap().last(),
                Some(&serde_json::json!(target)),
                "opcode={opcode:#x}"
            );
        }
    }
}

/// Exercise the RPC options through dispatch, execution, and result serialization.
#[test]
fn test_debug_empty_tracer() {
    fn trace(options: serde_json::Value) -> serde_json::Value {
        let opts: GethDebugTracingOptions = serde_json::from_value(options).unwrap();
        let expected_config = opts.config;
        let mut inspector = DebugInspector::new(opts).unwrap();
        let DebugInspector::Default(inner, config) = &inspector else {
            panic!("expected the default opcode logger");
        };
        assert_eq!(*config, expected_config);
        assert_eq!(*inner.config(), TracingInspectorConfig::from_geth_config(&expected_config));

        // Write memory and storage, and call the identity precompile to populate return data.
        let code = hex!("602a6000526020600060206000600461fffffa50602a60005560206000f3");
        let account = address!("1000000000000000000000000000000000000001");
        let context = Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
            db.insert_account_info(
                &account,
                AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
            );
        });
        let mut evm = context.build_mainnet().with_inspector(&mut inspector);
        let res = evm
            .inspect_tx(TxEnv {
                gas_limit: 100000,
                kind: TransactTo::Call(account),
                ..Default::default()
            })
            .unwrap();
        assert!(res.result.is_success());
        let (ctx, inspector) = evm.ctx_inspector();
        let tx = ctx.tx().envelope();
        let block = *ctx.block();
        let result = inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
        assert!(result.is_default());
        let result = serde_json::to_value(result).unwrap();
        let logs = result["structLogs"].as_array().unwrap();
        assert!(!logs.is_empty());
        for (field, enabled) in [
            ("memory", expected_config.enable_memory.unwrap_or_default()),
            ("stack", !expected_config.disable_stack.unwrap_or_default()),
            ("storage", !expected_config.disable_storage.unwrap_or_default()),
            ("returnData", expected_config.enable_return_data.unwrap_or_default()),
        ] {
            let populated = logs.iter().any(|log| match log.get(field) {
                Some(serde_json::Value::Array(value)) => !value.is_empty(),
                Some(serde_json::Value::Object(value)) => !value.is_empty(),
                Some(serde_json::Value::String(value)) => !value.is_empty() && value != "0x",
                _ => false,
            });
            assert_eq!(populated, enabled, "{field}");
            if !enabled {
                assert!(logs.iter().all(|log| log.get(field).is_none()), "{field}");
            }
        }
        result
    }

    let mut configs = vec![serde_json::json!({})];
    for flags in 0..16 {
        configs.push(serde_json::json!({
            "enableMemory": flags & 1 != 0,
            "disableStack": flags & 2 != 0,
            "disableStorage": flags & 4 != 0,
            "enableReturnData": flags & 8 != 0,
        }));
    }
    for mut options in configs {
        let absent = trace(options.clone());
        options["tracer"] = serde_json::json!("");
        assert_eq!(trace(options.clone()), absent, "options: {options}");
    }
}

#[test]
fn test_debug_nonempty_tracer() {
    let opts = serde_json::from_value(serde_json::json!({"tracer": "callTracer"})).unwrap();
    assert!(matches!(DebugInspector::new(opts).unwrap(), DebugInspector::CallTracer(..)));

    let code = "{step: function() {}, fault: function() {}, result: function() {return {};}}";
    for code in [code, " ", "\t\n"] {
        let opts = serde_json::from_value(serde_json::json!({"tracer": code})).unwrap();
        let result = DebugInspector::new(opts);
        #[cfg(not(feature = "js-tracer"))]
        assert!(matches!(
            result,
            Err(evm2_inspectors::tracing::DebugInspectorError::JsTracerNotEnabled)
        ));
        #[cfg(feature = "js-tracer")]
        if code.trim().is_empty() {
            assert!(matches!(
                result,
                Err(evm2_inspectors::tracing::DebugInspectorError::JsInspector(_))
            ));
        } else {
            assert!(matches!(result.unwrap(), DebugInspector::Js(_)));
        }
    }
}

#[test]
fn test_debug_invalid_tracer_config() {
    let opts = serde_json::from_value(
        serde_json::json!({"tracer": "callTracer", "tracerConfig": {"onlyTopCall": "yes"}}),
    )
    .unwrap();
    let err = DebugInspector::new(opts).unwrap_err();
    assert!(matches!(err, evm2_inspectors::tracing::DebugInspectorError::InvalidTracerConfig(_)));
    assert_eq!(
        err.to_string(),
        r#"invalid tracer config: invalid type: string "yes", expected a boolean"#
    );
}

#[test]
fn test_geth_calltracer_logs() {
    /*
    contract LogTracing {
        event Log(address indexed addr, uint256 value);

        fallback() external payable {
            emit Log(msg.sender, msg.value);

            try this.nestedEmitWithFailure() {} catch {}
            try this.nestedEmitWithFailureAfterNestedEmit() {} catch {}
            this.nestedEmitWithSuccess();
        }

        function nestedEmitWithFailure() external {
            emit Log(msg.sender, 0);
            require(false, "nestedEmitWithFailure");
        }

        function nestedEmitWithFailureAfterNestedEmit() external {
            this.doubleNestedEmitWithSuccess();
            require(false, "nestedEmitWithFailureAfterNestedEmit");
        }

        function doubleNestedEmitWithSuccess() external {
            emit Log(msg.sender, 0);
            this.nestedEmitWithSuccess();
        }

        function nestedEmitWithSuccess() external {
            emit Log(msg.sender, 0);
        }
    }
    */
    let mut evm = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();
    let code = hex!(
        "608060405234801561001057600080fd5b506103ac806100206000396000f3fe60806040526004361061003f5760003560e01c80630332ed131461014d5780636ae1ad40146101625780638384a00214610177578063de7eb4f31461018c575b60405134815233906000805160206103578339815191529060200160405180910390a2306001600160a01b0316636ae1ad406040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561009d57600080fd5b505af19250505080156100ae575060015b50306001600160a01b0316630332ed136040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156100ea57600080fd5b505af19250505080156100fb575060015b50306001600160a01b0316638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561013757600080fd5b505af115801561014b573d6000803e3d6000fd5b005b34801561015957600080fd5b5061014b6101a1565b34801561016e57600080fd5b5061014b610253565b34801561018357600080fd5b5061014b6102b7565b34801561019857600080fd5b5061014b6102dd565b306001600160a01b031663de7eb4f36040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156101dc57600080fd5b505af11580156101f0573d6000803e3d6000fd5b505060405162461bcd60e51b8152602060048201526024808201527f6e6573746564456d6974576974684661696c75726541667465724e6573746564604482015263115b5a5d60e21b6064820152608401915061024a9050565b60405180910390fd5b6040516000815233906000805160206103578339815191529060200160405180910390a260405162461bcd60e51b81526020600482015260156024820152746e6573746564456d6974576974684661696c75726560581b604482015260640161024a565b6040516000815233906000805160206103578339815191529060200160405180910390a2565b6040516000815233906000805160206103578339815191529060200160405180910390a2306001600160a01b0316638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561033c57600080fd5b505af1158015610350573d6000803e3d6000fd5b5050505056fef950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23ea2646970667358221220090a696b9fbd22c7d1cc2a0b6d4a48c32d3ba892480713689a3145b73cfeb02164736f6c63430008130033"
    );
    let deployer = Address::ZERO;
    let addr =
        deploy_contract(&mut evm, code.into(), deployer, SpecId::LONDON).created_address().unwrap();

    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth().record_logs());

    // Three logs emitted by preceding transactions in the block.
    insp.set_next_log_index(3);
    let mut evm = evm.with_inspector(&mut insp);

    let res = evm
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(addr),
            data: Bytes::default(), // call fallback
            nonce: 1,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success());

    let call_frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(CallConfig::default().with_log(), res.result.tx_gas_used());

    // Top-level call succeeded, one log and three subcalls.
    assert_eq!(call_frame.calls.len(), 3);
    assert_eq!(call_frame.logs.len(), 1);
    assert_eq!(call_frame.logs[0].index, Some(3));
    assert_eq!(call_frame.logs[0].position, Some(0));
    assert!(call_frame.error.is_none());

    // first subcall failed, and no logs
    assert!(call_frame.calls[0].logs.is_empty());
    assert!(call_frame.calls[0].error.is_some());

    // second subcall failed, with a two nested subcalls that emitted logs, but none should be
    // included
    assert_eq!(call_frame.calls[1].calls.len(), 1);
    assert!(call_frame.calls[1].logs.is_empty());
    assert!(call_frame.calls[1].error.is_some());
    assert!(call_frame.calls[1].calls[0].logs.is_empty());
    assert!(call_frame.calls[1].calls[0].error.is_none());
    assert!(call_frame.calls[1].calls[0].calls[0].logs.is_empty());
    assert!(call_frame.calls[1].calls[0].calls[0].error.is_none());

    // Third subcall succeeded, one log; reverted subcalls did not consume an index.
    assert_eq!(call_frame.calls[2].logs.len(), 1);
    assert_eq!(call_frame.calls[2].logs[0].index, Some(4));
    assert!(call_frame.calls[2].error.is_none());
}

#[test]
fn test_geth_erc7562_tracer() {
    let code = hex!("6001600052602060002060005500");
    let account = address!("1000000000000000000000000000000000000001");
    let caller = address!("1000000000000000000000000000000000000002");

    let context = Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
        db.insert_account_info(
            &account,
            AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
        );
    });

    let opts = GethDebugTracingOptions::erc7562_tracer(Erc7562Config::default());
    let mut inspector = DebugInspector::new(opts).unwrap();
    let mut evm = context.build_mainnet().with_inspector(&mut inspector);

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1000000,
            kind: TransactTo::Call(account),
            data: Bytes::default(),
            nonce: 0,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");

    let (ctx, inspector) = evm.ctx_inspector();
    let tx = ctx.tx().envelope();
    let block = *ctx.block();
    let trace = inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();

    match trace {
        GethTrace::Erc7562Tracer(frame) => {
            assert!(frame.used_opcodes.contains_key(&op::KECCAK256));
            assert!(frame.used_opcodes.contains_key(&op::SSTORE));
            assert!(frame.accessed_slots.writes.contains_key(&B256::ZERO));
            assert!(!frame.keccak.is_empty());
        }
        _ => panic!("Expected Erc7562Tracer"),
    }
}

#[test]
fn test_geth_erc7562_counts_like_geth() {
    let (root, target, failing, empty) = (
        address!("1000000000000000000000000000000000000001"),
        address!("1000000000000000000000000000000000000002"),
        address!("1000000000000000000000000000000000000003"),
        address!("1000000000000000000000000000000000000004"),
    );
    let push_address = |code: &mut Vec<u8>, address: Address| {
        code.push(op::PUSH20);
        code.extend_from_slice(address.as_slice());
    };
    // A call with no value, no data and no return data.
    let call = |code: &mut Vec<u8>, address: Address, gas: &[u8]| {
        code.extend_from_slice(&hex!("60006000600060006000"));
        push_address(code, address);
        code.extend_from_slice(gas);
        code.extend_from_slice(&[op::CALL, op::POP]);
    };
    let mut code = vec![op::GAS, op::POP];
    // `ISZERO` after `EXTCODESIZE` is a check, not an access.
    push_address(&mut code, target);
    code.extend_from_slice(&[op::EXTCODESIZE, op::ISZERO, op::POP]);
    push_address(&mut code, target);
    code.extend_from_slice(&[op::EXTCODESIZE, op::POP]);
    // The second call runs out of gas at its `KECCAK256`, and `GAS` before a call does not count.
    call(&mut code, empty, &[op::GAS]);
    call(&mut code, failing, &hex!("6028"));
    // The same preimage twice, from a range that memory does not reach yet.
    for _ in 0..2 {
        code.extend_from_slice(&hex!("60206000"));
        code.extend_from_slice(&[op::KECCAK256, op::POP]);
    }
    code.push(op::STOP);
    let target_code = Bytes::from_static(&[op::STOP]);
    let failing_code = bytes!("6001600020");

    let mut db = InMemoryDB::default();
    for (address, code) in [
        (root, Bytes::from(code)),
        (target, target_code),
        (failing, failing_code),
        (empty, Bytes::from_static(&[op::STOP, op::STOP])),
    ] {
        db.insert_account_info(
            &address,
            AccountInfo { code: Some(Bytecode::new_raw(code)), ..Default::default() },
        );
    }
    let opts = GethDebugTracingOptions::erc7562_tracer(Erc7562Config::default());
    let mut inspector = DebugInspector::new(opts).unwrap();
    let mut evm = Context::mainnet().with_db(db).build_mainnet().with_inspector(&mut inspector);
    let res = evm
        .inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(root),
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");
    let (ctx, inspector) = evm.ctx_inspector();
    let tx = ctx.tx().envelope();
    let block = *ctx.block();
    let trace = inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
    let GethTrace::Erc7562Tracer(frame) = trace else { panic!("Expected Erc7562Tracer") };

    // `GAS` counts unless a call follows, and the ignored opcodes do not count.
    assert_eq!(
        frame.used_opcodes,
        HashMap::from_iter([
            (op::GAS, 1),
            (op::EXTCODESIZE, 2),
            (op::CALL, 2),
            (op::KECCAK256, 2),
            (op::STOP, 1),
        ])
    );
    assert_eq!(frame.ext_code_access_info, [format!("{target:?}")]);
    let size = |address: Address| frame.contract_size[&address].clone();
    assert_eq!(
        [size(target), size(empty), size(failing)].map(|size| (size.contract_size, size.opcode)),
        [(1, op::EXTCODESIZE), (2, op::CALL), (5, op::CALL)]
    );
    assert!(!frame.out_of_gas);
    assert_eq!(frame.calls.len(), 2);
    assert_eq!(frame.calls[0].used_opcodes, HashMap::from_iter([(op::STOP, 1)]));
    // A frame that fails at its `KECCAK256` still counts it and leaves its preimage.
    assert!(frame.calls[1].out_of_gas);
    assert_eq!(frame.calls[1].used_opcodes, HashMap::from_iter([(op::KECCAK256, 1)]));
    // The preimages of all frames are on the root, sorted and without repeats.
    assert_eq!(frame.keccak, [Bytes::from_static(&[0]), Bytes::from(vec![0; 32])]);
    assert!(frame.calls.iter().all(|call| call.keccak.is_empty()));
}

#[test]
fn test_geth_erc7562_accessed_slots_and_ignored_opcodes() {
    let contract = address!("1000000000000000000000000000000000000001");
    let code = Bytes::from(vec![
        // SLOAD of slot 1 reads 0x2a, and the SSTORE after it is counted.
        op::PUSH1,
        1,
        op::SLOAD,
        op::POP,
        op::PUSH1,
        7,
        op::PUSH1,
        1,
        op::SSTORE,
        // The slot was read and written, so a second SLOAD adds no read. Slot 2 is read once.
        op::PUSH1,
        1,
        op::SLOAD,
        op::POP,
        op::PUSH1,
        2,
        op::SLOAD,
        op::POP,
        // Slot 3 is written before it is read, so it has no read at all.
        op::PUSH1,
        7,
        op::PUSH1,
        3,
        op::SSTORE,
        op::PUSH1,
        3,
        op::SLOAD,
        op::POP,
        op::PUSH1,
        4,
        op::TLOAD,
        op::POP,
        op::PUSH1,
        5,
        op::PUSH1,
        4,
        op::TSTORE,
        op::STOP,
    ]);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &contract,
        AccountInfo { code: Some(Bytecode::new_raw(code)), ..Default::default() },
    );
    db.insert_account_storage(&contract, &U256::ONE, &U256::from(0x2a));
    db.insert_account_storage(&contract, &U256::from(2), &U256::from(0x2b));

    // Only `SLOAD` and `STOP` are ignored, which is not the default list.
    let ignored_opcodes = vec![op::SLOAD, op::STOP];
    let opts = GethDebugTracingOptions::erc7562_tracer(Erc7562Config {
        ignored_opcodes,
        ..Default::default()
    });
    let mut inspector = DebugInspector::new(opts).unwrap();
    let mut evm = Context::mainnet().with_db(db).build_mainnet().with_inspector(&mut inspector);
    let res = evm
        .inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");
    let (ctx, inspector) = evm.ctx_inspector();
    let tx = ctx.tx().envelope();
    let block = *ctx.block();
    let trace = inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
    let GethTrace::Erc7562Tracer(frame) = trace else { panic!("Expected Erc7562Tracer") };

    let slot = |slot: u8| B256::with_last_byte(slot);
    let slots = &frame.accessed_slots;
    assert_eq!(
        *slots,
        AccessedSlots {
            reads: HashMap::from_iter([
                (slot(1), vec![B256::with_last_byte(0x2a)]),
                (slot(2), vec![B256::with_last_byte(0x2b)]),
            ]),
            writes: HashMap::from_iter([(slot(1), 1), (slot(3), 1)]),
            transient_reads: HashMap::from_iter([(slot(4), 1)]),
            transient_writes: HashMap::from_iter([(slot(4), 1)]),
        }
    );
    // The opcodes of the config are not counted, and every other opcode is, including `PUSH1`.
    assert_eq!(
        frame.used_opcodes,
        HashMap::from_iter([
            (op::PUSH1, 11),
            (op::POP, 5),
            (op::SSTORE, 2),
            (op::TLOAD, 1),
            (op::TSTORE, 1),
        ])
    );
}

#[test]
fn test_geth_erc7562_bounds_retained_preimages() {
    let contract = address!("1000000000000000000000000000000000000001");
    let spec = SpecId::CANCUN;
    // KECCAK256 of 60 and of 61 bytes of zero padding.
    let code = Bytes::from(vec![
        op::PUSH1,
        60,
        op::PUSH0,
        op::KECCAK256,
        op::POP,
        op::PUSH1,
        61,
        op::PUSH0,
        op::KECCAK256,
        op::STOP,
    ]);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &contract,
        AccountInfo { code: Some(Bytecode::new_raw(code)), ..Default::default() },
    );
    let block = *Context::mainnet().block();
    for (limit, preimages) in [(121, Some(2)), (120, None)] {
        let mut inspector = Erc7562Inspector::new(Erc7562Config::default())
            .with_limits(TraceLimits::default().set_max_recorded_bytes(Some(limit)));
        let mut evm = Evm::<BaseEvmTypes>::new(
            spec,
            block,
            ethereum_tx_registry(spec),
            db.clone(),
            Precompiles::base(spec),
        );
        evm.set_inspector(&mut inspector);
        let tx = TxEnv {
            gas_limit: 1_000_000,
            gas_price: 0,
            kind: TransactTo::Call(contract),
            ..Default::default()
        };
        let envelope = tx.envelope();
        let res = evm.transact(&envelope).unwrap().detach();
        drop(evm);

        assert_eq!(inspector.limit_exceeded(), preimages.is_none());
        assert_eq!(
            inspector.frame(&envelope, &res.result).ok().map(|frame| frame.keccak.len()),
            preimages
        );
    }
}

#[test]
fn test_geth_erc7562_bounds_retained_call_inputs() {
    let contract = address!("1000000000000000000000000000000000000001");
    let spec = SpecId::CANCUN;
    // CALL passing two bytes of memory as input.
    let code = Bytes::from_static(&hex!("5f5f60025f5f5f5af100"));
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &contract,
        AccountInfo { code: Some(Bytecode::new_raw(code)), ..Default::default() },
    );
    let block = *Context::mainnet().block();
    for (limit, input) in [(2, Some(2)), (1, None)] {
        let mut inspector = Erc7562Inspector::new(Erc7562Config::default());
        inspector.set_call_limits(TraceLimits::default().set_max_recorded_bytes(Some(limit)));
        let mut evm = Evm::<BaseEvmTypes>::new(
            spec,
            block,
            ethereum_tx_registry(spec),
            db.clone(),
            Precompiles::base(spec),
        );
        evm.set_inspector(&mut inspector);
        let tx = TxEnv {
            gas_limit: 1_000_000,
            gas_price: 0,
            kind: TransactTo::Call(contract),
            ..Default::default()
        };
        let envelope = tx.envelope();
        let res = evm.transact(&envelope).unwrap().detach();
        drop(evm);

        assert_eq!(inspector.limit_exceeded(), input.is_none());
        assert_eq!(
            inspector.frame(&envelope, &res.result).ok().map(|frame| frame.calls[0].input.len()),
            input
        );
    }
}

/// A database whose storage reads fail.
struct NoStorageDb(InMemoryDB);

impl DynDatabase for NoStorageDb {
    fn get_account(&mut self, address: &Address) -> DbResult<Option<AccountInfo>> {
        DynDatabase::get_account(&mut self.0, address)
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> DbResult<Bytecode> {
        DynDatabase::get_code_by_hash(&mut self.0, code_hash)
    }

    fn get_storage(&mut self, _address: &Address, _key: &Word) -> DbResult<Word> {
        Err(DatabaseError::new(AnyError::from("no storage"), true))
    }

    fn get_block_hash(&mut self, number: &Word) -> DbResult<B256> {
        DynDatabase::get_block_hash(&mut self.0, number)
    }
}

#[test]
fn test_geth_erc7562_reports_a_failed_state_read() {
    let contract = address!("1000000000000000000000000000000000000001");
    let spec = SpecId::CANCUN;
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &contract,
        AccountInfo {
            code: Some(Bytecode::new_raw(Bytes::from_static(&[op::PUSH1, 1, op::SLOAD, op::STOP]))),
            ..Default::default()
        },
    );
    let block = *Context::mainnet().block();
    // The transaction runs out of gas at the `SLOAD`, before it reads the slot, and does not fail.
    let tx = TxEnv {
        gas_limit: 21_000 + 3 + 2_099,
        gas_price: 0,
        kind: TransactTo::Call(contract),
        ..Default::default()
    };
    let envelope = tx.envelope();
    for fails in [false, true] {
        let mut inspector = Erc7562Inspector::new(Erc7562Config::default());
        let mut evm = if fails {
            Evm::<BaseEvmTypes>::new(
                spec,
                block,
                ethereum_tx_registry(spec),
                NoStorageDb(db.clone()),
                Precompiles::base(spec),
            )
        } else {
            Evm::<BaseEvmTypes>::new(
                spec,
                block,
                ethereum_tx_registry(spec),
                db.clone(),
                Precompiles::base(spec),
            )
        };
        evm.set_inspector(&mut inspector);
        let res = evm.transact(&envelope).unwrap().detach();
        drop(evm);

        assert!(!res.result.is_success());
        let frame = inspector.frame(&envelope, &res.result);
        assert_eq!(matches!(frame, Err(Erc7562Error::Database(_))), fails, "{frame:?}");
    }
}

#[test]
fn test_geth_erc7562_contract_size_reads_accepted_state() {
    let (root, target) = (
        address!("1000000000000000000000000000000000000001"),
        address!("1000000000000000000000000000000000000002"),
    );
    let spec = SpecId::CANCUN;
    let mut code = vec![op::PUSH20];
    code.extend_from_slice(target.as_slice());
    code.extend_from_slice(&[op::EXTCODESIZE, op::STOP]);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &root,
        AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
    );
    let block = *Context::mainnet().block();
    let mut inspector =
        DebugInspector::new(GethDebugTracingOptions::erc7562_tracer(Erc7562Config::default()))
            .unwrap();
    let mut evm = Evm::<BaseEvmTypes>::new(
        spec,
        block,
        ethereum_tx_registry(spec),
        db.clone(),
        Precompiles::base(spec),
    );
    // The code is in the accepted state only, like that of an earlier transaction of the block.
    evm.overlay_db_mut().insert_account_info(
        &target,
        AccountInfo {
            code: Some(Bytecode::new_raw(Bytes::from_static(&[op::STOP; 3]))),
            ..Default::default()
        },
    );
    evm.set_inspector(&mut inspector);
    let tx = TxEnv {
        gas_limit: 1_000_000,
        gas_price: 0,
        kind: TransactTo::Call(root),
        ..Default::default()
    };
    let envelope = tx.envelope();
    let res = evm.transact(&envelope).unwrap().detach();
    drop(evm);

    let trace = inspector.get_result(None, &envelope, &block, &res, &mut db).unwrap();
    let GethTrace::Erc7562Tracer(frame) = trace else { panic!("Expected Erc7562Tracer") };
    let size = &frame.contract_size[&target];
    assert_eq!((size.contract_size, size.opcode), (3, op::EXTCODESIZE));
}

/// geth reads each slot in `OnOpcode`, so a frame records its first read of a slot that an earlier
/// frame already warmed.
#[test]
fn test_geth_erc7562_records_warm_first_reads() {
    let outer = address!("1000000000000000000000000000000000000001");
    let inner = address!("1000000000000000000000000000000000000003");
    let caller = address!("1000000000000000000000000000000000000002");

    // SLOAD 1, then DELEGATECALL the inner code, which SLOADs the same, now warm, slot.
    let outer_code =
        hex!("6001545060006000600060007310000000000000000000000000000000000000035af45000").to_vec();
    let inner_code = hex!("6001545000").to_vec();
    let context = Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
        for (address, code) in [(outer, outer_code), (inner, inner_code)] {
            db.insert_account_info(
                &address,
                AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
            );
        }
        db.insert_account_storage(&outer, &U256::ONE, &U256::from(0x2a));
    });

    let opts = GethDebugTracingOptions::erc7562_tracer(Erc7562Config::default());
    let mut inspector = DebugInspector::new(opts).unwrap();
    let mut evm = context.build_mainnet().with_inspector(&mut inspector);
    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1_000_000,
            kind: TransactTo::Call(outer),
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");

    let (ctx, inspector) = evm.ctx_inspector();
    let tx = ctx.tx().envelope();
    let block = *ctx.block();
    let trace = inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
    let GethTrace::Erc7562Tracer(frame) = trace else { panic!("Expected Erc7562Tracer") };

    let slot = B256::with_last_byte(1);
    let value = B256::with_last_byte(0x2a);
    assert_eq!(frame.accessed_slots.reads[&slot], vec![value]);
    assert_eq!(frame.calls.len(), 1);
    assert_eq!(frame.calls[0].accessed_slots.reads[&slot], vec![value]);
}

/// geth reads the code size when the opcode runs, so an account created earlier in the same
/// transaction has a size.
#[test]
fn test_geth_erc7562_contract_size_of_account_created_in_same_transaction() {
    // CREATE a contract whose runtime code is 5 bytes, then EXTCODESIZE the created address.
    let code = hex!("6460056000f36000526005601b6000f03b00");
    let (trace, _) = trace_contract(
        SpecId::CANCUN,
        GethDebugTracingOptions::erc7562_tracer(Erc7562Config::default()),
        code.into(),
    );
    let GethTrace::Erc7562Tracer(frame) = trace else { panic!("Expected Erc7562Tracer") };

    let created = frame.calls[0].to.unwrap();
    assert_eq!(frame.contract_size.len(), 1);
    assert_eq!(frame.contract_size[&created].contract_size, 5);
    assert_eq!(frame.contract_size[&created].opcode, op::EXTCODESIZE);
}

fn trace_contract(
    spec: SpecId,
    opts: GethDebugTracingOptions,
    code: Bytes,
) -> (GethTrace, evm2::TxResult) {
    let contract = address!("1000000000000000000000000000000000000001");
    let caller = address!("1000000000000000000000000000000000000002");
    let context = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_cfg_chained(|cfg| cfg.spec = spec)
        .modify_db_chained(|db| {
            db.insert_account_info(
                &contract,
                AccountInfo { code: Some(Bytecode::new_raw(code)), ..Default::default() },
            );
        });
    let mut inspector = DebugInspector::new(opts).unwrap();
    let mut evm = context.build_mainnet().with_inspector(&mut inspector);

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1_000_000,
            gas_price: 0,
            kind: TransactTo::Call(contract),
            data: Bytes::default(),
            nonce: 0,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");

    let (ctx, inspector) = evm.ctx_inspector();
    let tx = ctx.tx().envelope();
    let block = *ctx.block();
    let trace = inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
    (trace, res.tx_result.result.clone())
}

fn trace_contract_with_version(
    spec: SpecId,
    version: Version,
    opts: GethDebugTracingOptions,
    code: Bytes,
) -> (GethTrace, evm2::TxResult) {
    let contract = address!("1000000000000000000000000000000000000001");
    let caller = address!("1000000000000000000000000000000000000002");
    let mut context = Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
        db.insert_account_info(
            &contract,
            AccountInfo { code: Some(Bytecode::new_raw(code)), ..Default::default() },
        );
    });
    let block = *context.block();
    let mut inspector = DebugInspector::new(opts).unwrap();
    let mut evm = Evm::<BaseEvmTypes>::new_with_execution_config(
        ExecutionConfig::for_spec_and_version(spec, version),
        spec,
        block,
        ethereum_tx_registry(spec),
        context.db.clone(),
        Precompiles::base(spec),
    );
    evm.set_inspector(&mut inspector);

    let tx = TxEnv {
        caller,
        gas_limit: 1_000_000,
        gas_price: 0,
        kind: TransactTo::Call(contract),
        data: Bytes::default(),
        nonce: 0,
        ..Default::default()
    };
    let envelope = tx.envelope();
    let res = evm.transact(&envelope).unwrap().detach();
    drop(evm);

    let trace = inspector.get_result(None, &envelope, &block, &res, context.db_mut()).unwrap();
    (trace, res.result.clone())
}

#[test]
fn test_geth_state_gas_tracer() {
    // SSTORE slot 0 from zero to one, then STOP.
    let (trace, gas) = trace_contract(
        SpecId::AMSTERDAM,
        GethDebugTracingOptions::state_gas_tracer(),
        bytes!("600160005500"),
    );
    assert!(gas.state_gas_spent() > 0);

    match trace {
        GethTrace::StateGasTracer(frame) => {
            assert_eq!(
                frame,
                StateGasTrace {
                    gas_used: gas.tx_gas_used(),
                    execution_gas_used: gas.execution_gas_spent(),
                    state_gas_used: gas.state_gas_spent(),
                    gas_refund: gas.refunded,
                }
            );
        }
        _ => panic!("Expected StateGasTracer"),
    }
}

#[test]
fn test_geth_eip8037_fields_follow_fork() {
    // SSTORE slot 0 from zero to one and restore it to zero. This exercises both positive and
    // negative per-opcode state-gas changes while leaving the transaction's final state gas at
    // zero.
    let code = hex!("6001600055600060005500");

    for (spec, enabled) in [(SpecId::OSAKA, false), (SpecId::AMSTERDAM, true)] {
        let (trace, gas) = trace_contract(spec, GethDebugTracingOptions::default(), code.into());
        assert_eq!(gas.state_gas_spent(), 0);

        let GethTrace::Default(frame) = trace else {
            panic!("Expected default tracer");
        };
        assert_eq!(frame.execution_gas_used, enabled.then_some(gas.execution_gas_spent()));
        assert_eq!(frame.state_gas_used, enabled.then_some(0));
        assert_eq!(frame.gas_refund, enabled.then_some(gas.refunded));

        let sstores =
            frame.struct_logs.iter().filter(|log| log.opcode() == "SSTORE").collect::<Vec<_>>();
        assert_eq!(sstores.len(), 2);
        if enabled {
            assert!(sstores[0].state_gas_cost.is_some_and(|cost| cost > 0), "{sstores:#?}");
            assert!(sstores[1].state_gas_cost.is_some_and(|cost| cost < 0), "{sstores:#?}");
            // The gas limit is below the transaction gas cap, so the reservoir stays empty and is
            // omitted.
            assert!(frame.struct_logs.iter().all(|log| log.state_gas_reservoir.is_none()));
        } else {
            assert!(
                frame
                    .struct_logs
                    .iter()
                    .all(|log| log.state_gas_cost.is_none() && log.state_gas_reservoir.is_none())
            );
        }

        let value = serde_json::to_value(&frame).unwrap();
        assert_eq!(value.get("executionGasUsed").is_some(), enabled);
        assert_eq!(value.get("stateGasUsed").is_some(), enabled);
        assert_eq!(value.get("gasRefund").is_some(), enabled);
        if enabled {
            let sstore_logs = value["structLogs"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|log| log["op"] == "SSTORE")
                .collect::<Vec<_>>();
            assert!(sstore_logs[0]["stateGasCost"].as_i64().is_some_and(|cost| cost > 0));
            assert!(sstore_logs[1]["stateGasCost"].as_i64().is_some_and(|cost| cost < 0));
        }

        let (trace, call_gas) = trace_contract(
            spec,
            GethDebugTracingOptions::call_tracer(CallConfig::default()),
            code.into(),
        );
        let GethTrace::CallTracer(frame) = trace else {
            panic!("Expected call tracer");
        };
        assert_eq!(
            frame.execution_gas_used,
            enabled.then(|| U256::from(call_gas.execution_gas_spent()))
        );
        assert_eq!(frame.state_gas_used, enabled.then_some(U256::ZERO));
        assert_eq!(frame.gas_refund, enabled.then(|| U256::from(call_gas.refunded)));

        // Empty-code calls do not initialize an interpreter, so the fork must also be captured at
        // frame entry.
        let (trace, empty_gas) =
            trace_contract(spec, GethDebugTracingOptions::default(), Bytes::new());
        let GethTrace::Default(frame) = trace else {
            panic!("Expected default tracer");
        };
        assert_eq!(frame.execution_gas_used, enabled.then_some(empty_gas.execution_gas_spent()));
        assert_eq!(frame.state_gas_used, enabled.then_some(0));
        assert_eq!(frame.gas_refund, enabled.then_some(empty_gas.refunded));
    }

    let mut version = Version::new(SpecId::AMSTERDAM);
    version.features.remove(EvmFeatures::EIP8037);
    let (trace, gas) = trace_contract_with_version(
        SpecId::AMSTERDAM,
        version,
        GethDebugTracingOptions::default(),
        code.into(),
    );
    assert_eq!(gas.state_gas_spent(), 0);

    let GethTrace::Default(frame) = trace else {
        panic!("Expected default tracer");
    };
    assert!(frame.execution_gas_used.is_none());
    assert!(frame.state_gas_used.is_none());
    assert!(frame.gas_refund.is_none());
    assert!(
        frame
            .struct_logs
            .iter()
            .all(|log| log.state_gas_cost.is_none() && log.state_gas_reservoir.is_none())
    );
}

#[test]
fn test_geth_mux_tracer() {
    /*
    contract LogTracing {
        event Log(address indexed addr, uint256 value);

        fallback() external payable {
            emit Log(msg.sender, msg.value);

            try this.nestedEmitWithFailure() {} catch {}
            try this.nestedEmitWithFailureAfterNestedEmit() {} catch {}
            this.nestedEmitWithSuccess();
        }

        function nestedEmitWithFailure() external {
            emit Log(msg.sender, 0);
            require(false, "nestedEmitWithFailure");
        }

        function nestedEmitWithFailureAfterNestedEmit() external {
            this.doubleNestedEmitWithSuccess();
            require(false, "nestedEmitWithFailureAfterNestedEmit");
        }

        function doubleNestedEmitWithSuccess() external {
            emit Log(msg.sender, 0);
            this.nestedEmitWithSuccess();
        }

        function nestedEmitWithSuccess() external {
            emit Log(msg.sender, 0);
        }

        function nestedRevert() external {
            this.nestedEmitWithFailure();
        }
    }
    */

    let mut evm = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    let code = hex!(
        "608060405234801561001057600080fd5b506103ac806100206000396000f3fe60806040526004361061003f5760003560e01c80630332ed131461014d5780636ae1ad40146101625780638384a00214610177578063de7eb4f31461018c575b60405134815233906000805160206103578339815191529060200160405180910390a2306001600160a01b0316636ae1ad406040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561009d57600080fd5b505af19250505080156100ae575060015b50306001600160a01b0316630332ed136040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156100ea57600080fd5b505af19250505080156100fb575060015b50306001600160a01b0316638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561013757600080fd5b505af115801561014b573d6000803e3d6000fd5b005b34801561015957600080fd5b5061014b6101a1565b34801561016e57600080fd5b5061014b610253565b34801561018357600080fd5b5061014b6102b7565b34801561019857600080fd5b5061014b6102dd565b306001600160a01b031663de7eb4f36040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156101dc57600080fd5b505af11580156101f0573d6000803e3d6000fd5b505060405162461bcd60e51b8152602060048201526024808201527f6e6573746564456d6974576974684661696c75726541667465724e6573746564604482015263115b5a5d60e21b6064820152608401915061024a9050565b60405180910390fd5b6040516000815233906000805160206103578339815191529060200160405180910390a260405162461bcd60e51b81526020600482015260156024820152746e6573746564456d6974576974684661696c75726560581b604482015260640161024a565b6040516000815233906000805160206103578339815191529060200160405180910390a2565b6040516000815233906000805160206103578339815191529060200160405180910390a2306001600160a01b0316638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561033c57600080fd5b505af1158015610350573d6000803e3d6000fd5b5050505056fef950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23ea2646970667358221220090a696b9fbd22c7d1cc2a0b6d4a48c32d3ba892480713689a3145b73cfeb02164736f6c63430008130033"
    );
    let deployer = Address::ZERO;
    let addr =
        deploy_contract(&mut evm, code.into(), deployer, SpecId::LONDON).created_address().unwrap();

    let call_config = CallConfig { only_top_call: Some(false), with_log: Some(true) };
    let flatcall_config =
        FlatCallConfig { convert_parity_errors: Some(true), include_precompiles: None };
    let prestate_config = PreStateConfig { diff_mode: Some(false), ..Default::default() };

    let config = MuxConfig(HashMap::from_iter([
        (GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FourByteTracer), None),
        (
            GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer),
            Some(GethDebugTracerConfig(serde_json::to_value(call_config).unwrap())),
        ),
        (
            GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::PreStateTracer),
            Some(GethDebugTracerConfig(serde_json::to_value(prestate_config).unwrap())),
        ),
        (
            GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FlatCallTracer),
            Some(GethDebugTracerConfig(serde_json::to_value(flatcall_config).unwrap())),
        ),
        (GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::StateGasTracer), None),
    ]));

    let mut insp = MuxInspector::try_from_config(config).unwrap();

    let mut evm = evm.with_inspector(&mut insp);

    let res = evm
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(addr),
            data: Bytes::default(), // call fallback
            nonce: 1,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success());

    let (ctx, inspector) = evm.ctx_inspector();
    let (tx, block) = (ctx.tx().envelope(), *ctx.block());
    let frame =
        inspector.try_into_mux_frame(&res.tx_result, &tx, &block, None, ctx.db_mut()).unwrap();

    assert_eq!(frame.0.len(), 5);
    assert!(frame.0.contains_key(&GethDebugTracerType::BuiltInTracer(
        GethDebugBuiltInTracerType::FourByteTracer
    )));
    assert!(
        frame.0.contains_key(&GethDebugTracerType::BuiltInTracer(
            GethDebugBuiltInTracerType::CallTracer
        ))
    );
    assert!(frame.0.contains_key(&GethDebugTracerType::BuiltInTracer(
        GethDebugBuiltInTracerType::PreStateTracer
    )));
    assert!(frame.0.contains_key(&GethDebugTracerType::BuiltInTracer(
        GethDebugBuiltInTracerType::FlatCallTracer
    )));
    assert!(frame.0.contains_key(&GethDebugTracerType::BuiltInTracer(
        GethDebugBuiltInTracerType::StateGasTracer
    )));

    let four_byte_frame = frame.0
        [&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FourByteTracer)]
        .clone();
    match four_byte_frame {
        GethTrace::FourByteTracer(four_byte_frame) => {
            assert_eq!(four_byte_frame.0.len(), 4);
            assert!(four_byte_frame.0.contains_key("0x0332ed13-0"));
            assert!(four_byte_frame.0.contains_key("0x6ae1ad40-0"));
            assert!(four_byte_frame.0.contains_key("0x8384a002-0"));
            assert!(four_byte_frame.0.contains_key("0xde7eb4f3-0"));
        }
        _ => panic!("Expected FourByteTracer"),
    }

    let call_frame = frame.0
        [&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)]
        .clone();
    match call_frame {
        GethTrace::CallTracer(call_frame) => {
            assert_eq!(call_frame.calls.len(), 3);
            assert_eq!(call_frame.logs.len(), 1);
        }
        _ => panic!("Expected CallTracer"),
    }

    let prestate_frame = frame.0
        [&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::PreStateTracer)]
        .clone();
    match prestate_frame {
        GethTrace::PreStateTracer(prestate_frame) => {
            if let PreStateFrame::Default(prestate_mode) = prestate_frame {
                assert_eq!(prestate_mode.0.len(), 2);
            } else {
                panic!("Expected Default PreStateFrame");
            }
        }
        _ => panic!("Expected PreStateTracer"),
    }

    let flatcall_frame = frame.0
        [&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FlatCallTracer)]
        .clone();
    match flatcall_frame {
        GethTrace::FlatCallTracer(traces) => {
            assert_eq!(traces.len(), 6);
            assert!(traces[0].trace.error.is_none());
            assert!(traces[1].trace.error.is_some());
            assert!(traces[2].trace.error.is_some());
            assert!(traces[3].trace.error.is_none());
            assert!(traces[4].trace.error.is_none());
            assert!(traces[5].trace.error.is_none());
        }
        _ => panic!("Expected FlatCallTracer"),
    }

    let state_gas_frame = frame.0
        [&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::StateGasTracer)]
        .clone();
    match state_gas_frame {
        GethTrace::StateGasTracer(state_gas) => {
            assert_eq!(
                state_gas,
                StateGasTrace {
                    gas_used: res.tx_result.result.tx_gas_used(),
                    execution_gas_used: res.tx_result.result.execution_gas_spent(),
                    state_gas_used: res.tx_result.result.state_gas_spent(),
                    gas_refund: res.tx_result.result.refunded,
                }
            );
        }
        _ => panic!("Expected StateGasTracer"),
    }
}

#[test]
fn test_geth_inspector_reset() {
    let insp = TracingInspector::new(TracingInspectorConfig::default_geth());

    let context = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::LONDON);

    assert_eq!(insp.traces().nodes().first().unwrap().trace.gas_limit, 0);

    let mut evm = context.build_mainnet_with_inspector(insp);
    let tx = TxEnv::builder()
        .caller(Address::ZERO)
        .gas_limit(1000000)
        .gas_price(Default::default())
        .kind(TxKind::Call(Address::ZERO))
        .build_fill();
    // first run inspector
    let res = evm.inspect_tx(tx.clone()).unwrap();
    assert!(res.result.is_success());
    assert_eq!(
        evm.inspector()
            .clone()
            .with_transaction_gas_limit(evm.ctx().tx().gas_limit)
            .traces()
            .nodes()
            .first()
            .unwrap()
            .trace
            .gas_limit,
        1000000
    );

    // reset the inspector
    evm.inspector().fuse();
    assert_eq!(evm.inspector().traces().nodes().first().unwrap().trace.gas_limit, 0);

    // second run inspector after reset
    let res = evm.inspect_tx(tx).unwrap();
    assert!(res.result.is_success());
    let gas_limit = evm.ctx().tx().gas_limit;
    assert_eq!(
        evm.into_inspector()
            .with_transaction_gas_limit(gas_limit)
            .traces()
            .nodes()
            .first()
            .unwrap()
            .trace
            .gas_limit,
        1000000
    );
}

#[test]
fn test_geth_calltracer_top_call_reverting() {
    /*
    Test that verifies the behavior of only_top_call with a reverting transaction.
    Uses the LogTracing contract which has functions that make nested calls and revert.
    */
    let mut evm = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    // Use the LogTracing contract from test_geth_calltracer_logs
    let code = hex!(
        "0x608060405234801561001057600080fd5b50610694806100206000396000f3fe60806040526004361061004e5760003560e01c80630332ed13146101af5780636ae1ad40146101c65780638384a002146101dd578063c8cc8494146101f4578063de7eb4f31461020b5761004f565b5b3373ffffffffffffffffffffffffffffffffffffffff167ff950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23e3460405161009591906104d4565b60405180910390a23073ffffffffffffffffffffffffffffffffffffffff16636ae1ad406040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156100e557600080fd5b505af19250505080156100f6575060015b503073ffffffffffffffffffffffffffffffffffffffff16630332ed136040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561013f57600080fd5b505af1925050508015610150575060015b503073ffffffffffffffffffffffffffffffffffffffff16638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561019957600080fd5b505af11580156101ad573d6000803e3d6000fd5b005b3480156101bb57600080fd5b506101c4610222565b005b3480156101d257600080fd5b506101db6102c5565b005b3480156101e957600080fd5b506101f2610357565b005b34801561020057600080fd5b506102096103a8565b005b34801561021757600080fd5b5061022061040a565b005b3073ffffffffffffffffffffffffffffffffffffffff1663de7eb4f36040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561026a57600080fd5b505af115801561027e573d6000803e3d6000fd5b5050505060006102c3576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016102ba90610572565b60405180910390fd5b565b3373ffffffffffffffffffffffffffffffffffffffff167ff950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23e600060405161030c91906105d7565b60405180910390a26000610355576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161034c9061063e565b60405180910390fd5b565b3373ffffffffffffffffffffffffffffffffffffffff167ff950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23e600060405161039e91906105d7565b60405180910390a2565b3073ffffffffffffffffffffffffffffffffffffffff16636ae1ad406040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156103f057600080fd5b505af1158015610404573d6000803e3d6000fd5b50505050565b3373ffffffffffffffffffffffffffffffffffffffff167ff950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23e600060405161045191906105d7565b60405180910390a23073ffffffffffffffffffffffffffffffffffffffff16638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156104a157600080fd5b505af11580156104b5573d6000803e3d6000fd5b50505050565b6000819050919050565b6104ce816104bb565b82525050565b60006020820190506104e960008301846104c5565b92915050565b600082825260208201905092915050565b7f6e6573746564456d6974576974684661696c75726541667465724e657374656460008201527f456d697400000000000000000000000000000000000000000000000000000000602082015250565b600061055c6024836104ef565b915061056782610500565b604082019050919050565b6000602082019050818103600083015261058b8161054f565b9050919050565b6000819050919050565b6000819050919050565b60006105c16105bc6105b784610592565b61059c565b6104bb565b9050919050565b6105d1816105a6565b82525050565b60006020820190506105ec60008301846105c8565b92915050565b7f6e6573746564456d6974576974684661696c7572650000000000000000000000600082015250565b60006106286015836104ef565b9150610633826105f2565b602082019050919050565b600060208201905081810360008301526106578161061b565b905091905056fea264697066735822122071d074b2a07496c0c9168e0a9fa623892624715f6fb50195649cbea96e486eed64736f6c634300080d0033"
    );
    let deployer = Address::ZERO;
    let addr =
        deploy_contract(&mut evm, code.into(), deployer, SpecId::LONDON).created_address().unwrap();

    // Test with only_top_call = true on a transaction that has nested calls and reverts
    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth());
    let mut evm = evm.with_inspector(&mut insp);

    // Call nestedEmitWithFailureAfterNestedEmit which has nested calls before reverting
    let res = evm
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(addr),
            data: bytes!("0332ed13"), // nestedEmitWithFailureAfterNestedEmit() selector
            nonce: 1,
            ..Default::default()
        })
        .unwrap();

    assert!(!res.result.is_success());

    // Get call traces with only_top_call = true
    let call_config_top = CallConfig { only_top_call: Some(true), with_log: Some(false) };
    let call_frame_top = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(call_config_top, res.result.tx_gas_used());

    // With only_top_call = true, we should not see any subcalls in the trace
    assert_eq!(call_frame_top.calls.len(), 0, "Should have no subcalls when only_top_call is true");
    assert!(call_frame_top.error.is_some(), "Top call should have an error");

    // Now test with only_top_call = false to verify we see the nested structure
    let mut insp2 = TracingInspector::new(TracingInspectorConfig::default_geth());
    let mut evm2 = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    let addr2 = deploy_contract(&mut evm2, code.into(), deployer, SpecId::LONDON)
        .created_address()
        .unwrap();
    let mut evm2 = evm2.with_inspector(&mut insp2);

    let res2 = evm2
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(addr2),
            data: bytes!("0332ed13"), // nestedEmitWithFailureAfterNestedEmit() selector
            nonce: 1,
            ..Default::default()
        })
        .unwrap();

    assert!(!res2.result.is_success());

    // Get call traces with only_top_call = false (default)
    let call_config_all = CallConfig { only_top_call: Some(false), with_log: Some(false) };
    let call_frame_all = insp2
        .with_transaction_gas_used(res2.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(call_config_all, res2.result.tx_gas_used());

    // nestedEmitWithFailureAfterNestedEmit calls doubleNestedEmitWithSuccess which calls
    // nestedEmitWithSuccess So we should see nested calls when only_top_call = false
    assert_eq!(
        call_frame_all.calls.len(),
        1,
        "Should have one subcall for doubleNestedEmitWithSuccess"
    );
    assert!(call_frame_all.error.is_some(), "Top call should have an error");
    assert!(call_frame_all.calls[0].error.is_none(), "doubleNestedEmitWithSuccess should succeed");
    assert_eq!(
        call_frame_all.calls[0].calls.len(),
        1,
        "doubleNestedEmitWithSuccess should call nestedEmitWithSuccess"
    );
}

#[test]
fn test_geth_calltracer_nested_revert() {
    /*
    Test that verifies the behavior of only_top_call with the nestedRevert function.
    This function calls nestedEmitWithFailure which emits a log and then reverts.
    */
    let mut evm = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    // Use the LogTracing contract with nestedRevert function
    let code = hex!(
        "608060405234801561001057600080fd5b50610694806100206000396000f3fe60806040526004361061004e5760003560e01c80630332ed13146101af5780636ae1ad40146101c65780638384a002146101dd578063c8cc8494146101f4578063de7eb4f31461020b5761004f565b5b3373ffffffffffffffffffffffffffffffffffffffff167ff950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23e3460405161009591906104d4565b60405180910390a23073ffffffffffffffffffffffffffffffffffffffff16636ae1ad406040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156100e557600080fd5b505af19250505080156100f6575060015b503073ffffffffffffffffffffffffffffffffffffffff16630332ed136040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561013f57600080fd5b505af1925050508015610150575060015b503073ffffffffffffffffffffffffffffffffffffffff16638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561019957600080fd5b505af11580156101ad573d6000803e3d6000fd5b005b3480156101bb57600080fd5b506101c4610222565b005b3480156101d257600080fd5b506101db6102c5565b005b3480156101e957600080fd5b506101f2610357565b005b34801561020057600080fd5b506102096103a8565b005b34801561021757600080fd5b5061022061040a565b005b3073ffffffffffffffffffffffffffffffffffffffff1663de7eb4f36040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561026a57600080fd5b505af115801561027e573d6000803e3d6000fd5b5050505060006102c3576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016102ba90610572565b60405180910390fd5b565b3373ffffffffffffffffffffffffffffffffffffffff167ff950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23e600060405161030c91906105d7565b60405180910390a26000610355576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161034c9061063e565b60405180910390fd5b565b3373ffffffffffffffffffffffffffffffffffffffff167ff950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23e600060405161039e91906105d7565b60405180910390a2565b3073ffffffffffffffffffffffffffffffffffffffff16636ae1ad406040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156103f057600080fd5b505af1158015610404573d6000803e3d6000fd5b50505050565b3373ffffffffffffffffffffffffffffffffffffffff167ff950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23e600060405161045191906105d7565b60405180910390a23073ffffffffffffffffffffffffffffffffffffffff16638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156104a157600080fd5b505af11580156104b5573d6000803e3d6000fd5b50505050565b6000819050919050565b6104ce816104bb565b82525050565b60006020820190506104e960008301846104c5565b92915050565b600082825260208201905092915050565b7f6e6573746564456d6974576974684661696c75726541667465724e657374656460008201527f456d697400000000000000000000000000000000000000000000000000000000602082015250565b600061055c6024836104ef565b915061056782610500565b604082019050919050565b6000602082019050818103600083015261058b8161054f565b9050919050565b6000819050919050565b6000819050919050565b60006105c16105bc6105b784610592565b61059c565b6104bb565b9050919050565b6105d1816105a6565b82525050565b60006020820190506105ec60008301846105c8565b92915050565b7f6e6573746564456d6974576974684661696c7572650000000000000000000000600082015250565b60006106286015836104ef565b9150610633826105f2565b602082019050919050565b600060208201905081810360008301526106578161061b565b905091905056fea264697066735822122071d074b2a07496c0c9168e0a9fa623892624715f6fb50195649cbea96e486eed64736f6c634300080d0033"
    );
    let deployer = Address::ZERO;
    let addr =
        deploy_contract(&mut evm, code.into(), deployer, SpecId::LONDON).created_address().unwrap();

    // Test with only_top_call = true
    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth());
    let mut evm = evm.with_inspector(&mut insp);

    // Call nestedRevert which calls nestedEmitWithFailure
    let res = evm
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(addr),
            data: bytes!("c8cc8494"), // nestedRevert() selector
            nonce: 1,
            ..Default::default()
        })
        .unwrap();

    assert!(!res.result.is_success());

    // Get call traces with only_top_call = true
    let call_config_top = CallConfig { only_top_call: Some(true), with_log: Some(false) };
    let call_frame_top = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(call_config_top, res.result.tx_gas_used());

    // With only_top_call = true, we should not see the subcall to nestedEmitWithFailure
    assert_eq!(call_frame_top.calls.len(), 0, "Should have no subcalls when only_top_call is true");
    assert!(call_frame_top.error.is_some(), "Top call should have an error");

    // Now test with only_top_call = false
    let mut insp2 = TracingInspector::new(TracingInspectorConfig::default_geth());
    let mut evm2 = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    let addr2 = deploy_contract(&mut evm2, code.into(), deployer, SpecId::LONDON)
        .created_address()
        .unwrap();
    let mut evm2 = evm2.with_inspector(&mut insp2);

    let res2 = evm2
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(addr2),
            data: bytes!("c8cc8494"), // nestedRevert() selector
            nonce: 1,
            ..Default::default()
        })
        .unwrap();

    assert!(!res2.result.is_success());

    // Get call traces with only_top_call = false
    let call_config_all = CallConfig { only_top_call: Some(false), with_log: Some(false) };
    let call_frame_all = insp2
        .with_transaction_gas_used(res2.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(call_config_all, res2.result.tx_gas_used());

    // nestedRevert calls nestedEmitWithFailure, so we should see one subcall
    assert_eq!(call_frame_all.calls.len(), 1, "Should have one subcall to nestedEmitWithFailure");
    assert!(call_frame_all.error.is_some(), "Top call should have an error");
    assert!(
        call_frame_all.calls[0].error.is_some(),
        "nestedEmitWithFailure should also have an error"
    );

    // Test revert with topcall
    let mut insp3 = TracingInspector::new(TracingInspectorConfig::default_geth().record_logs());
    let mut evm3 = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    let addr3 = deploy_contract(&mut evm3, code.into(), deployer, SpecId::LONDON)
        .created_address()
        .unwrap();
    let mut evm3 = evm3.with_inspector(&mut insp3);

    let res3 = evm3
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(addr3),
            data: bytes!("c8cc8494"), // nestedRevert() selector
            nonce: 1,
            ..Default::default()
        })
        .unwrap();

    assert!(!res3.result.is_success());

    // Get call traces with logs enabled and only_top_call = false
    let call_config_logs = CallConfig { only_top_call: Some(true), with_log: Some(true) };
    let top_call = insp3
        .with_transaction_gas_used(res3.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(call_config_logs, res3.result.tx_gas_used());

    // nestedEmitWithFailure emits a log before reverting, but since it reverts, the log should not
    // be included
    assert!(top_call.calls.is_empty(), "Should have no subcalls");
    assert!(top_call.logs.is_empty(), "Top call logs should be empty because it reverted");
    assert!(top_call.error.is_some(), "Top call should have an error");
    assert!(top_call.revert_reason.is_some(), "Top call should have a revert reason");
}

#[test]
fn test_geth_prestate_disable_code_in_diff_mode() {
    /*
    Test that verifies the disableCode flag works correctly in diff mode for PreStateTracer.
    When disableCode is true, code should be excluded from both pre and post states.
    */
    let mut evm = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    // Deploy a simple contract
    let code = hex!(
        "608060405234801561001057600080fd5b506103ac806100206000396000f3fe60806040526004361061003f5760003560e01c80630332ed131461014d5780636ae1ad40146101625780638384a00214610177578063de7eb4f31461018c575b60405134815233906000805160206103578339815191529060200160405180910390a2306001600160a01b0316636ae1ad406040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561009d57600080fd5b505af19250505080156100ae575060015b50306001600160a01b0316630332ed136040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156100ea57600080fd5b505af19250505080156100fb575060015b50306001600160a01b0316638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561013757600080fd5b505af115801561014b573d6000803e3d6000fd5b005b34801561015957600080fd5b5061014b6101a1565b34801561016e57600080fd5b5061014b610253565b34801561018357600080fd5b5061014b6102b7565b34801561019857600080fd5b5061014b6102dd565b306001600160a01b031663de7eb4f36040518163ffffffff1660e01b8152600401600060405180830381600087803b1580156101dc57600080fd5b505af11580156101f0573d6000803e3d6000fd5b505060405162461bcd60e51b8152602060048201526024808201527f6e6573746564456d6974576974684661696c75726541667465724e6573746564604482015263115b5a5d60e21b6064820152608401915061024a9050565b60405180910390fd5b6040516000815233906000805160206103578339815191529060200160405180910390a260405162461bcd60e51b81526020600482015260156024820152746e6573746564456d6974576974684661696c75726560581b604482015260640161024a565b6040516000815233906000805160206103578339815191529060200160405180910390a2565b6040516000815233906000805160206103578339815191529060200160405180910390a2306001600160a01b0316638384a0026040518163ffffffff1660e01b8152600401600060405180830381600087803b15801561033c57600080fd5b505af1158015610350573d6000803e3d6000fd5b5050505056fef950957d2407bed19dc99b718b46b4ce6090c05589006dfb86fd22c34865b23ea2646970667358221220090a696b9fbd22c7d1cc2a0b6d4a48c32d3ba892480713689a3145b73cfeb02164736f6c63430008130033"
    );
    let deployer = Address::ZERO;
    let addr =
        deploy_contract(&mut evm, code.into(), deployer, SpecId::LONDON).created_address().unwrap();

    // Test with diff_mode=true and disable_code=true
    let prestate_config_no_code =
        PreStateConfig { diff_mode: Some(true), disable_code: Some(true), ..Default::default() };

    let mut insp = TracingInspector::new(TracingInspectorConfig::from_geth_prestate_config(
        &prestate_config_no_code,
    ));
    let mut db = evm.ctx.db.clone();

    let res = {
        let mut evm_with_insp = evm.with_inspector(&mut insp);
        evm_with_insp
            .inspect_tx(TxEnv {
                caller: deployer,
                gas_limit: 1000000,
                kind: TransactTo::Call(addr),
                data: bytes!("8384a002"), // nestedEmitWithSuccess() selector
                nonce: 1,
                ..Default::default()
            })
            .unwrap()
    };
    assert!(res.result.is_success());

    let frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_prestate_traces(&res.tx_result, &prestate_config_no_code, &mut db)
        .unwrap();

    // Verify that code is not present in either pre or post states when disable_code=true
    match frame {
        PreStateFrame::Diff(diff_mode) => {
            // Check that no account in pre state has code
            for account_state in diff_mode.pre.values() {
                assert!(
                    account_state.code.is_none(),
                    "Code should be None in pre state when disable_code=true"
                );
            }

            // Check that no account in post state has code
            for account_state in diff_mode.post.values() {
                assert!(
                    account_state.code.is_none(),
                    "Code should be None in post state when disable_code=true"
                );
            }
        }
        _ => panic!("Expected Diff mode PreStateFrame"),
    }

    // Now test with diff_mode=true and disable_code=false (default)
    // To see code in the diff, we need to deploy during the traced transaction
    let prestate_config_with_code =
        PreStateConfig { diff_mode: Some(true), disable_code: Some(false), ..Default::default() };

    let mut insp2 = TracingInspector::new(TracingInspectorConfig::from_geth_prestate_config(
        &prestate_config_with_code,
    ));
    let evm2 = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();
    let mut db2 = evm2.ctx.db.clone();

    let res2 = {
        let mut evm2_with_insp = evm2.with_inspector(&mut insp2);
        // Deploy contract during traced transaction so code appears in diff
        evm2_with_insp
            .inspect_tx(TxEnv {
                caller: deployer,
                gas_limit: 1000000,
                kind: TransactTo::Create,
                data: code.into(),
                nonce: 0,
                ..Default::default()
            })
            .unwrap()
    };
    assert!(res2.result.is_success());

    let frame2 = insp2
        .with_transaction_gas_used(res2.result.tx_gas_used())
        .geth_builder()
        .geth_prestate_traces(&res2.tx_result, &prestate_config_with_code, &mut db2)
        .unwrap();

    // Verify that code IS present when disable_code=false
    match frame2 {
        PreStateFrame::Diff(diff_mode) => {
            let mut found_code = false;

            // Check pre state for accounts with code
            for (addr, account_state) in diff_mode.pre.iter() {
                if let Some(code) = &account_state.code {
                    assert!(
                        !code.is_empty(),
                        "Account {addr:?} in pre state has code field but it's empty"
                    );
                    found_code = true;
                }
            }

            // Check post state for accounts with code
            for (addr, account_state) in diff_mode.post.iter() {
                if let Some(code) = &account_state.code {
                    assert!(
                        !code.is_empty(),
                        "Account {addr:?} in post state has code field but it's empty"
                    );
                    found_code = true;
                }
            }

            assert!(
                found_code,
                "When disable_code=false, at least one account should have code in the diff"
            );
        }
        _ => panic!("Expected Diff mode PreStateFrame"),
    }
}

#[test]
fn test_geth_calltracer_null_bytes_revert_reason_omitted() {
    /*
    Test that verifies revertReason field is omitted when revert data contains only null bytes.
    This simulates scenarios where contract reverts with empty or null-byte-only data,
    ensuring compatibility with Geth behavior of omitting such meaningless revert reasons.
    */
    let mut evm = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    // Deploy a simple contract that reverts with empty or null bytes
    // This bytecode reverts with 32 null bytes: revert(0, 32)
    // 60206000fd - PUSH1 32, PUSH1 0, REVERT
    let code = hex!(
        "608060405234801561001057600080fd5b5060988061001f6000396000f3fe6080604052348015600f57600080fd5b506004361060285760003560e01c80633bc5de3014602d575b600080fd5b60336035565b005b60206000fd5b0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    );

    let deployer = Address::ZERO;
    let addr =
        deploy_contract(&mut evm, code.into(), deployer, SpecId::LONDON).created_address().unwrap();

    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth());
    let mut evm = evm.with_inspector(&mut insp);

    // Call function that reverts with null bytes
    let res = evm
        .inspect_tx(TxEnv {
            caller: deployer,
            kind: TxKind::Call(addr),
            data: bytes!("3bc5de30"), // call function selector
            gas_limit: 1_000_000,
            nonce: 1, // Set correct nonce after contract deployment
            ..Default::default()
        })
        .unwrap();

    let call_config = CallConfig::default();
    let call_frame = insp.geth_builder().geth_call_traces(call_config, res.result.tx_gas_used());

    assert!(call_frame.error.is_some(), "Call should have an error");

    assert!(
        call_frame.revert_reason.is_none(),
        "revertReason should be omitted for null-byte-only revert data"
    );

    // Test JSON serialization to ensure field is omitted
    assert!(
        !serde_json::to_value(&call_frame)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("revertReason"),
        "revertReason field should not be present in JSON when containing only null bytes"
    );
}

#[test]
fn test_geth_prestate_diff_selfdestruct_london() {
    test_geth_prestate_diff_selfdestruct(SpecId::LONDON);
}

#[test]
fn test_geth_prestate_diff_selfdestruct_cancun() {
    test_geth_prestate_diff_selfdestruct(SpecId::CANCUN);
}

#[test]
fn test_geth_default_tracer_omits_empty_return_data() {
    let contract = address!("0xc000000000000000000000000000000000000003");
    let caller = address!("0xa000000000000000000000000000000000000003");
    let code = hex!("00");

    let context = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::LONDON)
        .modify_db_chained(|db| {
            db.insert_account_info(
                &contract,
                AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
            );
            db.insert_account_info(
                &caller,
                AccountInfo { balance: U256::from(1_000_000_000), ..Default::default() },
            );
        });

    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth());
    let mut evm = context.build_mainnet().with_inspector(&mut insp);

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1_000_000,
            gas_price: 0,
            kind: TransactTo::Call(contract),
            data: Bytes::default(),
            nonce: 0,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "Transaction should succeed: {res:#?}");

    let frame =
        insp.with_transaction_gas_used(res.result.tx_gas_used()).geth_builder().geth_traces(
            res.result.tx_gas_used(),
            !res.result.is_success(),
            res.result.output().unwrap_or_default().clone(),
            GethDefaultTracingOptions::default().enable_return_data(),
        );

    assert!(!frame.struct_logs.is_empty(), "Expected struct logs for STOP execution");
    assert!(frame.struct_logs.iter().all(|log| log.return_data.is_none()));

    let struct_logs = serde_json::to_value(&frame)
        .unwrap()
        .get("structLogs")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap();

    assert!(struct_logs.iter().all(|log| log.get("returnData").is_none()));
}

fn test_geth_prestate_diff_selfdestruct(spec_id: SpecId) {
    /*
    contract DummySelfDestruct {
        constructor() payable {}
        function close() public {
            selfdestruct(payable(msg.sender));
        }
    }
    */

    // simple contract that selfdestructs when a function is called
    let code = hex!(
        "608080604052606b908160108239f3fe6004361015600c57600080fd5b6000803560e01c6343d726d614602157600080fd5b346032578060031936011260325733ff5b80fdfea2646970667358221220f393fc6be90126d52315ccd38ae6608ac4fd5bef4c59e119e280b2a2b149d0dc64736f6c63430008190033"
    );

    let deployer = alloy_primitives::address!("341348115259a8bf69f1f50101c227fced83bac6");
    let value = U256::from(69);

    // Deploy the contract in a separate transaction first
    let mut context = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_db_chained(|db| {
            db.insert_account_info(&deployer, AccountInfo { balance: value, ..Default::default() });
        })
        .modify_cfg_chained(|cfg| cfg.spec = spec_id);

    context.modify_tx(|tx| tx.value = value);
    let mut evm = context.build_mainnet();
    let output = deploy_contract(&mut evm, code.into(), deployer, spec_id);
    let addr = output.created_address().unwrap();

    // Create inspector with diff mode enabled
    let prestate_config =
        PreStateConfig { diff_mode: Some(true), disable_code: Some(false), ..Default::default() };
    let insp =
        TracingInspector::new(TracingInspectorConfig::from_geth_prestate_config(&prestate_config));

    let mut evm = evm.with_inspector(insp);

    let res = evm
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(addr),
            data: bytes!("43d726d6"),
            nonce: 1,
            ..Default::default()
        })
        .unwrap();

    assert!(res.result.is_success(), "{res:#?}");

    // Get the prestate diff traces
    let mut db = evm.ctx.db.clone();
    let insp = evm.into_inspector();
    let frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_prestate_traces(&res.tx_result, &prestate_config, &mut db)
        .unwrap();

    match frame {
        PreStateFrame::Diff(diff_mode) => {
            // In LONDON, selfdestruct actually destroys the account
            // In CANCUN+, due to EIP-6780, selfdestruct on an existing contract only transfers
            // funds and doesn't actually destroy it
            let is_post_cancun = spec_id >= SpecId::CANCUN;

            if is_post_cancun {
                // In CANCUN+, the account is NOT selfdestructed (just balance transfer)
                // so it WILL be in post state with a changed balance
                assert!(
                    diff_mode.post.contains_key(&addr),
                    "In CANCUN+, non-selfdestructed account should be in post state"
                );
            } else {
                // In pre-CANCUN (e.g. LONDON), the account IS selfdestructed
                // so it should NOT be in the post state
                assert!(
                    !diff_mode.post.contains_key(&addr),
                    "Selfdestructed account should NOT be in post state (LONDON)"
                );

                // The account should be in pre state since it existed before
                assert!(
                    diff_mode.pre.contains_key(&addr),
                    "Selfdestructed account should be in pre state (LONDON)"
                );
            }
        }
        _ => panic!("Expected Diff mode PreStateFrame"),
    }
}

/// EIP-7708: Verifies that when a value-transferring CALL to a precompile occurs under AMSTERDAM,
/// the resulting EIP-7708 transfer log in the call tracer has `ETH_TRANSFER_LOG_ADDRESS` as its
/// emitter address — not the execution address of the call frame.
#[test]
fn test_geth_calltracer_logs_eip7708() {
    // Bytecode: CALL(0xFFFF gas, 0x01 ecrecover, 1 wei, 0, 0, 0, 0); STOP
    // This calls the ecrecover precompile with 1 wei of value.
    let code = hex!("60006000600060006001600161FFFFF100");
    let contract = address!("0xc000000000000000000000000000000000000001");
    let caller = address!("0xa000000000000000000000000000000000000001");

    let context = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::AMSTERDAM)
        .modify_db_chained(|db| {
            // Fund the contract so it can send 1 wei
            db.insert_account_info(
                &contract,
                AccountInfo {
                    balance: U256::from(1_000_000),
                    code: Some(Bytecode::new_raw(code.into())),
                    ..Default::default()
                },
            );
            // Fund the caller
            db.insert_account_info(
                &caller,
                AccountInfo { balance: U256::from(1_000_000_000), ..Default::default() },
            );
        });

    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth().record_logs());

    let mut evm = context.build_mainnet().with_inspector(&mut insp);

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1_000_000,
            gas_price: 0,
            kind: TransactTo::Call(contract),
            data: Bytes::default(),
            nonce: 0,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "Transaction should succeed: {res:#?}");

    let call_frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(CallConfig::default().with_log(), res.result.tx_gas_used());

    // The top-level call should have one subcall (the CALL to ecrecover precompile).
    // Under AMSTERDAM with value transfer, the subcall to the precompile should have
    // EIP-7708 transfer logs forwarded to the inspector.
    //
    // Find the EIP-7708 log and verify its address is ETH_TRANSFER_LOG_ADDRESS.
    let mut found_eip7708_log = false;

    // Check top-level logs
    for log in &call_frame.logs {
        if log.address == Some(ETH_TRANSFER_LOG_ADDRESS) {
            found_eip7708_log = true;
        }
    }

    // Check subcall logs (the precompile call frame)
    for subcall in &call_frame.calls {
        for log in &subcall.logs {
            if log.address == Some(ETH_TRANSFER_LOG_ADDRESS) {
                found_eip7708_log = true;
            }
            // The log address must NOT be the contract address or the precompile address;
            // it must be the ETH_TRANSFER_LOG_ADDRESS for EIP-7708 logs.
            assert_ne!(
                log.address,
                Some(contract),
                "EIP-7708 log address should not be the contract address"
            );
        }
    }

    assert!(found_eip7708_log, "Expected at least one EIP-7708 transfer log");
}

/// Verifies that regular LOG opcode emissions still have the correct contract address
/// as the log emitter in call tracer output.
#[test]
fn test_geth_calltracer_logs_address_regular() {
    // Bytecode: LOG0 with 0 bytes of data, then STOP
    // PUSH1 0x00  // size = 0
    // PUSH1 0x00  // offset = 0
    // LOG0
    // STOP
    let code = hex!("60006000A000");
    let contract = address!("0xc000000000000000000000000000000000000002");
    let caller = address!("0xa000000000000000000000000000000000000002");

    let context = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::LONDON)
        .modify_db_chained(|db| {
            db.insert_account_info(
                &contract,
                AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
            );
            db.insert_account_info(
                &caller,
                AccountInfo { balance: U256::from(1_000_000_000), ..Default::default() },
            );
        });

    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth().record_logs());

    let mut evm = context.build_mainnet().with_inspector(&mut insp);

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1_000_000,
            gas_price: 0,
            kind: TransactTo::Call(contract),
            data: Bytes::default(),
            nonce: 0,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "Transaction should succeed: {res:#?}");

    let call_frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(CallConfig::default().with_log(), res.result.tx_gas_used());

    // The top-level call should have one log with the contract address as the emitter.
    assert_eq!(call_frame.logs.len(), 1, "Expected exactly one log");
    assert_eq!(
        call_frame.logs[0].address,
        Some(contract),
        "Regular log should have the contract address as emitter"
    );
}

/// Regression test: verifies that when proxy A performs a DELEGATECALL into implementation B,
/// and B's code emits a log, the log emitter in the call tracer output is A (the execution
/// context / proxy), not B (the bytecode / implementation address).
///
/// This guards the `CallLog.address` model change: we now preserve `Log.address` from the EVM
/// rather than reconstructing it from `execution_address()`.
#[test]
fn test_geth_calltracer_logs_delegatecall() {
    let proxy = Address::repeat_byte(0xaa);
    let implementation = Address::repeat_byte(0xbb);
    let caller = address!("0xa000000000000000000000000000000000000099");

    // Implementation bytecode: LOG0(offset=0, size=0); STOP
    let impl_code = hex!("60006000A000");

    // Proxy bytecode: DELEGATECALL(gas=0xFFFF, addr=implementation, 0, 0, 0, 0); STOP
    let proxy_code = {
        let code = [
            &hex!("6000600060006000")[..], // retSize, retOffset, argsSize, argsOffset
            &[0x73][..],                   // PUSH20
            implementation.as_slice(),     // implementation address
            &hex!("61FFFF")[..],           // PUSH2 gas
            &[0xF4][..],                   // DELEGATECALL
            &[0x00][..],                   // STOP
        ]
        .concat();
        Bytes::from(code)
    };

    let context = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::LONDON)
        .modify_db_chained(|db| {
            db.insert_account_info(
                &proxy,
                AccountInfo { code: Some(Bytecode::new_raw(proxy_code)), ..Default::default() },
            );
            db.insert_account_info(
                &implementation,
                AccountInfo {
                    code: Some(Bytecode::new_raw(impl_code.into())),
                    ..Default::default()
                },
            );
            db.insert_account_info(
                &caller,
                AccountInfo { balance: U256::from(1_000_000_000), ..Default::default() },
            );
        });

    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth().record_logs());

    let mut evm = context.build_mainnet().with_inspector(&mut insp);

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1_000_000,
            gas_price: 0,
            kind: TransactTo::Call(proxy),
            data: Bytes::default(),
            nonce: 0,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "Transaction should succeed: {res:#?}");

    let call_frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_call_traces(CallConfig::default().with_log(), res.result.tx_gas_used());

    // The top-level call is to the proxy. It should have one subcall (the DELEGATECALL).
    assert_eq!(call_frame.calls.len(), 1, "Expected one subcall (DELEGATECALL)");

    let delegate_frame = &call_frame.calls[0];
    assert_eq!(delegate_frame.typ, "DELEGATECALL");
    assert_eq!(delegate_frame.logs.len(), 1, "DELEGATECALL frame should contain the emitted log");

    // The log emitter must be the proxy (execution context), not the implementation.
    assert_eq!(
        delegate_frame.logs[0].address,
        Some(proxy),
        "Log emitter in DELEGATECALL frame must be the proxy (execution context)"
    );
    assert_ne!(
        delegate_frame.logs[0].address,
        Some(implementation),
        "Log emitter must NOT be the implementation (bytecode) address"
    );
}

/// Exercise JSON options, tracer dispatch, EVM execution, and serialized trace output together.
#[test]
fn test_geth_opcode_limit_end_to_end() {
    let account = address!("1000000000000000000000000000000000000001");
    let child = Address::with_last_byte(0xff);
    for terminal in [op::RETURN, op::REVERT] {
        let run = |options: Value| {
            let options: GethDebugTracingOptions = serde_json::from_value(options).unwrap();
            let mut inspector = DebugInspector::new(options).unwrap();
            // Execute a child call, then write and return/revert with 0x2a after capture stops.
            let mut code = hex!("6000600060006000600060ff61fffff150602a60005360016000").to_vec();
            code.push(terminal);
            let context =
                Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
                    for (addr, code) in [(account, Bytes::from(code)), (child, bytes!("60015000"))]
                    {
                        db.insert_account_info(
                            &addr,
                            AccountInfo {
                                code: Some(Bytecode::new_raw(code)),
                                ..Default::default()
                            },
                        );
                    }
                });
            let mut evm = context.build_mainnet().with_inspector(&mut inspector);
            let result = evm
                .inspect_tx(TxEnv {
                    kind: TxKind::Call(account),
                    gas_limit: 200_000,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(result.result.is_success(), terminal == op::RETURN);
            assert_eq!(result.result.output().unwrap(), &Bytes::from_static(&[0x2a]));

            let (ctx, inspector) = evm.ctx_inspector();
            let tx = ctx.tx().envelope();
            let block = *ctx.block();
            let trace =
                inspector.get_result(None, &tx, &block, &result.tx_result, ctx.db_mut()).unwrap();
            (serde_json::to_value(trace).unwrap(), result.result.tx_gas_used())
        };

        let (full, gas_used) = run(json!({}));
        assert_eq!(full["gas"], gas_used);
        assert_eq!(full["failed"], terminal == op::REVERT);
        assert_eq!(full["returnValue"], "0x2a");
        let steps = full["structLogs"].as_array().unwrap();
        assert!(steps.len() > 12);
        assert_eq!(steps[8]["depth"], 2);
        assert_eq!(steps[11]["depth"], 1);

        // The limit counts bytes of JSON across call frames, including a cap inside the child.
        // geth logs a step while the JSON written so far is within the limit, so the bytes of the
        // first `steps - 1` steps let `steps` steps through.
        let sizes: Vec<_> = steps.iter().map(geth_json_len).collect();
        for steps in [2, 9, 12] {
            let limit: usize = sizes[..steps - 1].iter().sum();
            let (limited, limited_gas) = run(json!({ "limit": limit }));
            let mut expected = full.clone();
            expected["structLogs"].as_array_mut().unwrap().truncate(steps);
            assert_eq!(limited, expected);
            assert_eq!(limited_gas, gas_used);
        }
        assert_eq!(run(json!({ "limit": 0 })).0, full);

        // The same JSON option must not truncate named tracer output.
        let calls = run(json!({ "tracer": "callTracer" })).0;
        assert_eq!(calls["calls"].as_array().unwrap().len(), 1);
        assert_eq!(run(json!({ "tracer": "callTracer", "limit": 2 })).0, calls);
    }
}

/// geth emits a child's steps right after the call step that entered it. A zero-value call to an
/// excluded precompile attaches no child, so it must not take the next call's child.
#[test]
fn test_geth_struct_logs_follow_calls_to_precompiles() {
    let account = address!("1000000000000000000000000000000000000001");
    let child = address!("0000000000000000000000000000000000001234");
    let call = |target: [u8; 2]| {
        [
            vec![op::PUSH1, 0, op::PUSH1, 0, op::PUSH1, 0, op::PUSH1, 0, op::PUSH1, 0],
            vec![op::PUSH2, target[0], target[1], op::PUSH2, 0xff, 0xff, op::CALL, op::POP],
        ]
        .concat()
    };
    // Call the identity precompile, then the child, which runs a few opcodes.
    let code = [call([0, 4]), call([0x12, 0x34]), vec![op::STOP]].concat();
    let child_code = vec![op::PUSH1, 1, op::PUSH1, 1, op::ADD, op::STOP];

    let context = Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
        for (addr, code) in [(account, code), (child, child_code)] {
            db.insert_account_info(
                &addr,
                AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
            );
        }
    });
    let mut inspector = TracingInspector::new(TracingInspectorConfig::default_geth());
    let mut evm = context.build_mainnet().with_inspector(&mut inspector);
    let res = evm
        .inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TxKind::Call(account),
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");

    let frame = inspector.geth_builder().geth_traces(0, false, Bytes::new(), Default::default());
    let ops: Vec<_> = frame.struct_logs.iter().map(|log| (&*log.op, log.depth)).collect();
    let mut expected = vec![("PUSH1", 1); 5];
    expected.extend([("PUSH2", 1), ("PUSH2", 1), ("CALL", 1), ("POP", 1)]);
    expected.extend(vec![("PUSH1", 1); 5]);
    expected.extend([("PUSH2", 1), ("PUSH2", 1), ("CALL", 1)]);
    expected.extend([("PUSH1", 2), ("PUSH1", 2), ("ADD", 2), ("STOP", 2)]);
    expected.extend([("POP", 1), ("STOP", 1)]);
    assert_eq!(ops, expected);
}

/// Returns the bytes of the JSON geth writes for a struct log, which leaves out a zero refund and
/// empty return data, memory and storage.
fn geth_json_len(log: &serde_json::Value) -> usize {
    let mut log = log.clone();
    let fields = log.as_object_mut().unwrap();
    for (name, empty) in [
        ("refund", serde_json::json!(0)),
        ("returnData", serde_json::json!("0x")),
        ("memory", serde_json::json!([])),
        ("storage", serde_json::json!({})),
    ] {
        if fields.get(name) == Some(&empty) {
            fields.remove(name);
        }
    }
    log.to_string().len()
}

/// Execute real bytecode and compare capped capture with the complete execution.
#[test]
fn test_geth_opcode_limit() {
    let account = address!("1000000000000000000000000000000000000001");
    let child = Address::with_last_byte(0xff);
    for terminal in [op::RETURN, op::REVERT, op::INVALID] {
        // Call a child, then return/revert with one byte (0x2a), or halt exceptionally.
        let mut code = hex!("6000600060006000600060ff61fffff150602a60005360016000").to_vec();
        code.push(terminal);
        let run = |inspector: &mut TracingInspector, opts: GethDefaultTracingOptions| {
            let context =
                Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
                    for (addr, code) in
                        [(account, Bytes::from(code.clone())), (child, bytes!("60015000"))]
                    {
                        db.insert_account_info(
                            &addr,
                            AccountInfo {
                                code: Some(Bytecode::new_raw(code)),
                                ..Default::default()
                            },
                        );
                    }
                });
            let result = context
                .build_mainnet()
                .with_inspector(&mut *inspector)
                .inspect_tx(TxEnv {
                    kind: TxKind::Call(account),
                    gas_limit: 200_000,
                    ..Default::default()
                })
                .unwrap()
                .result;
            inspector.geth_builder().geth_traces(
                result.tx_gas_used(),
                !result.is_success(),
                result.output().cloned().unwrap_or_default(),
                opts,
            )
        };
        let mut unlimited = TracingInspector::new(TracingInspectorConfig::default_geth());
        let full = run(&mut unlimited, GethDefaultTracingOptions::default());
        assert!(full.struct_logs.len() > 12);
        assert_eq!(full.struct_logs[8].depth, 2);
        assert_eq!(full.struct_logs[11].depth, 1);
        assert_eq!(full.failed, terminal != op::RETURN);
        assert_eq!(
            full.return_value,
            if terminal == op::INVALID { Bytes::new() } else { bytes!("2a") }
        );
        // Includes caps before CALL, on CALL, in the child, and after returning to the parent. The
        // limit counts bytes of JSON, and the first `steps - 1` steps let `steps` steps through.
        let sizes: Vec<_> = full
            .struct_logs
            .iter()
            .map(|log| geth_json_len(&serde_json::to_value(log).unwrap()))
            .collect();
        let step_limit = |steps: usize| sizes[..steps - 1].iter().sum::<usize>() as u64;
        for limit in [
            None,
            Some(0),
            Some(step_limit(2)),
            Some(step_limit(8)),
            Some(step_limit(9)),
            Some(step_limit(12)),
            Some(u64::MAX),
        ] {
            let opts = GethDefaultTracingOptions { limit, ..Default::default() };
            let expected_len = limit.filter(|n| *n != 0).map_or(full.struct_logs.len(), |limit| {
                let mut written = 0;
                sizes
                    .iter()
                    .take_while(|size| {
                        let logged = written as u64 <= limit;
                        written += **size;
                        logged
                    })
                    .count()
            });
            let mut expected = full.clone();
            expected.struct_logs.truncate(expected_len);
            let mut inspector =
                TracingInspector::new(TracingInspectorConfig::from_geth_config(&opts));
            for _ in 0..2 {
                let actual = run(&mut inspector, opts);
                assert_eq!(actual, expected, "limit {limit:?}, terminal {terminal}");
                // Capture stops at the most steps the limit can hold, at least a byte count's worth
                // of the smallest log each.
                let recorded =
                    inspector.traces().nodes().iter().map(|n| n.trace.steps.len()).sum::<usize>();
                assert!(recorded >= expected_len);
                if let Some(limit) = limit.filter(|limit| *limit != 0) {
                    assert!(recorded as u64 <= limit / 48 + 1);
                }
                inspector.fuse();
            }
            // Builder options also apply to already collected unlimited traces.
            assert_eq!(
                unlimited.geth_builder().geth_traces(
                    full.gas,
                    full.failed,
                    full.return_value.clone(),
                    opts
                ),
                expected
            );
        }
    }
}

#[test]
fn test_geth_opcode_limit_ignores_named_tracers() {
    let opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        config: GethDefaultTracingOptions { limit: Some(2), ..Default::default() },
        ..Default::default()
    };
    let inspector = DebugInspector::new(opts).unwrap();
    let DebugInspector::CallTracer(inspector, _) = &inspector else { panic!("unexpected tracer") };
    assert_eq!(inspector.config().step_limit, None);
}

/// EIP-7708: a transfer log of a reverted call is rolled back and does not consume an index.
#[test]
fn test_geth_calltracer_log_index_eip7708_revert() {
    // CALL 0x1111 with 1 wei, CALL 0x2222 with 1 wei, then LOG0.
    let code = hex!("5f5f5f5f60016111115af1505f5f5f5f60016122225af1505f5fa000");
    let contract = address!("1000000000000000000000000000000000000001");
    let caller = address!("1000000000000000000000000000000000000002");
    let succeeds = address!("0000000000000000000000000000000000001111");
    let reverts = address!("0000000000000000000000000000000000002222");

    let context = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::AMSTERDAM)
        .modify_db_chained(|db| {
            db.insert_account_info(
                &contract,
                AccountInfo {
                    balance: U256::from(2),
                    code: Some(Bytecode::new_raw(code.into())),
                    ..Default::default()
                },
            );
            db.insert_account_info(
                &succeeds,
                AccountInfo {
                    code: Some(Bytecode::new_raw(Bytes::from_static(&[op::STOP]))),
                    ..Default::default()
                },
            );
            db.insert_account_info(
                &reverts,
                AccountInfo {
                    code: Some(Bytecode::new_raw(Bytes::from_static(&[
                        op::PUSH0,
                        op::PUSH0,
                        op::REVERT,
                    ]))),
                    ..Default::default()
                },
            );
        });

    let mut insp = TracingInspector::new(TracingInspectorConfig::default_geth().record_logs());
    let mut evm = context.clone().build_mainnet().with_inspector(&mut insp);

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1_000_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");
    assert_eq!(res.tx_result.result.logs.len(), 2);

    let builder = insp.geth_builder();
    let call_frame =
        builder.geth_call_traces(CallConfig::default().with_log(), res.result.tx_gas_used());

    assert_eq!(call_frame.calls.len(), 2);
    assert_eq!(call_frame.calls[0].logs.len(), 1);
    assert_eq!(call_frame.calls[0].logs[0].address, Some(ETH_TRANSFER_LOG_ADDRESS));
    assert_eq!(call_frame.calls[0].logs[0].index, Some(0));
    assert_eq!(call_frame.calls[1].error.as_deref(), Some("execution reverted"));
    assert!(call_frame.calls[1].logs.is_empty());
    assert_eq!(call_frame.logs.len(), 1);
    assert_eq!(call_frame.logs[0].index, Some(1));
    assert_eq!(call_frame.logs[0].position, Some(2));

    let top_call = builder.geth_call_traces(
        CallConfig::default().only_top_call().with_log(),
        res.result.tx_gas_used(),
    );
    assert!(top_call.calls.is_empty());
    assert_eq!(top_call.logs.len(), 1);
    assert_eq!(top_call.logs[0].index, Some(1));
    assert_eq!(top_call.logs[0].position, Some(0));

    // Exercise the root-only recorder, including gas fields, a committed child and a reverted one.
    let opts = CallConfig::default().only_top_call().with_log();
    // DebugInspector overrides the root execution gas allowance with the transaction gas limit.
    insp.set_transaction_gas_limit(1_000_000);
    let expected =
        insp.geth_builder().geth_call_traces_with_result_gas(opts, &res.tx_result.result);
    let mut inspector = DebugInspector::new(
        serde_json::from_value(json!({
            "tracer": "callTracer", "tracerConfig": opts
        }))
        .unwrap(),
    )
    .unwrap();
    let mut evm = context.build_mainnet().with_inspector(&mut inspector);
    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1_000_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();
    let (ctx, inspector) = evm.ctx_inspector();
    let tx = ctx.tx().envelope();
    let block = *ctx.block();
    for _ in 0..2 {
        let frame = inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
        assert_eq!(frame, GethTrace::CallTracer(expected.clone()));
    }
    let DebugInspector::CallTracer(recording, _) = inspector else { unreachable!() };
    assert_eq!(recording.traces().nodes().len(), 1);
}

#[test]
fn test_debug_call_log_index_seed_and_reset() {
    let account = address!("1000000000000000000000000000000000000001");
    for options in [
        serde_json::json!({ "tracer": "callTracer", "tracerConfig": { "withLog": true } }),
        serde_json::json!({ "tracer": "callTracer", "tracerConfig": { "onlyTopCall": true, "withLog": true } }),
        serde_json::json!({ "tracer": "muxTracer", "tracerConfig": {
            "callTracer": { "onlyTopCall": true, "withLog": true }, "prestateTracer": {}
        } }),
        serde_json::json!({ "tracer": "erc7562Tracer", "tracerConfig": { "withLog": true } }),
        serde_json::json!({ "tracer": "muxTracer", "tracerConfig": {
            "callTracer": { "withLog": true }
        } }),
    ] {
        let mut inspector = DebugInspector::new(serde_json::from_value(options).unwrap()).unwrap();
        for seed in [Some(3), None, Some(7)] {
            if let Some(seed) = seed {
                inspector.set_next_log_index(seed);
            }
            let context =
                Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
                    db.insert_account_info(
                        &account,
                        AccountInfo {
                            // PUSH0 PUSH0 LOG0 STOP.
                            code: Some(Bytecode::new_raw(bytes!("5f5fa000"))),
                            ..Default::default()
                        },
                    );
                });
            let mut evm = context.build_mainnet().with_inspector(&mut inspector);
            let res = evm
                .inspect_tx(TxEnv {
                    kind: TxKind::Call(account),
                    gas_limit: 100_000,
                    ..Default::default()
                })
                .unwrap();
            assert!(res.result.is_success());
            let (ctx, inspector) = evm.ctx_inspector();
            let tx = ctx.tx().envelope();
            let block = *ctx.block();
            let trace =
                inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
            let logs = match trace {
                GethTrace::CallTracer(frame) => frame.logs,
                GethTrace::Erc7562Tracer(frame) => frame.logs,
                GethTrace::MuxTracer(mut frame) => {
                    let GethTrace::CallTracer(frame) = frame
                        .0
                        .remove(&GethDebugTracerType::BuiltInTracer(
                            GethDebugBuiltInTracerType::CallTracer,
                        ))
                        .unwrap()
                    else {
                        panic!("expected mux call trace")
                    };
                    frame.logs
                }
                _ => panic!("expected call logs"),
            };
            assert_eq!(logs.len(), 1);
            assert_eq!(logs[0].index, Some(seed.unwrap_or_default() as u64));
            inspector.fuse().unwrap();
        }
    }
}

#[test]
fn test_geth_4byte_tracer_skips_precompiles() {
    // STATICCALL the sha256 precompile with 36 bytes, then an empty account with 4 bytes.
    let code = bytes!("600060006024600060025afa50600060006004600061dead5afa5000");
    let opts = serde_json::from_value(serde_json::json!({ "tracer": "4byteTracer" })).unwrap();
    let (trace, _) = trace_contract(SpecId::PRAGUE, opts, code);

    match trace {
        GethTrace::FourByteTracer(frame) => {
            assert_eq!(frame.0, BTreeMap::from([("0x00000000-0".into(), 1)]));
        }
        _ => panic!("Expected FourByteTracer"),
    }
}

/// Moving stack snapshots preserves the borrowed builder's output and reuses their buffers.
#[test]
fn test_debug_default_tracer_moves_stacks() {
    let caller = address!("1000000000000000000000000000000000000001");
    let callee = address!("1000000000000000000000000000000000000002");
    // Call the callee with zero arguments, then push a value.
    let caller_code =
        [&hex!("6000600060006000600073")[..], callee.as_slice(), &hex!("5af150600700")[..]]
            .concat();

    for disable_stack in [false, true] {
        for limit in [None, Some(0), Some(1000)] {
            let config = GethDefaultTracingOptions {
                disable_stack: Some(disable_stack),
                limit,
                ..Default::default()
            };
            let mut inspector =
                DebugInspector::new(GethDebugTracingOptions { config, ..Default::default() })
                    .unwrap();
            let mut db = InMemoryDB::default();
            for (address, code) in
                [(caller, caller_code.clone()), (callee, hex!("6001600201").to_vec())]
            {
                db.insert_account_info(
                    &address,
                    AccountInfo {
                        code: Some(Bytecode::new_raw(code.into())),
                        ..Default::default()
                    },
                );
            }
            let mut evm =
                Context::mainnet().with_db(db).build_mainnet().with_inspector(&mut inspector);
            let res = evm
                .inspect_tx(TxEnv {
                    gas_limit: 100000,
                    kind: TransactTo::Call(caller),
                    ..Default::default()
                })
                .unwrap();
            assert!(res.result.is_success());

            let (ctx, inspector) = evm.ctx_inspector();
            let DebugInspector::Default(tracer, _) = &*inspector else {
                panic!("expected the default opcode logger");
            };
            let expected = tracer.geth_builder().geth_traces_with_result_gas(
                &res.tx_result.result,
                res.tx_result.result.output.clone(),
                config,
            );
            assert!(expected.struct_logs.iter().any(|log| log.depth == 2));
            assert!(expected.struct_logs.iter().all(|log| log.stack.is_some() != disable_stack));
            let stack_ptr = tracer.traces().nodes()[0].trace.steps[1]
                .stack
                .as_ref()
                .map(|stack| stack.as_ptr());

            let tx = ctx.tx().envelope();
            let block = *ctx.block();
            let result =
                inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
            let GethTrace::Default(result) = result else {
                panic!("expected default struct logs");
            };
            assert_eq!(result, expected);
            assert_eq!(result.struct_logs[1].stack.as_ref().map(|stack| stack.as_ptr()), stack_ptr);
            let DebugInspector::Default(tracer, _) = &*inspector else { unreachable!() };
            assert!(
                tracer
                    .traces()
                    .nodes()
                    .iter()
                    .flat_map(|node| &node.trace.steps)
                    .all(|step| step.stack.is_none())
            );
        }
    }
}

#[test]
fn test_geth_failed_root_logs() {
    let contract = address!("1000000000000000000000000000000000000001");
    for (code, error) in [
        ("60006000a000", None),
        ("60006000a060006000fd", Some("execution reverted")),
        ("60006000a0fe", Some("invalid opcode: INVALID")),
        ("60006000a05b600556", Some("out of gas")),
    ] {
        let code = code.parse::<Bytes>().unwrap();
        for create in [false, true] {
            let context = Context::mainnet()
                .with_db(InMemoryDB::default())
                .modify_cfg_chained(|cfg| cfg.spec = SpecId::LONDON)
                .modify_db_chained(|db| {
                    db.insert_account_info(
                        &contract,
                        AccountInfo {
                            code: Some(Bytecode::new_raw(code.clone())),
                            ..Default::default()
                        },
                    );
                });
            let mut inspector = TracingInspector::new(
                TracingInspectorConfig::from_geth_call_config(&CallConfig::default().with_log()),
            );
            let mut evm = context.clone().build_mainnet().with_inspector(&mut inspector);
            let res = evm
                .inspect_tx(TxEnv {
                    kind: if create { TxKind::Create } else { TxKind::Call(contract) },
                    data: if create { code.clone() } else { Bytes::new() },
                    gas_limit: 100_000,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(res.result.is_success(), error.is_none());
            assert_eq!(res.tx_result.result.logs.len(), usize::from(error.is_none()));
            // The inspector records the emitted log even when execution rolls it back.
            assert_eq!(inspector.traces().nodes()[0].logs.len(), 1);
            let builder = inspector.geth_builder();

            for with_log in [false, true] {
                let expected_logs = usize::from(with_log && error.is_none());
                for only_top_call in [false, true] {
                    let frame = builder.geth_call_traces(
                        CallConfig { with_log: Some(with_log), only_top_call: Some(only_top_call) },
                        res.result.tx_gas_used(),
                    );
                    assert_eq!(frame.error.as_deref(), error);
                    assert_eq!(frame.logs.len(), expected_logs);
                    if expected_logs == 0 {
                        assert_eq!(serde_json::to_value(frame).unwrap().get("logs"), None);
                    }
                }
            }

            for with_log in [false, true] {
                let opts = GethDebugTracingOptions::erc7562_tracer(Erc7562Config {
                    with_log: Some(with_log),
                    ..Default::default()
                });
                let mut inspector = DebugInspector::new(opts).unwrap();
                let mut evm = context.clone().build_mainnet().with_inspector(&mut inspector);
                let res = evm
                    .inspect_tx(TxEnv {
                        kind: if create { TxKind::Create } else { TxKind::Call(contract) },
                        data: if create { code.clone() } else { Bytes::new() },
                        gas_limit: 100_000,
                        ..Default::default()
                    })
                    .unwrap();
                let (ctx, inspector) = evm.ctx_inspector();
                let tx = ctx.tx().envelope();
                let block = *ctx.block();
                let trace =
                    inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
                let GethTrace::Erc7562Tracer(frame) = trace else {
                    panic!("Expected Erc7562Tracer")
                };
                let expected_logs = usize::from(with_log && error.is_none());
                assert_eq!(frame.error.as_deref(), error);
                assert_eq!(frame.logs.len(), expected_logs);
                if expected_logs == 0 {
                    assert_eq!(serde_json::to_value(frame).unwrap().get("logs"), None);
                }
            }
        }
    }
}

fn contract_with_code(code: &[u8]) -> (Address, InMemoryDB) {
    let contract = Address::with_last_byte(0x42);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &contract,
        AccountInfo::default().with_code(Bytecode::new_raw(code.to_vec().into())),
    );
    (contract, db)
}

#[test]
fn keccak256_preimage_tracer_collects_padded_preimages() {
    let (contract, db) = contract_with_code(&hex!(
        // MSTORE(0, 0x2a), then KECCAK256 of (0, 32), of (0, 0), of (0x10, 0x40) and of (0, 2 MiB).
        "602a5f52" "60205f2050" "5f5f2050" "6040601020" "50" "62200000" "5f2050"
    ));
    let mut inspector = Keccak256PreimageInspector::default();
    Context::mainnet()
        .with_db(db)
        .build_mainnet_with_inspector(&mut inspector)
        .inspect_tx(TxEnv {
            gas_limit: 10_000_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();

    let word: [u8; 32] = B256::with_last_byte(0x2a).into();
    let mut padded = [0; 0x40];
    padded[..0x10].copy_from_slice(&word[0x10..]);
    let expected = serde_json::Value::Object(
        [&word[..], &[], &padded]
            .into_iter()
            .map(|preimage| {
                (hex::encode_prefixed(keccak256(preimage)), hex::encode_prefixed(preimage).into())
            })
            .collect(),
    );
    assert_eq!(inspector.json_result().unwrap(), expected);
}

#[test]
fn keccak256_preimage_tracer_runs_standalone_and_in_a_mux() {
    let options: GethDebugTracingOptions =
        serde_json::from_value(serde_json::json!({"tracer": "keccak256PreimageTracer"})).unwrap();
    assert!(matches!(DebugInspector::new(options).unwrap(), DebugInspector::Keccak256Preimage(_)));

    let (contract, db) = contract_with_code(&hex!("602a5f5260205f2050"));
    let key = GethDebugTracerType::JsTracer(KECCAK256_PREIMAGE_TRACER.into());
    let config = MuxConfig(HashMap::from_iter([(key.clone(), None)]));
    let mut evm = Context::mainnet()
        .with_db(db)
        .build_mainnet_with_inspector(MuxInspector::try_from_config(config).unwrap());
    let res = evm
        .inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();

    let (ctx, inspector) = evm.ctx_inspector();
    let (tx, block) = (ctx.tx().envelope(), *ctx.block());
    let frame =
        inspector.try_into_mux_frame(&res.tx_result, &tx, &block, None, ctx.db_mut()).unwrap();
    let GethTrace::JS(preimages) = &frame.0[&key] else { panic!("expected a JSON object") };
    assert_eq!(preimages.as_object().unwrap().len(), 1);
}

#[test]
fn mux_and_debug_inspector_forward_the_steps_of_their_members() {
    let steps = |inspector: &dyn Inspector<BaseEvmTypes>| inspector.inspector_config().steps();
    let four_byte = GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FourByteTracer);
    let keccak = GethDebugTracerType::JsTracer(KECCAK256_PREIMAGE_TRACER.into());
    let mux = |tracers: &[&GethDebugTracerType]| {
        let config = MuxConfig(tracers.iter().map(|tracer| ((*tracer).clone(), None)).collect());
        MuxInspector::try_from_config(config).unwrap()
    };

    // The 4byte tracer only needs message hooks, and the keccak tracer steps `KECCAK256`.
    let keccak_steps = [op::KECCAK256].into_iter().collect::<OpcodeSet>();
    assert_eq!(steps(&mux(&[&four_byte])), OpcodeSet::EMPTY);
    assert_eq!(steps(&mux(&[&four_byte, &keccak])), keccak_steps);
    let options = serde_json::from_value::<GethDebugTracingOptions>(
        serde_json::json!({"tracer": "4byteTracer"}),
    )
    .unwrap();
    assert_eq!(steps(&DebugInspector::new(options).unwrap()), OpcodeSet::EMPTY);
    let options = serde_json::from_value::<GethDebugTracingOptions>(
        serde_json::json!({"tracer": "keccak256PreimageTracer"}),
    )
    .unwrap();
    assert_eq!(steps(&DebugInspector::new(options).unwrap()), keccak_steps);
}

#[test]
fn keccak256_preimage_tracer_bounds_the_padding_like_geth() {
    // KECCAK256 of `MEMORY_PAD_LIMIT` and of one byte more at offset 0 of empty memory.
    for (size, recorded) in [(MEMORY_PAD_LIMIT, 1), (MEMORY_PAD_LIMIT + 1, 0)] {
        // PUSH3 size, PUSH0, KECCAK256.
        let code = [&[0x62][..], &size.to_be_bytes()[5..], &hex!("5f20")].concat();
        let (contract, db) = contract_with_code(&code);
        let mut inspector = Keccak256PreimageInspector::default();
        Context::mainnet()
            .with_db(db)
            .build_mainnet_with_inspector(&mut inspector)
            .inspect_tx(TxEnv {
                gas_limit: 10_000_000,
                kind: TransactTo::Call(contract),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(inspector.json_result().unwrap().as_object().unwrap().len(), recorded);
    }
}

#[test]
fn keccak256_preimage_tracer_stops_recording_at_the_byte_limit() {
    // MSTORE(0, 0x2a), then KECCAK256 of 32 and of 64 bytes.
    let code = hex!("602a5f52" "60205f2050" "60405f2050");
    for (limit, recorded, exceeded) in [(40, 1, true), (96, 2, false)] {
        let (contract, db) = contract_with_code(&code);
        let mut inspector = Keccak256PreimageInspector::new(
            TraceLimits::default().set_max_recorded_bytes(Some(limit)),
        );
        Context::mainnet()
            .with_db(db)
            .build_mainnet_with_inspector(&mut inspector)
            .inspect_tx(TxEnv {
                gas_limit: 1_000_000,
                kind: TransactTo::Call(contract),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(inspector.limit_exceeded(), exceeded);
        match inspector.json_result() {
            Ok(preimages) => {
                assert_eq!((preimages.as_object().unwrap().len(), exceeded), (recorded, false))
            }
            Err(_) => assert!(exceeded),
        }
    }
}

#[test]
fn failed_keccak256_charges_its_padding_every_time() {
    // Two STATICCALLs with 5 gas to a child whose KECCAK256 of 64 bytes of empty memory runs out
    // of gas. Both inspectors retain the preimage once but pad it twice.
    let child = Address::with_last_byte(0x43);
    let call = [&hex!("5f5f5f5f73")[..], child.as_slice(), &hex!("6005fa50")].concat();
    let (contract, mut db) = contract_with_code(&[&call[..], &call, &[op::STOP]].concat());
    db.insert_account_info(
        &child,
        AccountInfo::default().with_code(Bytecode::new_raw(hex!("60405f20").into())),
    );
    let tx = TxEnv { gas_limit: 1_000_000, kind: TransactTo::Call(contract), ..Default::default() };
    for (limit, exceeded) in [(128, false), (127, true)] {
        let limits = TraceLimits::default().set_max_recorded_bytes(Some(limit));
        let mut keccak = Keccak256PreimageInspector::new(limits);
        Context::mainnet()
            .with_db(db.clone())
            .build_mainnet_with_inspector(&mut keccak)
            .inspect_tx(tx.clone())
            .unwrap();
        assert_eq!(keccak.limit_exceeded(), exceeded);
        assert_eq!(
            keccak.json_result().ok().map(|preimages| preimages.as_object().unwrap().len()),
            (!exceeded).then_some(1)
        );

        let mut erc7562 = Erc7562Inspector::new(Erc7562Config::default()).with_limits(limits);
        Context::mainnet()
            .with_db(db.clone())
            .build_mainnet_with_inspector(&mut erc7562)
            .inspect_tx(tx.clone())
            .unwrap();
        assert_eq!(erc7562.limit_exceeded(), exceeded);
    }
}

fn precompile_call_contract(code: &[u8]) -> (Address, InMemoryDB) {
    let contract = Address::with_last_byte(0x42);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &contract,
        AccountInfo::default()
            .with_balance(U256::from(2))
            .with_code(Bytecode::new_raw(code.to_vec().into())),
    );
    (contract, db)
}

#[test]
fn flat_call_tracer_excludes_call_and_staticcall_to_precompiles() {
    // CALL 0x04 with value 1, STATICCALL 0x04, CALLCODE 0x04 with value 1, DELEGATECALL 0x02 and
    // CALLCODE 0x06 without value.
    let (contract, db) = precompile_call_contract(&hex!(
        "5f5f5f5f600160045af1505f5f5f5f60045afa505f5f5f5f600160045af2505f5f5f5f60025af450"
        "5f5f5f5f5f60065af25000"
    ));
    let mut evm = Context::mainnet().with_db(db).build_mainnet_with_inspector(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
    );
    evm.inspect_tx(TxEnv {
        gas_limit: 1_000_000,
        kind: TransactTo::Call(contract),
        ..Default::default()
    })
    .unwrap();

    for (include_precompiles, expected) in [
        (
            None,
            vec![CallType::Call, CallType::CallCode, CallType::DelegateCall, CallType::CallCode],
        ),
        (
            Some(true),
            vec![
                CallType::Call,
                CallType::Call,
                CallType::StaticCall,
                CallType::CallCode,
                CallType::DelegateCall,
                CallType::CallCode,
            ],
        ),
    ] {
        let config = FlatCallConfig { include_precompiles, ..Default::default() };
        let traces = evm
            .inspector
            .clone()
            .into_flat_call_builder(&config)
            .into_localized_transaction_traces(TransactionInfo::default());
        let call_types: Vec<_> = traces
            .iter()
            .map(|trace| match &trace.trace.action {
                Action::Call(call) => call.call_type,
                action => panic!("unexpected action {action:?}"),
            })
            .collect();
        assert_eq!(call_types, expected);
        assert_eq!(traces[0].trace.subtraces, expected.len() - 1);
    }
}

#[test]
fn mux_flat_call_tracer_does_not_shift_call_tracer_log_positions() {
    // CALL 0x01, then LOG0.
    let (contract, db) = precompile_call_contract(&hex!("5f5f5f5f5f60015af1505f5fa000"));
    let call_config = CallConfig { only_top_call: Some(false), with_log: Some(true) };
    let config = MuxConfig(HashMap::from_iter([
        (
            GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer),
            Some(GethDebugTracerConfig(serde_json::to_value(call_config).unwrap())),
        ),
        (GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FlatCallTracer), None),
    ]));
    let mut evm = Context::mainnet()
        .with_db(db)
        .build_mainnet_with_inspector(MuxInspector::try_from_config(config).unwrap());
    let res = evm
        .inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();

    let (ctx, inspector) = evm.ctx_inspector();
    let (tx, block) = (ctx.tx().envelope(), *ctx.block());
    let frame =
        inspector.try_into_mux_frame(&res.tx_result, &tx, &block, None, ctx.db_mut()).unwrap();

    let GethTrace::CallTracer(call_frame) =
        &frame.0[&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)]
    else {
        panic!("expected a call tracer frame");
    };
    assert_eq!(call_frame.calls.len(), 1);
    assert_eq!(call_frame.logs[0].position, Some(1));

    let GethTrace::FlatCallTracer(traces) =
        &frame.0[&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FlatCallTracer)]
    else {
        panic!("expected a flat call tracer frame");
    };
    assert_eq!(traces.len(), 1);
}

#[test]
fn mux_runs_nested_mux_and_erc7562_tracers() {
    let (contract, db) = contract_with_code(&hex!("5f5f00"));
    let nested = serde_json::json!({"callTracer": {}, "noopTracer": {}});
    let nested_key = GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::MuxTracer);
    let config = MuxConfig(HashMap::from_iter([
        (GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FourByteTracer), None),
        (GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::Erc7562Tracer), None),
        (nested_key.clone(), Some(GethDebugTracerConfig(nested))),
    ]));
    let mut evm = Context::mainnet()
        .with_db(db)
        .build_mainnet_with_inspector(MuxInspector::try_from_config(config).unwrap());
    let res = evm
        .inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();

    let (ctx, inspector) = evm.ctx_inspector();
    let (tx, block) = (ctx.tx().envelope(), *ctx.block());
    let frame =
        inspector.try_into_mux_frame(&res.tx_result, &tx, &block, None, ctx.db_mut()).unwrap();

    assert_eq!(frame.0.len(), 3);
    assert!(matches!(
        frame.0[&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::Erc7562Tracer)],
        GethTrace::Erc7562Tracer(_)
    ));
    let GethTrace::MuxTracer(nested) = &frame.0[&nested_key] else {
        panic!("expected a nested mux frame");
    };
    assert_eq!(nested.0.len(), 2);
    assert!(
        nested.0[&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)]
            .is_call()
    );
    assert!(
        nested.0[&GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::NoopTracer)]
            .is_noop()
    );
}

/// The expected snapshots come from go-ethereum master a0cba163: the struct logger adds the slot
/// of every SLOAD and SSTORE that does not fail before it runs, with the value an SLOAD reads or an
/// SSTORE writes, and snapshots all slots of the contract so far.
#[test]
fn struct_log_storage_snapshots_match_geth() {
    let account = address!("1000000000000000000000000000000000000001");
    let slot = |slot: u8| B256::with_last_byte(slot);
    let value = |value: u8| B256::with_last_byte(value);
    // SLOAD 5 (holds 7), SSTORE 5 = 7 (unchanged), SLOAD 5 (warm), SSTORE 6 = 1, SLOAD 6, and an
    // SSTORE that runs out of gas, which fails before it runs.
    let code = hex!("60055450600760055560055450600160065560065450600160075500");
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &account,
        AccountInfo { code: Some(Bytecode::new_raw(Bytes::from(code))), ..Default::default() },
    );
    db.insert_account_storage(&account, &U256::from(5), &U256::from(7));
    let mut inspector = DebugInspector::new(Default::default()).unwrap();
    let mut evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::CANCUN)
        .build_mainnet()
        .with_inspector(&mut inspector);
    let result = evm
        .inspect_tx(TxEnv {
            gas_limit: 21000 + 3 * 1000 + 30000,
            kind: TransactTo::Call(account),
            ..Default::default()
        })
        .unwrap();
    let (ctx, inspector) = evm.ctx_inspector();
    let tx = ctx.tx().envelope();
    let block = *ctx.block();
    let trace = inspector.get_result(None, &tx, &block, &result.tx_result, ctx.db_mut()).unwrap();
    let GethTrace::Default(frame) = trace else { panic!("expected a default trace") };

    let snapshots: Vec<_> = frame
        .struct_logs
        .iter()
        .filter(|log| matches!(log.opcode(), "SLOAD" | "SSTORE"))
        .map(|log| (log.op.to_string(), log.storage.clone(), log.error.is_some()))
        .collect();
    let after_first = BTreeMap::from([(slot(5), value(7))]);
    let after_sstore = BTreeMap::from([(slot(5), value(7)), (slot(6), value(1))]);
    assert_eq!(snapshots[0], ("SLOAD".into(), Some(after_first.clone()), false));
    assert_eq!(snapshots[1], ("SSTORE".into(), Some(after_first.clone()), false));
    assert_eq!(snapshots[2], ("SLOAD".into(), Some(after_first), false));
    assert_eq!(snapshots[3].1, Some(after_sstore.clone()));
    assert_eq!(snapshots[4], ("SLOAD".into(), Some(after_sstore), false));
    assert_eq!((snapshots[5].1.clone(), snapshots[5].2), (None, true));
}

/// A delegatecall child writes to the storage of its caller, and an SSTORE that fails in a static
/// call leaves no snapshot.
#[test]
fn struct_log_storage_snapshots_follow_the_storage_context() {
    let parent = address!("1000000000000000000000000000000000000001");
    let writer = Address::with_last_byte(0xc0);
    let static_writer = Address::with_last_byte(0xd0);
    // The parent delegatecalls the writer, loads the slot it wrote, then static calls the second
    // writer.
    let parent_code = hex!(
        "600060006000600060c05af450"
        "60015450"
        "600060006000600060d05afa5000"
    );
    let mut db = InMemoryDB::default();
    for (address, code) in [
        (parent, parent_code.to_vec()),
        (writer, hex!("6002600155").to_vec()),
        (static_writer, hex!("6003600455").to_vec()),
    ] {
        db.insert_account_info(
            &address,
            AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
        );
    }
    let mut inspector = DebugInspector::new(Default::default()).unwrap();
    let mut evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::CANCUN)
        .build_mainnet()
        .with_inspector(&mut inspector);
    let result = evm
        .inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(parent),
            ..Default::default()
        })
        .unwrap();
    let (ctx, inspector) = evm.ctx_inspector();
    let tx = ctx.tx().envelope();
    let block = *ctx.block();
    let trace = inspector.get_result(None, &tx, &block, &result.tx_result, ctx.db_mut()).unwrap();
    let GethTrace::Default(frame) = trace else { panic!("expected a default trace") };

    let snapshot = BTreeMap::from([(B256::with_last_byte(1), B256::with_last_byte(2))]);
    let logs: Vec<_> = frame
        .struct_logs
        .iter()
        .filter(|log| matches!(log.opcode(), "SLOAD" | "SSTORE"))
        .map(|log| (log.depth, log.op.to_string(), log.storage.clone()))
        .collect();
    assert_eq!(
        logs,
        [
            (2, "SSTORE".to_string(), Some(snapshot.clone())),
            (1, "SLOAD".to_string(), Some(snapshot)),
            (2, "SSTORE".to_string(), None),
        ]
    );
}

/// Geth omits every account that was empty before the transaction from the pre state, including
/// accounts that the transaction only funds, such as a fresh recipient and a fresh coinbase.
#[test]
fn test_geth_prestate_diff_omits_empty_accounts() {
    let sender = address!("a94f5374fce5edbc8e2a8697c15331677e6ebf0b");
    let coinbase = address!("2adc25665018aa1fe0e6bc666dac8fc2697ff9ba");
    let recipient = Address::repeat_byte(0x22);

    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &sender,
        AccountInfo { balance: U256::from(100_000_000_000_000_000u64), ..Default::default() },
    );
    let evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::CANCUN)
        .modify_block_chained(|block| {
            block.beneficiary = coinbase;
            block.basefee = U256::from(8);
        })
        .build_mainnet();

    let prestate_config = PreStateConfig { diff_mode: Some(true), ..Default::default() };
    let mut insp =
        TracingInspector::new(TracingInspectorConfig::from_geth_prestate_config(&prestate_config));
    let mut db = evm.ctx.db.clone();
    let res = evm
        .with_inspector(&mut insp)
        .inspect_tx(TxEnv {
            caller: sender,
            gas_limit: 100_000,
            gas_price: 0x600,
            kind: TransactTo::Call(recipient),
            value: U256::from(5),
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");

    let frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_prestate_traces(&res.tx_result, &prestate_config, &mut db)
        .unwrap();

    // Output of geth's `evm t8n --trace.tracer prestateTracer --trace.jsonconfig
    // '{"diffMode":true}'`.
    assert_eq!(
        serde_json::to_value(frame).unwrap(),
        serde_json::json!({
            "post": {
                "0x2222222222222222222222222222222222222222": { "balance": "0x5" },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x1e99fc0" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0x16345785b9dcffb",
                    "nonce": 1
                }
            },
            "pre": {
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0x16345785d8a0000" }
            }
        })
    );
}

/// Geth reports `"code":"0x"` in the post state when the transaction clears an account's code, as
/// an EIP-7702 authorization to the zero address does with a delegation.
#[test]
fn test_geth_prestate_diff_reports_cleared_code() {
    let sender = address!("a94f5374fce5edbc8e2a8697c15331677e6ebf0b");
    let authority = address!("7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    let delegation = bytes!("ef0100000000000000000000000000000000000000aaaa");

    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &sender,
        AccountInfo { balance: U256::from(100_000_000_000_000_000u64), ..Default::default() },
    );
    db.insert_account_info(
        &authority,
        AccountInfo {
            balance: U256::ONE,
            code_hash: keccak256(&delegation),
            code: Some(Bytecode::new_raw(delegation.clone())),
            ..Default::default()
        },
    );
    let evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::PRAGUE)
        .build_mainnet();

    // Signed by the key of `authority`; delegates to the zero address, which clears the code.
    let authorization = Authorization { chain_id: U256::ONE, address: Address::ZERO, nonce: 0 };
    let signature = sign_message(B256::with_last_byte(1), authorization.signature_hash()).unwrap();
    let authorization = authorization.into_signed(signature);
    assert_eq!(authorization.recover_authority().unwrap(), authority);

    let prestate_config = PreStateConfig { diff_mode: Some(true), ..Default::default() };
    let mut insp =
        TracingInspector::new(TracingInspectorConfig::from_geth_prestate_config(&prestate_config));
    let mut db = evm.ctx.db.clone();
    let res = evm
        .with_inspector(&mut insp)
        .inspect_tx(TxEnv {
            caller: sender,
            gas_limit: 100_000,
            kind: TransactTo::Call(Address::repeat_byte(0x22)),
            authorization_list: vec![authorization],
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");

    let frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_prestate_traces(&res.tx_result, &prestate_config, &mut db)
        .unwrap();
    let PreStateFrame::Diff(diff) = frame else { panic!("expected a diff frame") };

    assert_eq!(diff.pre[&authority].code, Some(delegation));
    assert_eq!(diff.post[&authority].code, Some(Bytes::new()));
    assert_eq!(diff.post[&authority].nonce, Some(1));
    assert_eq!(
        serde_json::to_value(&diff.post[&authority]).unwrap(),
        serde_json::json!({
            "code": "0x",
            "codeHash": "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            "nonce": 1
        })
    );
}

/// Runs a London transaction that reads slots 1 (holds `0x2a`) and 2 (zero) of a contract and
/// selfdestructs it, and returns the contract and the prestate frame.
fn trace_london_selfdestruct(prestate_config: PreStateConfig) -> (Address, PreStateFrame) {
    let sender = address!("a94f5374fce5edbc8e2a8697c15331677e6ebf0b");
    let contract = Address::repeat_byte(0x11);

    // SLOAD 1, SLOAD 2, SELFDESTRUCT to the beneficiary.
    let code = bytes!("6001545060025450733333333333333333333333333333333333333333ff");
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &sender,
        AccountInfo { balance: U256::from(100_000_000_000_000_000u64), ..Default::default() },
    );
    db.insert_account_info(
        &contract,
        AccountInfo::new(
            U256::from(7),
            1,
            alloy_primitives::keccak256(&code),
            Some(Bytecode::new_raw(code)),
        ),
    );
    db.insert_account_storage(&contract, &U256::ONE, &U256::from(0x2a));
    let evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::LONDON)
        .build_mainnet();

    let mut insp =
        TracingInspector::new(TracingInspectorConfig::from_geth_prestate_config(&prestate_config));
    let mut db = evm.ctx.db.clone();
    let res = evm
        .with_inspector(&mut insp)
        .inspect_tx(TxEnv {
            caller: sender,
            gas_limit: 100_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success(), "{res:#?}");

    let frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_prestate_traces(&res.tx_result, &prestate_config, &mut db)
        .unwrap();
    (contract, frame)
}

/// Geth keeps the pre state of a selfdestructed account whole, with every slot the transaction
/// read, including unchanged and zero ones.
#[test]
fn test_geth_prestate_diff_selfdestruct_keeps_read_slots() {
    let beneficiary = Address::repeat_byte(0x33);
    let (contract, frame) =
        trace_london_selfdestruct(PreStateConfig { diff_mode: Some(true), ..Default::default() });
    let PreStateFrame::Diff(diff) = frame else { panic!("expected a diff frame") };

    // Output of geth's `evm t8n --state.fork London` with the prestate tracer in diff mode.
    assert!(!diff.post.contains_key(&contract));
    assert_eq!(diff.post[&beneficiary].balance, Some(U256::from(7)));
    assert_eq!(
        serde_json::to_value(&diff.pre[&contract]).unwrap(),
        serde_json::json!({
            "balance": "0x7",
            "code": "0x6001545060025450733333333333333333333333333333333333333333ff",
            "codeHash": "0xf4f435bc9f31c7781f4bdb407adf3e4d322d2728d5079dca310a0f4a85e117ea",
            "nonce": 1,
            "storage": {
                "0x0000000000000000000000000000000000000000000000000000000000000001":
                    "0x000000000000000000000000000000000000000000000000000000000000002a",
                "0x0000000000000000000000000000000000000000000000000000000000000002":
                    "0x0000000000000000000000000000000000000000000000000000000000000000"
            }
        })
    );
}

/// geth reads a slot before the transaction runs, so the pre state of a contract that selfdestructs
/// reports the value the slot held, not the zero its storage wipe leaves behind.
#[test]
fn test_geth_prestate_selfdestruct_reports_slots_before_the_wipe() {
    let (contract, frame) = trace_london_selfdestruct(PreStateConfig::default());
    let PreStateFrame::Default(prestate) = frame else { panic!("expected a prestate frame") };

    // Output of geth's `evm t8n --state.fork London` with the prestate tracer.
    assert_eq!(
        serde_json::to_value(&prestate.0[&contract]).unwrap(),
        serde_json::json!({
            "balance": "0x7",
            "code": "0x6001545060025450733333333333333333333333333333333333333333ff",
            "codeHash": "0xf4f435bc9f31c7781f4bdb407adf3e4d322d2728d5079dca310a0f4a85e117ea",
            "nonce": 1,
            "storage": {
                "0x0000000000000000000000000000000000000000000000000000000000000001":
                    "0x000000000000000000000000000000000000000000000000000000000000002a",
                "0x0000000000000000000000000000000000000000000000000000000000000002":
                    "0x0000000000000000000000000000000000000000000000000000000000000000"
            }
        })
    );
}

/// The sender, coinbase and contract of the `codeHash` tests below, and the block and transaction
/// geth's `evm t8n` ran them in: base fee 7, gas price 10, gas limit 200,000.
const CODE_HASH_SENDER: Address = address!("a94f5374fce5edbc8e2a8697c15331677e6ebf0b");
const CODE_HASH_COINBASE: Address = address!("2adc25665018aa1fe0e6bc666dac8fc2697ff9ba");
const CODE_HASH_CONTRACT: Address = address!("00000000000000000000000000000000000000cc");

fn contract_info(balance: U256, code: Bytes) -> AccountInfo {
    AccountInfo::new(balance, 0, keccak256(&code), Some(Bytecode::new_raw(code)))
}

fn code_hash_tx(kind: TransactTo) -> TxEnv {
    TxEnv {
        caller: CODE_HASH_SENDER,
        gas_limit: 200_000,
        gas_price: 10,
        kind,
        ..Default::default()
    }
}

/// Runs `tx` from a sender holding 1 ether with `accounts` in the state, and returns its prestate
/// trace as JSON, with `disableCode` set so that only `codeHash` tells a change of code.
fn trace_prestate_code_hash(
    spec: SpecId,
    accounts: Vec<(Address, AccountInfo)>,
    tx: TxEnv,
    diff_mode: bool,
) -> Value {
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &CODE_HASH_SENDER,
        AccountInfo { balance: U256::from(1_000_000_000_000_000_000u64), ..Default::default() },
    );
    for (address, info) in accounts {
        db.insert_account_info(&address, info);
    }
    let evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| cfg.spec = spec)
        .modify_block_chained(|block| {
            block.beneficiary = CODE_HASH_COINBASE;
            block.basefee = U256::from(7);
        })
        .build_mainnet();

    let prestate_config = PreStateConfig {
        diff_mode: Some(diff_mode),
        disable_code: Some(true),
        ..Default::default()
    };
    let mut insp =
        TracingInspector::new(TracingInspectorConfig::from_geth_prestate_config(&prestate_config));
    let mut db = evm.ctx.db.clone();
    let res = evm.with_inspector(&mut insp).inspect_tx(tx).unwrap();
    assert!(res.result.is_success(), "{res:#?}");

    let frame = insp
        .with_transaction_gas_used(res.result.tx_gas_used())
        .geth_builder()
        .geth_prestate_traces(&res.tx_result, &prestate_config, &mut db)
        .unwrap();
    serde_json::to_value(frame).unwrap()
}

/// A created contract has its code hash in the post state.
#[test]
fn test_geth_prestate_code_hash_created_contract() {
    let accounts = vec![];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        TxEnv { data: bytes!("600160005360016000f3"), ..code_hash_tx(TransactTo::Create) },
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x27144" },
                "0x6295ee1b4f6dd65047762f924ecd367c17eabf8f": {
                    "codeHash": "0x5fe7f977e71dba2ea1a68e21057beebb9be2ac30c6410aa38d4f3fbe41dcffd2",
                    "nonce": 1
                },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a75bdbc8",
                    "nonce": 1
                }
            },
            "pre": {
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// A creation at an address that held a balance keeps the account in the pre state: only its
/// nonce and code hash change.
#[test]
fn test_geth_prestate_code_hash_creation_onto_funded_address() {
    let accounts = vec![(
        address!("6295ee1b4f6dd65047762f924ecd367c17eabf8f"),
        AccountInfo { balance: U256::from(7), ..Default::default() },
    )];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        TxEnv { data: bytes!("600160005360016000f3"), ..code_hash_tx(TransactTo::Create) },
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x27144" },
                "0x6295ee1b4f6dd65047762f924ecd367c17eabf8f": {
                    "codeHash": "0x5fe7f977e71dba2ea1a68e21057beebb9be2ac30c6410aa38d4f3fbe41dcffd2",
                    "nonce": 1
                },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a75bdbc8",
                    "nonce": 1
                }
            },
            "pre": {
                "0x6295ee1b4f6dd65047762f924ecd367c17eabf8f": { "balance": "0x7" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// A call without value to an account that does not exist leaves no account: geth reads its
/// code hash as zero, which differs from the empty code hash it compares with.
#[test]
fn test_geth_prestate_code_hash_call_to_missing_account() {
    let accounts = vec![(
        CODE_HASH_CONTRACT,
        contract_info(
            U256::ZERO,
            bytes!("6000600060006000600073000000000000000000000000000000000000dead5af100"),
        ),
    )];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        code_hash_tx(TransactTo::Call(CODE_HASH_CONTRACT)),
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x000000000000000000000000000000000000dead": {
                    "codeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x114cc" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a7606558",
                    "nonce": 1
                }
            },
            "pre": {
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// geth creates an account for a precompile it calls, but the EIP-161 clearing has removed it
/// again by the time the tracer reads its code hash, which is zero.
#[test]
fn test_geth_prestate_code_hash_precompile_without_account() {
    let accounts = vec![(
        CODE_HASH_CONTRACT,
        contract_info(
            U256::ZERO,
            bytes!("600060006000600060007300000000000000000000000000000000000000045af100"),
        ),
    )];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        code_hash_tx(TransactTo::Call(CODE_HASH_CONTRACT)),
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x0000000000000000000000000000000000000004": {
                    "codeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0xf7ad" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a760c66a",
                    "nonce": 1
                }
            },
            "pre": {
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// `BALANCE` of an account that does not exist: zero, as for a call.
#[test]
fn test_geth_prestate_code_hash_balance_of_missing_account() {
    let accounts = vec![(
        CODE_HASH_CONTRACT,
        contract_info(U256::ZERO, bytes!("73000000000000000000000000000000000000dead3100")),
    )];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        code_hash_tx(TransactTo::Call(CODE_HASH_CONTRACT)),
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x000000000000000000000000000000000000dead": {
                    "codeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x11499" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a7606602",
                    "nonce": 1
                }
            },
            "pre": {
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// An empty account in the state that the transaction touches is removed by the EIP-161
/// clearing before the tracer reads its code hash, which is then zero.
#[test]
fn test_geth_prestate_code_hash_empty_account_cleared() {
    let accounts = vec![
        (
            CODE_HASH_CONTRACT,
            contract_info(
                U256::ZERO,
                bytes!("6000600060006000600073000000000000000000000000000000000000e0e05af100"),
            ),
        ),
        (address!("000000000000000000000000000000000000e0e0"), AccountInfo::default()),
    ];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        code_hash_tx(TransactTo::Call(CODE_HASH_CONTRACT)),
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x000000000000000000000000000000000000e0e0": {
                    "codeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x114cc" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a7606558",
                    "nonce": 1
                }
            },
            "pre": {
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// A self-destruct whose beneficiary does not exist and receives nothing: zero for the
/// beneficiary.
#[test]
fn test_geth_prestate_code_hash_selfdestruct_to_missing_beneficiary() {
    let accounts = vec![(
        CODE_HASH_CONTRACT,
        contract_info(U256::ZERO, bytes!("73000000000000000000000000000000000000deadff")),
    )];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        code_hash_tx(TransactTo::Call(CODE_HASH_CONTRACT)),
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x000000000000000000000000000000000000dead": {
                    "codeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x14f31" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a75fa2b2",
                    "nonce": 1
                }
            },
            "pre": {
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// A coinbase that does not exist and receives no fee: zero for the coinbase.
#[test]
fn test_geth_prestate_code_hash_coinbase_without_fee() {
    let accounts = vec![(CODE_HASH_CONTRACT, contract_info(U256::ZERO, bytes!("00")))];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        TxEnv { gas_price: 7, ..code_hash_tx(TransactTo::Call(CODE_HASH_CONTRACT)) },
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": {
                    "codeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a761c1c8",
                    "nonce": 1
                }
            },
            "pre": {
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// A contract whose code is unchanged has its code hash in the pre state only.
#[test]
fn test_geth_prestate_code_hash_contract_unchanged_code() {
    let accounts = vec![(CODE_HASH_CONTRACT, contract_info(U256::ZERO, bytes!("00")))];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        TxEnv { value: U256::from(5), ..code_hash_tx(TransactTo::Call(CODE_HASH_CONTRACT)) },
        true,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x00000000000000000000000000000000000000cc": { "balance": "0x5" },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0xf618" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a760cbab",
                    "nonce": 1
                }
            },
            "pre": {
                "0x00000000000000000000000000000000000000cc": {
                    "balance": "0x0",
                    "codeHash": "0xbc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a"
                },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// Outside diff mode, an account with code has its code hash.
#[test]
fn test_geth_prestate_code_hash_prestate_mode() {
    let accounts = vec![(CODE_HASH_CONTRACT, contract_info(U256::ZERO, bytes!("00")))];
    let frame = trace_prestate_code_hash(
        SpecId::CANCUN,
        accounts,
        TxEnv { value: U256::from(5), ..code_hash_tx(TransactTo::Call(CODE_HASH_CONTRACT)) },
        false,
    );
    // Output of geth's `evm t8n --state.fork Cancun` with the prestate tracer and
    // `{"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "0x00000000000000000000000000000000000000cc": {
                "balance": "0x0",
                "codeHash": "0xbc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a"
            },
            "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
        })
    );
}

/// An EIP-7702 delegation set on an account without code: the designator's hash in the post
/// state.
#[test]
fn test_geth_prestate_code_hash_delegation_set() {
    let authority = address!("7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    let authorization =
        Authorization { chain_id: U256::ONE, address: Address::repeat_byte(0xaa), nonce: 0 };
    let signature = sign_message(B256::with_last_byte(1), authorization.signature_hash()).unwrap();
    let tx = TxEnv {
        gas_priority_fee: Some(1),
        authorization_list: vec![authorization.into_signed(signature)],
        ..code_hash_tx(TransactTo::Call(Address::repeat_byte(0x22)))
    };
    let frame = trace_prestate_code_hash(
        SpecId::PRAGUE,
        vec![(authority, AccountInfo { balance: U256::ONE, ..Default::default() })],
        tx,
        true,
    );
    // Output of geth's `evm t8n --state.fork Prague` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x2222222222222222222222222222222222222222": {
                    "codeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x8fc0" },
                "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf": {
                    "codeHash": "0xea318236c8d8c06ac9c6a585a2f4fc2625cc7c748b00a8d7e2c50043571471fe",
                    "nonce": 1
                },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a75f8200",
                    "nonce": 1
                }
            },
            "pre": {
                "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf": { "balance": "0x1" },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

/// The same EIP-7702 delegation set again: the hash is unchanged, so only the pre state has it.
#[test]
fn test_geth_prestate_code_hash_delegation_renewed() {
    let authority = address!("7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    let authorization =
        Authorization { chain_id: U256::ONE, address: Address::repeat_byte(0xaa), nonce: 0 };
    let signature = sign_message(B256::with_last_byte(1), authorization.signature_hash()).unwrap();
    let tx = TxEnv {
        gas_priority_fee: Some(1),
        authorization_list: vec![authorization.into_signed(signature)],
        ..code_hash_tx(TransactTo::Call(Address::repeat_byte(0x22)))
    };
    let frame = trace_prestate_code_hash(
        SpecId::PRAGUE,
        vec![(
            authority,
            contract_info(U256::ONE, bytes!("ef0100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
        )],
        tx,
        true,
    );
    // Output of geth's `evm t8n --state.fork Prague` with the prestate tracer and
    // `{"diffMode":true,"disableCode":true}`.
    assert_eq!(
        frame,
        json!({
            "post": {
                "0x2222222222222222222222222222222222222222": {
                    "codeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                },
                "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba": { "balance": "0x8fc0" },
                "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf": { "nonce": 1 },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": {
                    "balance": "0xde0b6b3a75f8200",
                    "nonce": 1
                }
            },
            "pre": {
                "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf": {
                    "balance": "0x1",
                    "codeHash": "0xea318236c8d8c06ac9c6a585a2f4fc2625cc7c748b00a8d7e2c50043571471fe"
                },
                "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b": { "balance": "0xde0b6b3a7640000" }
            }
        })
    );
}

#[test]
fn test_geth_erc7562_operand_overflow_is_not_out_of_gas() {
    let root = address!("1000000000000000000000000000000000000001");
    let child = address!("1000000000000000000000000000000000000002");
    // geth rejects a >64-bit memory operand before metering dynamic gas, but an
    // affordable-size expansion with insufficient gas is still an out-of-gas error.
    for (offset, out_of_gas) in
        [(U256::MAX, false), (U256::from(0x10_0000), true), (U256::from(u32::MAX), true)]
    {
        let mut child_code = vec![op::PUSH1, 0, op::PUSH32];
        child_code.extend_from_slice(&offset.to_be_bytes::<32>());
        child_code.push(op::MSTORE);
        let mut root_code = hex!("60006000600060006000").to_vec();
        root_code.push(op::PUSH20);
        root_code.extend_from_slice(child.as_slice());
        root_code.extend_from_slice(&hex!("61fffff15000"));
        let mut db = InMemoryDB::default();
        for (address, code) in [(root, root_code), (child, child_code)] {
            db.insert_account_info(
                &address,
                AccountInfo { code: Some(Bytecode::new_raw(code.into())), ..Default::default() },
            );
        }
        let opts = GethDebugTracingOptions::erc7562_tracer(Erc7562Config::default());
        let mut inspector = DebugInspector::new(opts).unwrap();
        let mut evm = Context::mainnet().with_db(db).build_mainnet().with_inspector(&mut inspector);
        let res = evm
            .inspect_tx(TxEnv {
                gas_limit: 1_000_000,
                kind: TransactTo::Call(root),
                ..Default::default()
            })
            .unwrap();
        assert!(res.result.is_success(), "{res:#?}");
        let (ctx, inspector) = evm.ctx_inspector();
        let tx = ctx.tx().envelope();
        let block = *ctx.block();
        let trace = inspector.get_result(None, &tx, &block, &res.tx_result, ctx.db_mut()).unwrap();
        let GethTrace::Erc7562Tracer(frame) = trace else { panic!("Expected Erc7562Tracer") };
        assert!(!frame.out_of_gas);
        assert_eq!(frame.calls.len(), 1);
        let call = &frame.calls[0];
        assert!(call.error.is_some(), "offset={offset:#x}");
        assert_eq!(call.used_opcodes, HashMap::from_iter([(op::MSTORE, 1)]));
        assert_eq!(call.out_of_gas, out_of_gas, "offset={offset:#x}");
    }
}

/// Asks to step `steps` and records the opcodes it is stepped for, which are those of every
/// inspector it runs with.
struct StepRecorder {
    steps: OpcodeSet,
    stepped: OpcodeSet,
}

impl Inspector<BaseEvmTypes> for StepRecorder {
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::new().with_steps(self.steps)
    }

    fn step(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        self.stepped.insert(interp.opcode());
    }
}

/// Traces a contract that stores, loads, writes memory, logs and calls a second contract that
/// stores and loads.
fn run_with_recorder(
    inspector: TracingInspector,
    recorder_steps: OpcodeSet,
) -> (TracingInspector, OpcodeSet) {
    let (contract, mut db) = contract_with_code(&hex!(
        // SSTORE(0, 5), SLOAD(0), MSTORE8(0, 0xaa), LOG0(0, 1), CALL(0x2000, 0x43), STOP.
        "6005" "5f55" "5f54" "50" "60aa" "5f53" "6001" "5f" "a0"
        "5f5f5f5f5f" "6043" "612000" "f1" "50" "00"
    ));
    db.insert_account_info(
        &Address::with_last_byte(0x43),
        AccountInfo::default().with_code(Bytecode::new_raw(
            // SSTORE(1, 7), SLOAD(0), STOP.
            bytes!("6007" "6001" "55" "5f54" "50" "00"),
        )),
    );
    let mut inspectors =
        (inspector, StepRecorder { steps: recorder_steps, stepped: OpcodeSet::EMPTY });
    Context::mainnet()
        .with_db(db)
        .build_mainnet_with_inspector(&mut inspectors)
        .inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(contract),
            ..Default::default()
        })
        .unwrap();
    (inspectors.0, inspectors.1.stepped)
}

#[test]
fn tracing_inspector_steps_only_what_its_config_records() {
    let steps = |config: TracingInspectorConfig| {
        Inspector::<BaseEvmTypes>::inspector_config(&TracingInspector::new(config)).steps()
    };
    let filter = [op::SLOAD, op::SSTORE, op::CALL].into_iter().collect::<OpcodeSet>();
    let filtered = TracingInspectorConfig {
        record_opcodes_filter: Some(filter),
        ..TracingInspectorConfig::default_geth()
    };

    // The call tracer, the prestate tracer and the parity traces other than `vmTrace` record no
    // steps, and the struct logger, `vmTrace` and an unfiltered config step every opcode.
    for config in [
        TracingInspectorConfig::none(),
        TracingInspectorConfig::from_geth_call_config(&CallConfig {
            with_log: Some(true),
            ..Default::default()
        }),
        TracingInspectorConfig::from_geth_prestate_config(&PreStateConfig::default()),
        TracingInspectorConfig::default_parity(),
        TracingInspectorConfig::parity_statediff(),
        TracingInspectorConfig { record_opcodes_filter: Some(filter), ..Default::default() },
    ] {
        assert_eq!(steps(config), OpcodeSet::EMPTY, "{config:?}");
    }
    for config in [
        TracingInspectorConfig::all(),
        TracingInspectorConfig::default_geth(),
        TracingInspectorConfig::parity_vm_trace(),
    ] {
        assert_eq!(steps(config), OpcodeSet::ALL, "{config:?}");
    }
    assert_eq!(steps(filtered), filter);

    // Exceeding a halting budget in any hook halts the next step, so every opcode steps.
    let halting = TraceLimits::default()
        .set_max_recorded_bytes(Some(1024))
        .set_behavior(TraceLimitBehavior::Halt);
    for config in [TracingInspectorConfig::none(), filtered] {
        let inspector = TracingInspector::new(config).with_limits(halting);
        assert_eq!(Inspector::<BaseEvmTypes>::inspector_config(&inspector).steps(), OpcodeSet::ALL);
    }
}

#[test]
fn tracing_inspector_traces_the_same_with_the_steps_it_asks_for_and_with_every_step() {
    let filter = [op::SLOAD, op::SSTORE, op::CALL].into_iter().collect::<OpcodeSet>();
    for (config, stepped) in [
        (TracingInspectorConfig::none(), Some(OpcodeSet::EMPTY)),
        (
            TracingInspectorConfig::from_geth_call_config(&CallConfig {
                with_log: Some(true),
                ..Default::default()
            }),
            Some(OpcodeSet::EMPTY),
        ),
        (TracingInspectorConfig::default_parity(), Some(OpcodeSet::EMPTY)),
        (TracingInspectorConfig::parity_statediff(), Some(OpcodeSet::EMPTY)),
        (TracingInspectorConfig::default_geth(), None),
        (TracingInspectorConfig::parity_vm_trace(), None),
        (
            TracingInspectorConfig {
                record_opcodes_filter: Some(filter),
                record_memory_snapshots: true,
                ..TracingInspectorConfig::default_geth()
            },
            Some(filter),
        ),
    ] {
        // The recorder asks for nothing in the first run, so the tracer's own set decides what
        // both are stepped for. In the second run the recorder asks for every opcode.
        let (asked, asked_steps) =
            run_with_recorder(TracingInspector::new(config), OpcodeSet::EMPTY);
        let (every, every_steps) = run_with_recorder(TracingInspector::new(config), OpcodeSet::ALL);
        assert_eq!(format!("{:?}", asked.traces()), format!("{:?}", every.traces()), "{config:?}");
        match stepped {
            Some(set) => {
                assert_eq!(asked_steps, set, "{config:?}");
                assert_ne!(every_steps, set, "{config:?}");
            }
            None => assert_eq!(asked_steps, every_steps, "{config:?}"),
        }
    }
}

#[test]
fn reaching_the_step_limit_across_a_call_preserves_the_recorded_steps() {
    // Exercise limits before the CALL, at its entry, inside the child and after its return.
    let (unlimited, _) = run_with_recorder(
        TracingInspector::new(TracingInspectorConfig::default_geth()),
        OpcodeSet::EMPTY,
    );
    let total: u64 =
        unlimited.traces().nodes().iter().map(|node| node.trace.steps.len() as u64).sum();
    for limit in 1..=total + 1 {
        let config = TracingInspectorConfig {
            step_limit: core::num::NonZeroU64::new(limit),
            ..TracingInspectorConfig::default_geth()
        };
        let (mut selective, _) = run_with_recorder(TracingInspector::new(config), OpcodeSet::EMPTY);
        let (forced, _) = run_with_recorder(TracingInspector::new(config), OpcodeSet::ALL);
        assert_eq!(selective.traces(), forced.traces(), "step limit {limit}");
        assert_eq!(
            Inspector::<BaseEvmTypes>::inspector_config(&selective).steps(),
            if limit <= total { OpcodeSet::EMPTY } else { OpcodeSet::ALL }
        );
        selective.fuse();
        assert_eq!(Inspector::<BaseEvmTypes>::inspector_config(&selective).steps(), OpcodeSet::ALL);
    }
}

#[test]
fn exceeding_a_skip_byte_budget_preserves_the_recorded_steps() {
    let config = TracingInspectorConfig::default_geth();
    let (unlimited, _) = run_with_recorder(TracingInspector::new(config), OpcodeSet::EMPTY);
    let total = unlimited.recorded_bytes();
    for max_bytes in [0, total / 2, total - 1, total] {
        let limits = TraceLimits::default()
            .set_max_recorded_bytes(Some(max_bytes))
            .set_behavior(TraceLimitBehavior::Skip);
        let inspector = || TracingInspector::new(config).with_limits(limits);
        let (mut selective, _) = run_with_recorder(inspector(), OpcodeSet::EMPTY);
        let (forced, _) = run_with_recorder(inspector(), OpcodeSet::ALL);

        assert_eq!(selective.traces(), forced.traces(), "byte budget {max_bytes}");
        assert_eq!(selective.recorded_bytes(), forced.recorded_bytes());
        assert_eq!(selective.limit_exceeded(), max_bytes < total);
        assert_eq!(
            Inspector::<BaseEvmTypes>::inspector_config(&selective).steps(),
            if max_bytes < total { OpcodeSet::EMPTY } else { OpcodeSet::ALL }
        );
        selective.fuse();
        assert_eq!(Inspector::<BaseEvmTypes>::inspector_config(&selective).steps(), OpcodeSet::ALL);
    }
}

#[test]
fn debug_inspector_limits_halt_steps_and_call_inputs() {
    // `JUMPDEST PUSH0 JUMP` loops without memory, the `CALL` passes one byte of input, and the
    // `KECCAK256` hashes 32 zero bytes.
    let looping = &hex!("5b5f56")[..];
    let call = &hex!("5f5f60015f5f5f5af100")[..];
    let keccak = &hex!("60205f2000")[..];
    for (options, code, halts) in [
        (json!({}), looping, true),
        (json!({"tracer": "callTracer"}), call, true),
        (json!({"tracer": "callTracer", "tracerConfig": {"onlyTopCall": true}}), call, true),
        (json!({"tracer": "muxTracer", "tracerConfig": {"prestateTracer": {}}}), call, false),
        (
            json!({"tracer": "muxTracer", "tracerConfig": {"callTracer": {"onlyTopCall": true}, "prestateTracer": {}}}),
            call,
            true,
        ),
        (json!({"tracer": "erc7562Tracer"}), call, true),
        (json!({"tracer": "muxTracer", "tracerConfig": {"callTracer": {}}}), call, true),
        (json!({"tracer": "muxTracer", "tracerConfig": {"erc7562Tracer": {}}}), call, true),
        // The preimages keep the limit of their tracer.
        (json!({"tracer": "erc7562Tracer"}), keccak, false),
        (json!({"tracer": KECCAK256_PREIMAGE_TRACER}), keccak, false),
    ] {
        let account = address!("1000000000000000000000000000000000000001");
        let run = |limits: Option<TraceLimits>| {
            let opts = serde_json::from_value(options.clone()).unwrap();
            let mut inspector = DebugInspector::new(opts).unwrap();
            if let Some(limits) = limits {
                inspector = inspector.with_limits(limits);
            }
            let context =
                Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
                    db.insert_account_info(
                        &account,
                        AccountInfo {
                            code: Some(Bytecode::new_raw(code.to_vec().into())),
                            ..Default::default()
                        },
                    );
                });
            let mut evm = context.build_mainnet().with_inspector(&mut inspector);
            evm.inspect_tx(TxEnv {
                gas_limit: 1_000_000,
                kind: TransactTo::Call(account),
                ..Default::default()
            })
            .is_ok()
        };
        assert!(run(None), "{options}");
        let limits = TraceLimits::default()
            .set_max_recorded_bytes(Some(0))
            .set_behavior(TraceLimitBehavior::Halt);
        assert_eq!(run(Some(limits)), !halts, "{options}");
    }
}

#[test]
fn debug_inspector_recorded_bytes_sums_mux_tracers() {
    // The CALL passes one byte of input.
    let code = hex!("5f5f60015f5f5f5af100");
    let account = address!("1000000000000000000000000000000000000001");
    let recorded = |options| {
        let opts = serde_json::from_value(options).unwrap();
        let mut inspector = DebugInspector::new(opts).unwrap();
        let context = Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
            db.insert_account_info(
                &account,
                AccountInfo {
                    code: Some(Bytecode::new_raw(code.to_vec().into())),
                    ..Default::default()
                },
            );
        });
        let mut evm = context.build_mainnet().with_inspector(&mut inspector);
        evm.inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(account),
            ..Default::default()
        })
        .unwrap();
        drop(evm);
        inspector.recorded_bytes()
    };
    let call = recorded(json!({"tracer": "callTracer"}));
    assert_eq!(
        recorded(json!({"tracer": "callTracer", "tracerConfig": {"onlyTopCall": true}})),
        call
    );
    let erc7562 = recorded(json!({"tracer": "erc7562Tracer"}));
    assert!(call > 0 && erc7562 > 0, "{call} {erc7562}");
    let mux = recorded(json!({
        "tracer": "muxTracer",
        "tracerConfig": {"callTracer": {}, "erc7562Tracer": {}},
    }));
    assert_eq!(mux, call + erc7562);
    assert_eq!(recorded(json!({"tracer": "noopTracer"})), 0);
}
