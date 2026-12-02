//! Parity tests

use crate::utils::{
    AccountInfo, Bytecode, Context, DatabaseCommit, ExecutionResult, Output, SpecId, TransactTo,
    TxEnv, deploy_contract, inspect_deploy_contract, op, print_traces,
};
use alloy_primitives::{Address, B256, U256, address, b256, bytes, hex, map::HashSet};
use alloy_rpc_types_eth::TransactionInfo;
use alloy_rpc_types_trace::{
    filter::TraceFilter,
    geth::FlatCallConfig,
    parity::{
        Action, CallAction, CallType, CreationMethod, SelfdestructAction, TraceType,
        TransactionTrace, VmTrace,
    },
};
use evm2::{evm::InMemoryDB, interpreter::opcode::OpCode, utils::address_to_word};
use evm2_inspectors::tracing::{
    ParityTraceBuilder, PrecompileExclusion, TracingInspector, TracingInspectorConfig,
    parity::populate_state_diff, types::TraceMemberOrder,
};

#[test]
fn test_parity_selfdestruct_london() {
    test_parity_selfdestruct(SpecId::LONDON);
}

#[test]
fn test_parity_selfdestruct_cancun() {
    test_parity_selfdestruct(SpecId::CANCUN);
}

fn test_parity_selfdestruct(spec_id: SpecId) {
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

    let deployer = address!("341348115259a8bf69f1f50101c227fced83bac6");
    let value = U256::from(69);

    let mut context = Context::mainnet().with_db(InMemoryDB::default()).modify_db_chained(|db| {
        db.insert_account_info(&deployer, AccountInfo { balance: value, ..Default::default() });
    });

    context.modify_tx(|tx| tx.value = value);
    let mut evm = context.build_mainnet();
    let output = deploy_contract(&mut evm, code.into(), deployer, spec_id);
    let addr = output.created_address().unwrap();

    let mut evm =
        evm.with_inspector(TracingInspector::new(TracingInspectorConfig::default_parity()));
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

    assert_eq!(evm.inspector().traces().nodes().len(), 1);
    let node = &evm.inspector().traces().nodes()[0];
    assert!(node.is_selfdestruct(), "{node:#?}");
    assert_eq!(node.trace.address, addr);
    assert_eq!(node.trace.selfdestruct_address(), Some(addr));
    assert_eq!(node.trace.selfdestruct_refund_target(), Some(deployer));
    assert_eq!(node.trace.selfdestruct_transferred_value(), Some(value));

    let traces = evm
        .into_inspector()
        .into_parity_builder()
        .into_localized_transaction_traces(TransactionInfo::default());

    assert_eq!(traces.len(), 2);
    assert_eq!(
        traces[1].trace.action,
        Action::Selfdestruct(SelfdestructAction {
            address: addr,
            refund_address: deployer,
            balance: value,
        })
    );
}

// Minimal example of <https://etherscan.io/tx/0xd81725127173cf1095a722cbaec118052e2626ddb914d61967fb4bf117969be0>
#[test]
fn test_parity_constructor_selfdestruct() {
    // simple contract that selfdestructs when a function is called

    /*
    contract DummySelfDestruct {
        function close() public {
            new Noop();
        }
    }
    contract Noop {
        constructor() {
            selfdestruct(payable(msg.sender));
        }
    }
    */

    let code = hex!(
        "6080604052348015600f57600080fd5b5060b48061001e6000396000f3fe6080604052348015600f57600080fd5b506004361060285760003560e01c806343d726d614602d575b600080fd5b60336035565b005b604051603f90605e565b604051809103906000f080158015605a573d6000803e3d6000fd5b5050565b60148061006b8339019056fe6080604052348015600f57600080fd5b5033fffea264697066735822122087fcd1ed364913e41107ea336facf7b7f5972695b3e3abcf55dbb2452e124ea964736f6c634300080d0033"
    );

    let deployer = Address::ZERO;

    let mut evm = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_tx_chained(|tx| tx.caller = deployer)
        .build_mainnet_with_inspector(TracingInspector::new(
            TracingInspectorConfig::default_parity(),
        ));

    let addr = inspect_deploy_contract(&mut evm, code.into(), deployer, SpecId::LONDON)
        .created_address()
        .expect("context created");

    print_traces(evm.inspector());

    let res = evm
        .inspect(
            {
                TxEnv {
                    caller: deployer,
                    gas_limit: 1000000,
                    kind: TransactTo::Call(addr),
                    data: bytes!("43d726d6"),
                    nonce: 1,
                    ..Default::default()
                }
            },
            TracingInspector::new(TracingInspectorConfig::default_parity()),
        )
        .unwrap();

    assert!(res.result.is_success());
    print_traces(evm.inspector());

    let traces = evm
        .into_inspector()
        .into_parity_builder()
        .into_localized_transaction_traces(TransactionInfo::default());

    assert_eq!(traces.len(), 3);
    assert!(traces[1].trace.action.is_create());
    assert_eq!(traces[1].trace.action.as_create().unwrap().creation_method, CreationMethod::Create);
    assert_eq!(traces[1].trace.trace_address, vec![0]);
    assert_eq!(traces[1].trace.subtraces, 1);
    assert!(traces[2].trace.action.is_selfdestruct());
    assert_eq!(traces[2].trace.trace_address, vec![0, 0]);
}

// Minimal example of <https://github.com/paradigmxyz/reth/issues/9124>, <https://etherscan.io/tx/0x4f3638c40c0a5aba96f409cb47603cd30ed8ef084a9cba89169812d20fc9a04f>
#[test]
fn test_parity_call_selfdestruct() {
    let caller = address!("500a229A1047D3D684210BF1b67A26eB2994794a");
    // let to = address!("1AB3b12861B1B8a497fD3248EdCb7d844E60C8f5");
    let balance = U256::from(50000000000000000u128);
    let input = hex!("43d726d6");

    let code = hex!(
        "608080604052606b908160108239f3fe6004361015600c57600080fd5b6000803560e01c6343d726d614602157600080fd5b346032578060031936011260325733ff5b80fdfea2646970667358221220f393fc6be90126d52315ccd38ae6608ac4fd5bef4c59e119e280b2a2b149d0dc64736f6c63430008190033"
    );

    let deployer = address!("341348115259a8bf69f1f50101c227fced83bac6");
    let value = U256::from(69);

    let mut evm = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_db_chained(|db| {
            db.insert_account_info(&deployer, AccountInfo { balance: value, ..Default::default() });
        })
        .modify_tx_chained(|tx| {
            tx.caller = deployer;
            tx.value = value;
        })
        .build_mainnet();

    let to =
        deploy_contract(&mut evm, code.into(), deployer, SpecId::LONDON).created_address().unwrap();

    evm.ctx().db_mut().cache.accounts.get_mut(&to).unwrap().as_mut().unwrap().balance = balance;

    let mut evm =
        evm.with_inspector(TracingInspector::new(TracingInspectorConfig::default_parity()));

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 10000000,
            kind: TransactTo::Call(to),
            data: input.into(),
            nonce: 0,
            ..Default::default()
        })
        .unwrap();
    match &res.result {
        ExecutionResult::Success { output, .. } => match output {
            Output::Call(_) => {}
            _ => panic!("call failed"),
        },
        err => panic!("Execution failed: {err:?}"),
    }
    evm.ctx().db_mut().commit(res.state);

    let traces = evm
        .into_inspector()
        .into_parity_builder()
        .into_trace_results(&res.tx_result.result, &HashSet::from_iter([TraceType::Trace]));
    assert_eq!(traces.trace.len(), 2);

    assert_eq!(
        traces.trace[0].action,
        Action::Call(CallAction {
            from: caller,
            call_type: CallType::Call,
            gas: traces.trace[0].action.as_call().unwrap().gas,
            input: input.into(),
            to,
            value: U256::ZERO,
        })
    );
    assert_eq!(
        traces.trace[1].action,
        Action::Selfdestruct(SelfdestructAction { address: to, refund_address: caller, balance })
    );
}

// Minimal example of <https://github.com/paradigmxyz/reth/issues/15150>, 0x0b0c51740c9fa9f6b9120410ccaac2eb51b81200a64b6fe0b886c762eb03f48b
#[test]
fn test_parity_call_selfdestruct_create() {
    let caller = address!("0x61984a7191314323c2A748538717934e44Fc3FF6");
    let balance = U256::from(50000000000000000u128);

    let code = hex!(
        "0x60806040526040516102283803806102288339818101604052810190610025919061011c565b335f5f6101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff1602179055503481604051610072906100b2565b61007c9190610156565b6040518091039082f0905080158015610097573d5f5f3e3d5ffd5b50508073ffffffffffffffffffffffffffffffffffffffff16ff5b60b88061017083390190565b5f5ffd5b5f73ffffffffffffffffffffffffffffffffffffffff82169050919050565b5f6100eb826100c2565b9050919050565b6100fb816100e1565b8114610105575f5ffd5b50565b5f81519050610116816100f2565b92915050565b5f60208284031215610131576101306100be565b5b5f61013e84828501610108565b91505092915050565b610150816100e1565b82525050565b5f6020820190506101695f830184610147565b9291505056fe608060405260405160b838038060b88339818101604052810190602191906091565b8073ffffffffffffffffffffffffffffffffffffffff16ff5b5f5ffd5b5f73ffffffffffffffffffffffffffffffffffffffff82169050919050565b5f606582603e565b9050919050565b607381605d565b8114607c575f5ffd5b50565b5f81519050608b81606c565b92915050565b5f6020828403121560a35760a2603a565b5b5f60ae84828501607f565b9150509291505056fe000000000000000000000000f2719d5f7ec66c38abd64bc5efda6876590b3b30"
    );

    let value = U256::ONE;

    let evm = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_db_chained(|db| {
            db.insert_account_info(
                &caller,
                AccountInfo { balance, nonce: 24, ..Default::default() },
            );
        })
        .modify_tx_chained(|tx| {
            tx.caller = caller;
            tx.value = value;
        })
        .build_mainnet();

    let mut evm =
        evm.with_inspector(TracingInspector::new(TracingInspectorConfig::default_parity()));

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 10000000,
            kind: TransactTo::Create,
            data: code.into(),
            nonce: 24,
            value: U256::ONE,
            ..Default::default()
        })
        .unwrap();
    match &res.result {
        ExecutionResult::Success { output, .. } => match output {
            Output::Create(_, _) => {}
            _ => panic!("create failed {res:?}"),
        },
        err => panic!("Execution failed: {err:?}"),
    }
    evm.ctx().db_mut().commit(res.state);

    let traces = evm
        .into_inspector()
        .into_parity_builder()
        .into_localized_transaction_traces(Default::default());

    assert_eq!(traces[0].trace.subtraces, 2);

    // ensure we have two selfdestructs recorded

    let last = traces.len() - 1;
    let second_sd = Action::Selfdestruct(SelfdestructAction {
        address: address!("0x076af20059617d9bf2e49f4f19bd3f48d582dcef"),
        balance: U256::ZERO,
        refund_address: address!("0xf2719d5f7ec66c38abd64bc5efda6876590b3b30"),
    });

    assert_eq!(&traces[last].trace.action, &second_sd);
    assert_eq!(traces[last].trace.trace_address, vec![1]);

    let first_sd = Action::Selfdestruct(SelfdestructAction {
        address: address!("0x9f2e7bebe157dfd9f1322bd252f1a5af37629687"),
        balance: U256::ONE,
        refund_address: address!("0xf2719d5f7ec66c38abd64bc5efda6876590b3b30"),
    });

    assert_eq!(&traces[last - 1].trace.action, &first_sd);
    assert_eq!(traces[last - 1].trace.trace_address, vec![0, 0]);
}

// Minimal example of <https://github.com/paradigmxyz/reth/issues/8610>
// <https://sepolia.etherscan.io/tx/0x19dc9c21232699a274849fac7443be6de819755a07b7175a21d337e223070709>
#[test]
fn test_parity_statediff_blob_commit() {
    let caller = address!("283b5b7d75e3e6b84b8e2161e8a468d733bbbe8d");
    let to = address!("15dd773dad3f630773a0e771e9b221f4c8b9b939");

    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &caller,
        AccountInfo { balance: U256::from(u64::MAX), ..Default::default() },
    );

    let trace_types = HashSet::from_iter([TraceType::StateDiff]);
    let mut evm = Context::mainnet()
        .with_db(db.clone())
        .modify_cfg_chained(|cfg| {
            cfg.spec = SpecId::CANCUN;
        })
        .modify_block_chained(|b| {
            b.basefee = U256::from(100);
            b.blob_basefee = U256::from(3_338_477);
        })
        .build_mainnet_with_inspector(TracingInspector::new(
            TracingInspectorConfig::from_parity_config(&trace_types),
        ));

    let res = evm
        .inspect_tx(TxEnv {
            caller,
            gas_limit: 1000000,
            kind: TransactTo::Call(to),
            gas_price: 150,
            blob_hashes: vec![b256!(
                "0x01af2fd94f17364bc8ef371c4c90c3a33855ff972d10b9c03d0445b3fca063ea"
            )],
            max_fee_per_blob_gas: 1000000000,
            ..Default::default()
        })
        .unwrap();
    let mut full_trace =
        evm.inspector.into_parity_builder().into_trace_results(&res.tx_result.result, &trace_types);

    let state_diff = full_trace.state_diff.as_mut().unwrap();
    populate_state_diff(state_diff, &mut db, &res.state).unwrap();

    assert!(!state_diff.contains_key(&to));
    assert!(state_diff.contains_key(&caller));
}

#[test]
fn test_parity_delegatecall_selfdestruct() {
    /*
    contract DelegateCall {
        constructor() payable {}
        function close(address target) public {
            (bool success,) = target.delegatecall(abi.encodeWithSignature("close()"));
            require(success, "Delegatecall failed");
        }
    }
    contract SelfDestructTarget {
        function close() public {
            selfdestruct(payable(msg.sender));
        }
    }
    */

    // DelegateCall contract bytecode
    let delegate_code = hex!(
        "6080604052348015600e575f80fd5b506103158061001c5f395ff3fe608060405234801561000f575f80fd5b5060043610610029575f3560e01c8063c74073a11461002d575b5f80fd5b610047600480360381019061004291906101d4565b610049565b005b5f8173ffffffffffffffffffffffffffffffffffffffff166040516024016040516020818303038152906040527f43d726d6000000000000000000000000000000000000000000000000000000007bffffffffffffffffffffffffffffffffffffffffffffffffffffffff19166020820180517bffffffffffffffffffffffffffffffffffffffffffffffffffffffff83818316178352505050506040516100f19190610251565b5f60405180830381855af49150503d805f8114610129576040519150601f19603f3d011682016040523d82523d5f602084013e61012e565b606091505b5050905080610172576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610169906102c1565b60405180910390fd5b5050565b5f80fd5b5f73ffffffffffffffffffffffffffffffffffffffff82169050919050565b5f6101a38261017a565b9050919050565b6101b381610199565b81146101bd575f80fd5b50565b5f813590506101ce816101aa565b92915050565b5f602082840312156101e9576101e8610176565b5b5f6101f6848285016101c0565b91505092915050565b5f81519050919050565b5f81905092915050565b8281835e5f83830152505050565b5f61022b826101ff565b6102358185610209565b9350610245818560208601610213565b80840191505092915050565b5f61025c8284610221565b915081905092915050565b5f82825260208201905092915050565b7f44656c656761746563616c6c206661696c6564000000000000000000000000005f82015250565b5f6102ab601383610267565b91506102b682610277565b602082019050919050565b5f6020820190508181035f8301526102d88161029f565b905091905056fea2646970667358221220f6409a1a1bfa02cbcb4d9818e921686c97eed1566fbd60951a91d232035e046c64736f6c634300081a0033"
    );

    // SelfDestructTarget contract bytecode
    let target_code = hex!(
        "6080604052348015600e575f80fd5b50608180601a5f395ff3fe6080604052348015600e575f80fd5b50600436106026575f3560e01c806343d726d614602a575b5f80fd5b60306032565b005b3373ffffffffffffffffffffffffffffffffffffffff16fffea26469706673582212202ecd1d2f481d093cc2831fe0350ce1fe0bc42bc5cf34eb0a9e40a83b564eb59464736f6c634300081a0033"
    );

    let deployer = address!("341348115259a8bf69f1f50101c227fced83bac6");

    let mut evm = Context::mainnet().with_db(InMemoryDB::default()).build_mainnet();

    // Deploy DelegateCall contract
    let delegate_addr =
        deploy_contract(&mut evm, delegate_code.into(), Address::ZERO, SpecId::PRAGUE)
            .created_address()
            .unwrap();

    // Deploy SelfDestructTarget contract
    let target_addr = deploy_contract(&mut evm, target_code.into(), Address::ZERO, SpecId::PRAGUE)
        .created_address()
        .unwrap();

    // Prepare the input data for the close(address) function call
    // keccak256("close(address)")[:4], zero padding, then the address.
    let input_data = [&hex!("c74073a1")[..], &[0u8; 12][..], target_addr.as_slice()].concat();

    // Call DelegateCall contract with SelfDestructTarget address
    let mut evm =
        evm.with_inspector(TracingInspector::new(TracingInspectorConfig::default_parity()));

    let res = evm
        .inspect_tx(TxEnv {
            caller: deployer,
            gas_limit: 1000000,
            kind: TransactTo::Call(delegate_addr),
            data: input_data.into(),
            nonce: 0,
            ..Default::default()
        })
        .unwrap();
    assert!(res.result.is_success());

    let traces = evm
        .into_inspector()
        .into_parity_builder()
        .into_localized_transaction_traces(TransactionInfo::default());

    assert_eq!(traces.len(), 3);

    let trace0 = &traces[0].trace;
    assert!(trace0.action.is_call());
    assert_eq!(trace0.trace_address.len(), 0);
    assert_eq!(trace0.subtraces, 1);
    let action0 = trace0.action.as_call().unwrap();
    assert_eq!(action0.call_type, CallType::Call);
    assert_eq!(action0.from, deployer);
    assert_eq!(action0.to, delegate_addr);

    let trace1 = &traces[1].trace;
    assert!(trace1.action.is_call());
    assert_eq!(trace1.trace_address, vec![0]);
    assert_eq!(trace1.subtraces, 1);
    let action1 = trace1.action.as_call().unwrap();
    assert_eq!(action1.call_type, CallType::DelegateCall);
    assert_eq!(action1.from, delegate_addr);
    assert_eq!(action1.to, target_addr);

    let trace2 = &traces[2].trace;
    assert!(trace2.action.is_selfdestruct());
    assert_eq!(trace2.trace_address, vec![0, 0]);
    assert_eq!(trace2.subtraces, 0);
    let action2 = trace2.action.as_selfdestruct().unwrap();
    assert_eq!(action2.address, delegate_addr);
    assert_eq!(action2.refund_address, deployer);
}

fn trace_vm_code(code: &[u8], child: &[u8]) -> VmTrace {
    let config =
        TracingInspectorConfig::from_parity_config(&HashSet::from_iter([TraceType::VmTrace]));
    inspect_code(code, child, SpecId::default(), config).into_parity_builder().vm_trace()
}

fn inspect_code(
    code: &[u8],
    child: &[u8],
    spec: SpecId,
    config: TracingInspectorConfig,
) -> TracingInspector {
    inspect_funded_code(code, child, spec, config, 0, 1_000_000)
}

/// Runs `code` at `0x42` with `balance` and a transaction gas limit of `gas_limit`.
fn inspect_funded_code(
    code: &[u8],
    child: &[u8],
    spec: SpecId,
    config: TracingInspectorConfig,
    balance: u64,
    gas_limit: u64,
) -> TracingInspector {
    let target = Address::with_last_byte(0x42);
    let child_address = Address::with_last_byte(0x43);
    let mut db = InMemoryDB::default();
    for (address, code, balance) in [(target, code, balance), (child_address, child, 0)] {
        db.insert_account_info(
            &address,
            AccountInfo::default()
                .with_code(Bytecode::new_raw(code.to_vec().into()))
                .with_balance(U256::from(balance)),
        );
    }
    let mut evm = Context::mainnet()
        .modify_cfg_chained(|cfg| cfg.spec = spec)
        .with_db(db)
        .build_mainnet_with_inspector(TracingInspector::new(config));
    evm.inspect_tx(TxEnv { gas_limit, kind: TransactTo::Call(target), ..Default::default() })
        .unwrap();
    evm.into_inspector()
}

#[test]
fn vmtrace_memory_is_attached_to_the_writing_instruction() {
    let trace = trace_vm_code(&hex!("60016000525f00"), &[]);
    let mem = trace.ops[2].ex.as_ref().unwrap().mem.as_ref().unwrap();
    assert_eq!(mem.off, 0);
    assert_eq!(mem.data.as_ref(), B256::with_last_byte(1).0);
    assert!(trace.ops[3].ex.as_ref().unwrap().mem.is_none());
}

#[test]
fn vmtrace_reports_remaining_gas_after_execution() {
    let trace = trace_vm_code(&hex!("600160020100"), &[]);
    for pair in trace.ops.windows(2) {
        assert_eq!(
            pair[0].ex.as_ref().unwrap().used - pair[1].cost,
            pair[1].ex.as_ref().unwrap().used
        );
    }
}

#[test]
fn vmtrace_reports_remaining_gas_after_storage_credit() {
    // Restore a newly written slot to zero, crediting gas spilled from the state gas reservoir.
    for deltas in [false, true] {
        let inspector = inspect_code(
            &hex!("60015f555f5f5500"),
            &[],
            SpecId::AMSTERDAM,
            TracingInspectorConfig::parity_vm_trace().set_step_deltas(deltas),
        );
        let steps = &inspector.traces().nodes()[0].trace.steps;
        let gas_after = steps[6].gas_remaining;
        assert!(gas_after > steps[5].gas_remaining);
        let trace = inspector.into_parity_builder().vm_trace();
        assert_eq!(trace.ops[5].ex.as_ref().unwrap().used, gas_after);
    }
}

#[test]
fn non_vm_traces_only_record_gas_deltas() {
    // Exercise a memory write, a call, a storage write that draws state gas from the remaining
    // gas and a storage gas credit.
    let code = hex!("602a5f525f5f5f5f5f604361fffff15060015f555f5f5500");
    for config in [
        TracingInspectorConfig::default_geth(),
        TracingInspectorConfig::default_parity(),
        TracingInspectorConfig::from_geth_call_config(&Default::default()),
    ] {
        let inspector = inspect_code(&code, &hex!("00"), SpecId::AMSTERDAM, config);
        for node in inspector.traces().nodes() {
            for delta in &node.trace.step_deltas {
                assert!(delta.gas_remaining_after.is_some());
                assert!(delta.memory.is_none());
                assert!(delta.store.is_none());
            }
        }
        if config.record_steps {
            assert_eq!(inspector.traces().nodes()[0].trace.step_deltas.len(), 3);
        } else {
            assert!(
                inspector.traces().nodes().iter().all(|node| node.trace.step_deltas.is_empty())
            );
        }
    }
}

#[test]
fn vmtrace_records_storage_for_vm_only_requests() {
    let trace = trace_vm_code(&hex!("602a5f5500"), &[]);
    let store = trace.ops[2].ex.as_ref().unwrap().store.as_ref().unwrap();
    assert_eq!(store.key, U256::ZERO);
    assert_eq!(store.val, U256::from(42));
}

#[test]
fn vmtrace_storage_reads_have_no_write_delta() {
    // Read the same slot cold and warm, then write and read transient storage.
    for config in [TracingInspectorConfig::parity_vm_trace(), TracingInspectorConfig::all()] {
        let inspector = inspect_code(&hex!("5f545f54602a5f5d5f5c00"), &[], SpecId::OSAKA, config);
        if config.record_state_diff {
            assert!(inspector.traces().nodes()[0].trace.steps[1].storage_change.is_some());
        }
        let trace = inspector.into_parity_builder().vm_trace();
        for (pc, opcode) in [(1, "SLOAD"), (3, "SLOAD"), (7, "TSTORE"), (9, "TLOAD")] {
            let step = trace.ops.iter().find(|step| step.pc == pc).unwrap();
            assert_eq!(step.op.as_deref(), Some(opcode));
            assert!(step.ex.as_ref().unwrap().store.is_none());
        }
    }
}

#[test]
fn vmtrace_storage_writes_include_unchanged_values() {
    // Write zero to a cold slot, then 42 twice and zero twice. Unchanged values lack write journal
    // entries.
    let trace = trace_vm_code(&hex!("5f600755602a600755602a6007555f6007555f60075500"), &[]);
    for (step, value) in [(2, 0), (5, 42), (8, 42), (11, 0), (14, 0)] {
        let store = trace.ops[step].ex.as_ref().unwrap().store.as_ref().unwrap();
        assert_eq!(store.key, U256::from(7));
        assert_eq!(store.val, U256::from(value));
    }
}

#[test]
fn vmtrace_failed_storage_writes_have_no_execution_delta() {
    for (code, executed) in [(&hex!("55")[..], 0), (&hex!("5f55")[..], 1)] {
        let trace = trace_vm_code(code, &[]);
        assert_eq!(trace.ops.len(), executed);
        assert!(trace.ops.iter().all(|op| op.op.as_deref() != Some("SSTORE")));
    }

    for (code, child, node_idx) in [
        // SSTORE in a static child
        (&hex!("5f5f5f5f604361fffffa00")[..], &hex!("602a60075500")[..], 1),
        // SSTORE in a child with insufficient gas
        (&hex!("5f5f5f5f5f60436064f100")[..], &hex!("602a60075500")[..], 1),
    ] {
        let inspector =
            inspect_code(code, child, SpecId::OSAKA, TracingInspectorConfig::parity_vm_trace());
        let frame = &inspector.traces().nodes()[node_idx].trace;
        assert!(frame.steps.last().unwrap().status.unwrap().is_halt());
        let trace = inspector.into_parity_builder().vm_trace();
        let frame = if node_idx == 0 {
            &trace
        } else {
            trace.ops.iter().find_map(|step| step.sub.as_ref()).unwrap()
        };
        let failed = frame.ops.last().unwrap();
        assert_eq!(failed.op.as_deref(), Some("SSTORE"));
        assert!(failed.ex.is_none());
    }
}

#[test]
fn vmtrace_storage_write_is_preserved_when_frame_reverts() {
    let trace = trace_vm_code(&hex!("602a6007555f5ffd"), &[]);
    let store = trace.ops[2].ex.as_ref().unwrap().store.as_ref().unwrap();
    assert_eq!(store.key, U256::from(7));
    assert_eq!(store.val, U256::from(42));
    assert_eq!(trace.ops.last().unwrap().op.as_deref(), Some("REVERT"));
}

#[test]
fn vmtrace_storage_write_is_preserved_when_child_reverts() {
    let trace = trace_vm_code(&hex!("5f5f5f5f5f604361fffff100"), &hex!("602a5f555f5ffd"));
    let sub = trace.ops[7].sub.as_ref().unwrap();
    let store = sub.ops[2].ex.as_ref().unwrap().store.as_ref().unwrap();
    assert_eq!(store.key, U256::ZERO);
    assert_eq!(store.val, U256::from(42));
    assert_eq!(sub.ops.last().unwrap().op.as_deref(), Some("REVERT"));
}

#[test]
fn vmtrace_faults_have_no_execution_delta() {
    // An MLOAD out of gas and a JUMP to an invalid destination halt after they began executing.
    for code in [&hex!("63ffffffff51")[..], &hex!("5f56")[..]] {
        let trace = trace_vm_code(code, &[]);
        let fault = trace.ops.last().unwrap();
        assert_eq!(fault.pc, code.len() - 1, "{trace:?}");
        assert!(fault.ex.is_none() && fault.sub.is_none(), "{trace:?}");
    }
}

#[test]
fn vmtrace_omits_operations_rejected_before_execution() {
    let overflow = [0x5f; 1025];
    for (code, executed) in [
        (&hex!("600101")[..], 1),
        (&hex!("5ffe")[..], 1),
        (&hex!("5f0c")[..], 1),
        (&hex!("5ff1")[..], 1),
        (&overflow[..], 1024),
    ] {
        let trace = trace_vm_code(code, &[]);
        assert_eq!(trace.ops.len(), executed, "{code:x?}");
        assert!(trace.ops.iter().all(|op| op.ex.is_some()), "{trace:?}");
    }

    let config = TracingInspectorConfig::parity_vm_trace();
    for (code, spec, executed) in [
        (&hex!("5f5f5f5e")[..], SpecId::SHANGHAI, 3),
        (&hex!("5fe65b")[..], SpecId::AMSTERDAM, 1),
        (&hex!("5f5fe75b")[..], SpecId::AMSTERDAM, 2),
        (&hex!("5f5fe85b")[..], SpecId::AMSTERDAM, 2),
    ] {
        let trace = inspect_code(code, &[], spec, config).into_parity_builder().vm_trace();
        assert_eq!(trace.ops.len(), executed, "{trace:?}");
    }
}

#[test]
fn vmtrace_has_no_implicit_stop() {
    for (code, pcs) in [(&hex!("6001600201")[..], &[0, 2, 4][..]), (&hex!("60")[..], &[0][..])] {
        let trace = trace_vm_code(code, &[]);
        assert_eq!(trace.ops.iter().map(|op| op.pc).collect::<Vec<_>>(), pcs);
    }

    let trace = trace_vm_code(&hex!("5f5f5f5f5f604361fffff100"), &hex!("600150"));
    let sub = trace.ops[7].sub.as_ref().unwrap();
    assert_eq!(sub.ops.iter().map(|op| op.pc).collect::<Vec<_>>(), [0, 2]);
}

#[test]
fn vmtrace_mload_reports_the_loaded_word() {
    let trace = trace_vm_code(&hex!("602a5f525f5160405100"), &[]);
    for (idx, off, word) in [(4, 0, U256::from(42)), (6, 64, U256::ZERO)] {
        assert_eq!(trace.ops[idx].op.as_deref(), Some("MLOAD"));
        let mem = trace.ops[idx].ex.as_ref().unwrap().mem.as_ref().unwrap();
        assert_eq!(mem.off, off);
        assert_eq!(mem.data.as_ref(), word.to_be_bytes::<32>());
    }
}

#[test]
fn vmtrace_precompile_and_empty_code_calls_have_empty_subtraces() {
    let trace = trace_vm_code(&hex!("5f5f5f5f5f600461fffff1505f5f5f5f5f604361fffff100"), &[]);
    for call in [&trace.ops[7], &trace.ops[16]] {
        assert_eq!(call.sub, Some(VmTrace::default()), "{trace:?}");
    }

    for (code, op) in [
        (&hex!("60015f5260016020525f5f60405f5f600661fffff100")[..], "CALL"),
        (&hex!("5f5f5f5ff5505f5f5f5ff500")[..], "CREATE2"),
    ] {
        let trace = trace_vm_code(code, &[]);
        let call = trace.ops.iter().rev().find(|call| call.op.as_deref() == Some(op)).unwrap();
        assert_eq!(call.ex.as_ref().unwrap().push, vec![U256::ZERO]);
        assert_eq!(call.sub, Some(VmTrace::default()), "{trace:?}");
    }
}

#[test]
fn vmtrace_failed_precheck_has_no_subtrace() {
    for code in [
        &hex!("5f5f5f5f6001604361fffff1505f5f5f5f5f604361fffff100")[..],
        &hex!("5f5f6001f0505f5f5f5f5f604361fffff100")[..],
    ] {
        let trace = trace_vm_code(code, &hex!("00"));
        let calls = trace
            .ops
            .iter()
            .filter(|op| matches!(op.op.as_deref(), Some("CALL" | "CREATE")))
            .collect::<Vec<_>>();
        assert_eq!(calls[0].ex.as_ref().unwrap().push, vec![U256::ZERO]);
        assert!(calls[0].sub.is_none(), "{trace:?}");
        assert_eq!(calls[1].sub.as_ref().unwrap().ops.len(), 1);
    }

    let code = hex!("600060006000600060003060645a03f100");
    let trace =
        inspect_code(&code, &[], SpecId::HOMESTEAD, TracingInspectorConfig::parity_vm_trace())
            .into_parity_builder()
            .vm_trace();
    let (mut frame, mut depth) = (&trace, 0);
    while let Some(sub) = frame.ops.iter().find_map(|op| op.sub.as_ref()) {
        frame = sub;
        depth += 1;
    }
    assert_eq!(depth, 1024);
}

#[test]
fn vmtrace_revert_keeps_its_execution_record() {
    let trace = trace_vm_code(&hex!("5f5ffd"), &[]);
    let revert = &trace.ops[2];
    assert_eq!(revert.op.as_deref(), Some("REVERT"));
    let ex = revert.ex.as_ref().unwrap();
    assert_eq!(ex.used, trace.ops[1].ex.as_ref().unwrap().used - revert.cost);
    assert!(ex.push.is_empty());
    assert!(ex.mem.is_none());
}

#[test]
fn vmtrace_call_pushes_result_and_copies_return_memory() {
    let trace = trace_vm_code(&hex!("602060205f5f5f604361fffff15f00"), &hex!("602a5f5260205ff3"));
    let call = &trace.ops[7];
    assert_eq!(call.ex.as_ref().unwrap().push, &[U256::ONE]);
    let mem = call.ex.as_ref().unwrap().mem.as_ref().unwrap();
    assert_eq!(mem.off, 32);
    assert_eq!(mem.data.as_ref(), B256::with_last_byte(42).0);
}

#[test]
fn vmtrace_terminal_call_finalizes_delta_at_capture_limit() {
    // No following opcode is needed to finalize the call, even if its child is not recorded.
    for config in [
        TracingInspectorConfig::parity_vm_trace(),
        TracingInspectorConfig {
            step_limit: core::num::NonZeroU64::new(8),
            ..TracingInspectorConfig::parity_vm_trace()
        },
    ] {
        let trace = inspect_code(
            &hex!("602060205f5f5f604361fffff1"),
            &hex!("602a5f5360015ff3"),
            SpecId::OSAKA,
            config,
        )
        .into_parity_builder()
        .vm_trace();
        let call = trace.ops.last().unwrap();
        assert_eq!(call.op.as_deref(), Some("CALL"));
        let ex = call.ex.as_ref().unwrap();
        assert_eq!(ex.push, vec![U256::ONE]);
        let mem = ex.mem.as_ref().unwrap();
        assert_eq!(mem.off, 32);
        assert_eq!(mem.data.as_ref(), &[42]);
        // The cost includes the forwarded gas. The child spends 16 gas and returns the rest.
        assert_eq!(call.cost, 2_600 + 6 + 65_535);
        assert_eq!(ex.used, trace.ops[6].ex.as_ref().unwrap().used - call.cost + 65_535 - 16);
    }
}

#[test]
fn vmtrace_calls_only_record_returned_memory() {
    for code in [
        &hex!("602060205f5f5f604361fffff100")[..], // CALL
        &hex!("602060205f5f5f604361fffff200")[..], // CALLCODE
        &hex!("602060205f5f604361fffff400")[..],   // DELEGATECALL
        &hex!("602060205f5f604361fffffa00")[..],   // STATICCALL
        &hex!("600160205f5f5f604361fffff100")[..], // Output buffer shorter than returndata
    ] {
        for child in [
            &hex!("602a5f5360015ff3")[..], // Return one byte
            &hex!("602a5f5360015ffd")[..], // Revert with one byte
            &hex!("602a5f5360205ff3")[..], // Return a full word
        ] {
            let trace = trace_vm_code(code, child);
            let call = &trace.ops[trace.ops.len() - 2];
            let mem = call.ex.as_ref().unwrap().mem.as_ref().unwrap();
            let expected_len = if code[1] == 1 || child[5] == 1 { 1 } else { 32 };
            assert_eq!(mem.off, 32);
            assert_eq!(mem.data.len(), expected_len);
            assert_eq!(mem.data[0], 42);
            assert!(mem.data[1..].iter().all(|byte| *byte == 0));
        }
    }
}

#[test]
fn vmtrace_empty_return_has_no_memory_delta() {
    for child in [&[][..], &hex!("00")[..], &hex!("5f5ffd")[..], &hex!("fe")[..]] {
        // A 64-KiB output buffer must not be copied when the child writes nothing.
        let trace = trace_vm_code(&hex!("620100005f5f5f5f604361fffff100"), child);
        assert!(trace.ops[7].ex.as_ref().unwrap().mem.is_none());
    }
}

#[test]
fn vmtrace_stop_only_child_preserves_parent_and_creation_result() {
    let trace = trace_vm_code(&hex!("60015f5ff05f00"), &[]);
    assert_eq!(trace.ops.len(), 6);
    let create = &trace.ops[3];
    assert_eq!(
        create.ex.as_ref().unwrap().push,
        &[address_to_word(&Address::with_last_byte(0x42).create(0))]
    );
    assert!(create.sub.is_some());
}

#[test]
fn vmtrace_nested_sibling_calls_keep_their_own_subtraces() {
    // The first call has no descendants. The second one calls the same leaf.
    let call = hex!("5f5f5f5f5f604361fffff1");
    let mut root = call.to_vec();
    root.extend(hex!("505f5f5f5f5f604461fffff100"));
    let mut branch = hex!("5f5f5f5f5f604561fffff1").to_vec();
    branch.push(0x00);
    let mut db = InMemoryDB::default();
    for (last, code) in [
        (0x42, root),
        (0x43, hex!("60015000").to_vec()),
        (0x44, branch),
        (0x45, hex!("600260035000").to_vec()),
    ] {
        db.insert_account_info(
            &Address::with_last_byte(last),
            AccountInfo::default().with_code(crate::utils::Bytecode::new_raw(code.into())),
        );
    }
    let mut evm = Context::mainnet().with_db(db).build_mainnet_with_inspector(
        TracingInspector::new(TracingInspectorConfig::parity_vm_trace()),
    );
    evm.inspect_tx(TxEnv {
        gas_limit: 1_000_000,
        kind: TransactTo::Call(Address::with_last_byte(0x42)),
        ..Default::default()
    })
    .unwrap();
    let trace = evm.into_inspector().into_parity_builder().vm_trace();
    assert_eq!(trace.ops[7].sub.as_ref().unwrap().ops.len(), 3);
    assert_eq!(trace.ops[16].sub.as_ref().unwrap().ops.len(), 9);
    assert_eq!(trace.ops[16].sub.as_ref().unwrap().ops[7].sub.as_ref().unwrap().ops.len(), 4);
}

#[test]
fn vmtrace_precompile_does_not_steal_the_next_calls_subtrace() {
    let trace =
        trace_vm_code(&hex!("5f5f5f5f5f600461fffff1505f5f5f5f5f604361fffff100"), &hex!("60015000"));
    assert!(trace.ops[7].sub.as_ref().unwrap().ops.is_empty());
    assert_eq!(trace.ops[16].sub.as_ref().unwrap().ops.len(), 3);
    assert_eq!(trace.ops[7].ex.as_ref().unwrap().push, vec![U256::ONE]);
}

#[test]
fn vmtrace_memory_copy_and_terminal_writes() {
    for (code, offset, expected) in [
        (&hex!("63aabbccdd5f526004601c601d5e00")[..], 29, hex!("aabbccdd").to_vec()),
        (&hex!("60aa600153")[..], 1, vec![0xaa]),
    ] {
        let trace = trace_vm_code(code, &[]);
        let mem = trace
            .ops
            .iter()
            .rev()
            .find_map(|op| op.ex.as_ref().and_then(|ex| ex.mem.as_ref()))
            .unwrap();
        assert_eq!(mem.off, offset);
        assert_eq!(mem.data, expected);
    }
}

#[test]
fn vmtrace_failed_child_pushes_zero_and_parent_resumes() {
    for child in [&hex!("5f5ffd")[..], &hex!("fe")[..]] {
        let trace = trace_vm_code(&hex!("5f5f5f5f5f604361fffff15f00"), child);
        assert_eq!(trace.ops[7].ex.as_ref().unwrap().push, vec![U256::ZERO]);
        assert_eq!(
            trace.ops[7].ex.as_ref().unwrap().used - trace.ops[8].cost,
            trace.ops[8].ex.as_ref().unwrap().used
        );
    }
}

/// Returns Parity and geth call-frame errors in call order.
fn frame_errors(inspector: &TracingInspector) -> (Vec<String>, Vec<String>) {
    let parity = inspector
        .clone()
        .into_parity_builder()
        .into_transaction_traces()
        .into_iter()
        .filter_map(|trace| trace.error)
        .collect();
    let mut geth = Vec::new();
    let mut frames = vec![inspector.geth_builder().geth_call_traces(Default::default(), 0)];
    while let Some(frame) = frames.pop() {
        geth.extend(frame.error);
        frames.extend(frame.calls.into_iter().rev());
    }
    (parity, geth)
}

#[test]
fn reverted_create_reports_gas_and_revert_data() {
    let initcode = hex!("63deadbeef5f526004601cfd");
    let factory = Address::with_last_byte(0x42);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &factory,
        AccountInfo::default()
            .with_code(Bytecode::new_raw(bytes!("6b63deadbeef5f526004601cfd5f52600c60145ff000"))),
    );
    let mut evm = Context::mainnet().with_db(db).build_mainnet_with_inspector(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
    );
    for (kind, data, creator) in [
        (TransactTo::Create, initcode.into(), Address::ZERO),
        (TransactTo::Call(factory), Default::default(), factory),
    ] {
        evm.inspect_tx(TxEnv { gas_limit: 1_000_000, kind, data, ..Default::default() }).unwrap();
        let traces = evm.inspector.clone().into_parity_builder().into_transaction_traces();
        evm.inspector.fuse();
        let create = traces.last().unwrap();
        assert!(create.action.is_create());
        assert_eq!(create.error.as_deref(), Some("Reverted"));
        let json = serde_json::to_value(create).unwrap();
        assert_eq!(
            json["result"],
            serde_json::json!({ "gasUsed": "0x11", "output": "0xdeadbeef" })
        );
        assert_eq!(serde_json::from_value::<TransactionTrace>(json).unwrap(), *create);

        let to = TraceFilter { to_address: vec![creator.create(0)], ..Default::default() };
        let from = TraceFilter { from_address: vec![creator], ..Default::default() };
        assert!(!to.matcher().matches(create));
        assert!(from.matcher().matches(create));
    }

    for (initcode, expected) in [
        (&hex!("602a5f5360015ff3")[..], Some((Address::ZERO.create(0), hex!("2a")))),
        (&hex!("fe")[..], None),
    ] {
        evm.inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Create,
            data: initcode.to_vec().into(),
            ..Default::default()
        })
        .unwrap();
        let traces = evm.inspector.clone().into_parity_builder().into_transaction_traces();
        evm.inspector.fuse();
        let result = traces[0]
            .result
            .as_ref()
            .map(|result| result.as_create().map(|output| (output.address, output.code.to_vec())));
        assert_eq!(result, expected.map(|(address, code)| Some((address, code.to_vec()))));
    }
}

#[test]
fn failed_frames_use_parity_labels() {
    for (code, child, spec, labels) in [
        (
            &hex!("5f5f5f5ff5505f5f5f5ff500")[..],
            &[][..],
            SpecId::PRAGUE,
            ["Contract address collision", "contract address collision"],
        ),
        (
            &hex!("5f5f5f5f604361fffffa00")[..],
            &hex!("602a5f5500")[..],
            SpecId::PRAGUE,
            ["Mutable Call In Static Context", "write protection"],
        ),
        (
            &hex!("5f5f5f5f604361fffffa00")[..],
            &hex!("5f5f5f5f6001604461fffff1")[..],
            SpecId::PRAGUE,
            ["Mutable Call In Static Context", "write protection"],
        ),
        (
            &hex!("60015f5f3e00")[..],
            &[][..],
            SpecId::PRAGUE,
            ["Out of bounds", "return data out of bounds"],
        ),
        (&hex!("01")[..], &[][..], SpecId::PRAGUE, ["Stack underflow", "stack underflow"]),
        (&hex!("5f5f5f5e")[..], &[][..], SpecId::SHANGHAI, ["Bad instruction", "invalid opcode"]),
        (
            &hex!("646160015ff35f526005601b5ff000")[..],
            &[][..],
            SpecId::PRAGUE,
            ["Out of gas", "max code size exceeded"],
        ),
        (
            &hex!("6760ef5f5360015ff35f52600860185ff000")[..],
            &[][..],
            SpecId::PRAGUE,
            ["Invalid code", "invalid code: must not begin with 0xef"],
        ),
        (
            &hex!("61c0015f5ff000")[..],
            &[][..],
            SpecId::PRAGUE,
            ["Out of gas", "max initcode size exceeded"],
        ),
        (
            &hex!("600060006000600060003060645a03f100")[..],
            &[][..],
            SpecId::HOMESTEAD,
            ["Max call depth exceeded", "max call depth exceeded"],
        ),
    ] {
        let inspector = inspect_code(code, child, spec, TracingInspectorConfig::default_parity());
        let (parity, geth) = frame_errors(&inspector);
        assert_eq!(parity, [labels[0]], "{code:x?}");
        assert_eq!(geth, [labels[1]], "{code:x?}");
    }
}

#[test]
fn create_nonce_overflow_is_a_failed_frame() {
    for nonce in [u64::MAX, u64::MAX - 1] {
        let factory = Address::with_last_byte(0x42);
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &factory,
            AccountInfo {
                nonce,
                ..AccountInfo::default().with_code(Bytecode::new_raw(bytes!("5f5f5ff000")))
            },
        );
        let mut evm = Context::mainnet().with_db(db).build_mainnet_with_inspector(
            TracingInspector::new(TracingInspectorConfig::default_parity()),
        );
        evm.inspect_tx(TxEnv {
            gas_limit: 1_000_000,
            kind: TransactTo::Call(factory),
            ..Default::default()
        })
        .unwrap();
        let (parity, geth) = frame_errors(&evm.inspector);
        let traces = evm.inspector.clone().into_parity_builder().into_transaction_traces();
        assert!(traces[1].action.is_create());
        if nonce == u64::MAX {
            assert_eq!(parity, ["Nonce overflow"]);
            assert_eq!(geth, ["nonce uint64 overflow"]);
            assert!(traces[1].result.is_none());
            let call = evm.inspector.geth_builder().geth_call_traces(Default::default(), 0);
            assert_eq!(call.calls[0].gas_used, U256::ZERO);
        } else {
            assert!(parity.is_empty() && geth.is_empty());
            assert!(traces[1].result.as_ref().is_some_and(|result| result.as_create().is_some()));
        }
    }
}

#[test]
fn create_nonce_overflow_runs_no_frame_since_amsterdam() {
    let factory = Address::with_last_byte(0x42);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &factory,
        AccountInfo {
            nonce: u64::MAX,
            ..AccountInfo::default().with_code(Bytecode::new_raw(bytes!("5f5f5ff000")))
        },
    );
    let mut evm = Context::mainnet()
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::AMSTERDAM)
        .with_db(db)
        .build_mainnet_with_inspector(TracingInspector::new(
            TracingInspectorConfig::default_parity(),
        ));
    evm.inspect_tx(TxEnv {
        gas_limit: 1_000_000,
        kind: TransactTo::Call(factory),
        ..Default::default()
    })
    .unwrap();
    let traces = evm.inspector.into_parity_builder().into_transaction_traces();
    assert_eq!(traces.len(), 1);
}

#[test]
fn create_with_empty_initcode_runs_no_steps() {
    let factory = Address::with_last_byte(0x42);
    for (kind, depth_nodes) in [(TransactTo::Create, 1), (TransactTo::Call(factory), 2)] {
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &factory,
            AccountInfo::default().with_code(Bytecode::new_raw(bytes!("5f5f5ff000"))),
        );
        let mut evm = Context::mainnet().with_db(db).build_mainnet_with_inspector(
            TracingInspector::new(TracingInspectorConfig::default_parity()),
        );
        evm.inspect_tx(TxEnv { gas_limit: 1_000_000, kind, ..Default::default() }).unwrap();
        let nodes = evm.inspector.traces().nodes();
        assert_eq!(nodes.len(), depth_nodes);
        let create = nodes.last().unwrap();
        assert!(create.kind().is_any_create());
        assert!(create.trace.success && create.trace.steps.is_empty());
        assert_eq!(create.trace.gas_used, 0);
    }
}

#[test]
fn precompile_exclusion_uses_original_callee_with_delegation() {
    let parent = Address::repeat_byte(0x11);
    for callee in [2, 0x55] {
        for opcode in [op::CALL, op::CALLCODE, op::DELEGATECALL, op::STATICCALL] {
            let mut code = vec![op::PUSH0, op::PUSH0, op::PUSH1, 4, op::PUSH0];
            if matches!(opcode, op::CALL | op::CALLCODE) {
                code.push(op::PUSH0);
            }
            code.extend([op::PUSH1, callee, op::GAS, opcode, op::POP, op::STOP]);
            let mut db = InMemoryDB::default();
            db.insert_account_info(
                &parent,
                AccountInfo::default().with_code(Bytecode::new_raw(code.into())),
            );
            db.insert_account_info(
                &Address::with_last_byte(callee),
                AccountInfo::default().with_code(Bytecode::new_eip7702(Address::with_last_byte(2))),
            );
            let mut evm = Context::mainnet()
                .with_db(db)
                .modify_cfg_chained(|cfg| cfg.spec = SpecId::PRAGUE)
                .build_mainnet_with_inspector(TracingInspector::new(
                    TracingInspectorConfig::default_parity(),
                ));
            let result = evm
                .inspect_tx(TxEnv {
                    gas_limit: 100_000,
                    kind: TransactTo::Call(parent),
                    ..Default::default()
                })
                .unwrap();
            assert!(result.result.is_success());
            let traces = evm.into_inspector().into_parity_builder().into_transaction_traces();
            assert_eq!(traces.len(), if callee == 2 { 1 } else { 2 });
            if callee != 2 {
                let Action::Call(call) = &traces[1].action else { panic!("expected a call") };
                assert_eq!(call.to, Address::with_last_byte(callee));
            }
        }
    }
}

/// Gas of an Amsterdam account creation: 120 state bytes at 1530 gas per byte.
const NEW_ACCOUNT_STATE_GAS: u64 = 183_600;

/// The cost and used gas of the call or create step before the final `STOP`, as reported by
/// parity `vmTrace` and geth struct logs under each config. The two costs differ only for a
/// creation, whose parity cost includes the gas it forwards to the child.
///
/// The expected costs in the tests below come from running the same bytecode on go-ethereum
/// `a0cba163b1f17f6044df84502ff13036dffb5de1` (`evm 1.17.11-unstable-a0cba163`) with
/// `evm run --prestate <genesis> --trace --trace.format=json`. Its interpreter reports each
/// opcode's execution gas only (core/vm/interpreter.go): state gas is not part of the cost.
struct CallStep {
    /// Gas remaining before the step.
    gas_remaining: u64,
    /// Gas limit of the child, if one started.
    child_gas_limit: Option<u64>,
    /// Parity cost.
    cost: u64,
    /// Geth struct log cost.
    geth_cost: u64,
    /// Parity used gas, with and without step deltas.
    used: u64,
}

fn call_step(code: &[u8], child: &[u8], spec: SpecId) -> CallStep {
    call_step_funded(code, child, spec, 0, 1_000_000)
}

fn call_step_funded(
    code: &[u8],
    child: &[u8],
    spec: SpecId,
    balance: u64,
    gas_limit: u64,
) -> CallStep {
    let vm_trace = |config| {
        let inspector = inspect_funded_code(code, child, spec, config, balance, gas_limit);
        let nodes = inspector.traces().nodes();
        let step = &nodes[0].trace.steps[nodes[0].trace.steps.len() - 2];
        let step = (step.gas_remaining, nodes.get(1).map(|node| node.trace.gas_limit));
        let trace = inspector.into_parity_builder().vm_trace();
        let call = &trace.ops[trace.ops.len() - 2];
        (step, call.cost, call.ex.as_ref().unwrap().used)
    };
    let (step, cost, used) = vm_trace(TracingInspectorConfig::parity_vm_trace());
    let (_, cost_without_deltas, used_without_deltas) =
        vm_trace(TracingInspectorConfig::parity_vm_trace().set_step_deltas(false));
    assert_eq!(used_without_deltas, used);
    let geth = inspect_funded_code(
        code,
        child,
        spec,
        TracingInspectorConfig::default_geth(),
        balance,
        gas_limit,
    )
    .geth_builder()
    .geth_traces(0, false, Default::default(), Default::default());
    let log = geth.struct_logs.iter().rev().find(|log| log.gas == step.0).unwrap();
    assert_eq!(cost_without_deltas, cost);
    CallStep { gas_remaining: step.0, child_gas_limit: step.1, cost, geth_cost: log.gas_cost, used }
}

#[test]
fn call_cost_includes_forwarded_gas() {
    for (spec, cold) in [(SpecId::PRAGUE, 2_600), (SpecId::AMSTERDAM, 3_000)] {
        for (prefix, opcode) in
            [("5f5f5f5f5f", "f1"), ("5f5f5f5f5f", "f2"), ("5f5f5f5f", "f4"), ("5f5f5f5f", "fa")]
        {
            for (child, spent) in [(&hex!("00")[..], 0), (&hex!("5f5ffd")[..], 4), (&[][..], 0)] {
                let code = hex::decode(format!("{prefix}604361ffff{opcode}00")).unwrap();
                let step = call_step(&code, child, spec);
                assert_eq!(step.cost, cold + 65_535);
                assert_eq!(step.geth_cost, step.cost);
                assert_eq!(step.used, step.gas_remaining - step.cost + 65_535 - spent);
            }
        }
    }
}

#[test]
fn call_cost_excludes_stipend() {
    // A cold call forwarding 1024 gas.
    for (spec, cost) in [(SpecId::PRAGUE, 3_624), (SpecId::AMSTERDAM, 4_024)] {
        for (prefix, opcode) in
            [("5f5f5f5f5f", "f1"), ("5f5f5f5f5f", "f2"), ("5f5f5f5f", "f4"), ("5f5f5f5f", "fa")]
        {
            let code = hex::decode(format!("{prefix}6043610400{opcode}00")).unwrap();
            let step = call_step(&code, &hex!("00"), spec);
            assert_eq!(step.cost, cost);
            assert_eq!(step.geth_cost, step.cost);
            assert_eq!(step.used, step.gas_remaining - step.cost + 1_024);
        }
    }
}

#[test]
fn precompile_call_cost_includes_forwarded_gas() {
    for spec in [SpecId::PRAGUE, SpecId::AMSTERDAM] {
        let step = call_step(&hex!("5f5f5f5f5f600461fffff100"), &[], spec);
        assert_eq!(step.cost, 100 + 65_535);
        assert_eq!(step.geth_cost, step.cost);
        assert_eq!(step.used, step.gas_remaining - step.cost + 65_535 - 15);
    }
}

#[test]
fn unfunded_call_cost_includes_forwarded_gas() {
    // The child fails with out of funds and returns its gas, including the stipend. The cost
    // has the base, cold, value and, before Amsterdam, new account charges plus the forwarded
    // 1000 gas, without the stipend. Amsterdam charges the new account as state gas, which the
    // failed call gives back.
    for (spec, child, cost) in [
        (SpecId::PRAGUE, &hex!("00")[..], 2_600 + 9_000 + 1_000),
        (SpecId::PRAGUE, &[][..], 37_600),
        (SpecId::AMSTERDAM, &hex!("00")[..], 3_000 + 11_300 + 1_000),
        (SpecId::AMSTERDAM, &[][..], 3_000 + 11_300 + 1_000),
    ] {
        let step = call_step(&hex!("5f5f5f5f600160436103e8f100"), child, spec);
        assert_eq!(step.child_gas_limit, Some(1_000 + 2_300));
        assert_eq!(step.cost, cost);
        assert_eq!(step.geth_cost, step.cost);
        assert_eq!(step.used, step.gas_remaining - cost + 3_300);
    }
}

#[test]
fn create_cost_includes_forwarded_gas_in_parity_only() {
    for (spec, cost, state_gas) in
        [(SpecId::PRAGUE, 32_000, 0), (SpecId::AMSTERDAM, 12_000, NEW_ACCOUNT_STATE_GAS)]
    {
        for code in [&hex!("5f5f5ff000")[..], &hex!("5f5f5f5ff500")[..]] {
            let step = call_step(code, &[], spec);
            let available = step.gas_remaining - cost - state_gas;
            let forwarded = available - available / 64;
            assert_eq!(step.geth_cost, cost);
            assert_eq!(step.cost, cost + forwarded);
            assert_eq!(step.child_gas_limit, Some(forwarded));
            assert_eq!(step.used, available);
        }
    }
}

#[test]
fn create_cost_counts_all_gas_charged_before_the_child_split() {
    // Amsterdam charges the account creation state gas, which spills into regular gas when the
    // reservoir is empty. It is not part of the cost but the child gets 63/64 of what is left
    // after it.
    for (spec, state_gas) in [(SpecId::PRAGUE, 0), (SpecId::AMSTERDAM, NEW_ACCOUNT_STATE_GAS)] {
        for code in [&hex!("5f5f5ff000")[..], &hex!("5f5f5f5ff500")[..]] {
            let step = call_step(code, &[], spec);
            let remaining = step.gas_remaining - step.geth_cost - state_gas;
            assert_eq!(step.child_gas_limit, Some(remaining - remaining / 64));
        }
    }
}

#[test]
fn create_cost_counts_initcode_memory_and_hash_words() {
    // The initcode `5f5f5f5f00` spends 8 gas.
    for (spec, base, state_gas) in
        [(SpecId::PRAGUE, 32_000, 0), (SpecId::AMSTERDAM, 12_000, NEW_ACCOUNT_STATE_GAS)]
    {
        for (code, cost) in [
            (&hex!("645f5f5f5f005f526005601b5ff000")[..], base + 2),
            (&hex!("645f5f5f5f005f526005601b5f5ff500")[..], base + 8),
            (&hex!("6001600052600160ff5ff000")[..], base + 23),
        ] {
            let step = call_step(code, &[], spec);
            assert_eq!(step.geth_cost, cost);
            assert_eq!(step.cost, cost + step.child_gas_limit.unwrap());
        }
        let step = call_step(&hex!("645f5f5f5f005f526005601b5ff000"), &[], spec);
        assert_eq!(step.used, step.gas_remaining - step.geth_cost - state_gas - 8);
    }
}

#[test]
fn unfunded_create_cost_includes_forwarded_gas_in_parity_only() {
    // Before Amsterdam the creation splits off its child's gas, fails the balance precheck and
    // gets the gas back at once. EIP-8037 checks the balance before the split, so the creation
    // forwards nothing.
    let code = hex!("5f5f6001f000");
    assert!(trace_vm_code(&code, &[]).ops[3].sub.is_none());
    for (spec, cost) in [(SpecId::PRAGUE, 32_000), (SpecId::AMSTERDAM, 12_000)] {
        let step = call_step(&code, &[], spec);
        let forwarded = (spec < SpecId::AMSTERDAM).then(|| {
            let available = step.gas_remaining - cost;
            available - available / 64
        });
        assert_eq!(step.child_gas_limit, forwarded);
        assert_eq!(step.geth_cost, cost);
        assert_eq!(step.cost, cost + forwarded.unwrap_or_default());
        assert_eq!(step.used, step.gas_remaining - cost);
    }
}

#[test]
fn create_step_is_not_paired_with_a_later_call_child() {
    // An Amsterdam CREATE that fails its balance precheck has no child. With the later CALL step
    // left out by a step limit or an opcode filter, the child of the CALL follows the CREATE step.
    let code = hex!("5f5f6001f0505f5f5f5f5f604361fffff100");
    for config in [
        TracingInspectorConfig {
            step_limit: core::num::NonZeroU64::new(4),
            ..TracingInspectorConfig::parity_vm_trace()
        },
        TracingInspectorConfig {
            record_opcodes_filter: Some([OpCode::CREATE.get()].into_iter().collect()),
            ..TracingInspectorConfig::parity_vm_trace()
        },
    ] {
        let trace = inspect_code(&code, &hex!("00"), SpecId::AMSTERDAM, config)
            .into_parity_builder()
            .vm_trace();
        let create = trace.ops.iter().find(|op| op.op.as_deref() == Some("CREATE")).unwrap();
        assert_eq!(create.cost, 12_000);
        assert!(create.sub.is_none());
    }
}

#[test]
fn create_step_without_a_child_leaves_precompile_subtraces_to_calls() {
    // An Amsterdam CREATE that fails its balance precheck has no child, and the later CALL to the
    // identity precompile has its subtrace recorded apart from the frame's children.
    let trace = inspect_code(
        &hex!("5f5f6001f0505f5f5f5f5f600461fffff100"),
        &[],
        SpecId::AMSTERDAM,
        TracingInspectorConfig::parity_vm_trace(),
    )
    .into_parity_builder()
    .vm_trace();
    let sub =
        |name| trace.ops.iter().find(|op| op.op.as_deref() == Some(name)).unwrap().sub.is_some();
    assert!(!sub("CREATE"));
    assert!(sub("CALL"));
}

#[test]
fn create_step_whose_child_is_missing_has_no_subtrace() {
    // A deserialized arena can order a call its node does not list as a child.
    let mut nodes = inspect_code(
        &hex!("5f5f5ff000"),
        &[],
        SpecId::PRAGUE,
        TracingInspectorConfig::parity_vm_trace(),
    )
    .into_traces()
    .into_nodes();
    nodes[0].children.clear();
    let trace = ParityTraceBuilder::new(nodes, PrecompileExclusion::ZeroValue).vm_trace();
    let create = trace.ops.iter().find(|op| op.op.as_deref() == Some("CREATE")).unwrap();
    assert_eq!(create.cost, 32_000);
    assert!(create.sub.is_none());
}

#[test]
fn create_step_pairs_with_its_child_across_a_log() {
    // A host can record a log between a CREATE step and the child it starts.
    let mut nodes = inspect_code(
        &hex!("5f5f5ff000"),
        &[],
        SpecId::PRAGUE,
        TracingInspectorConfig::parity_vm_trace(),
    )
    .into_traces()
    .into_nodes();
    let child_gas = nodes[1].trace.gas_limit;
    let call =
        nodes[0].ordering.iter().position(|m| matches!(m, TraceMemberOrder::Call(0))).unwrap();
    nodes[0].ordering.insert(call, TraceMemberOrder::Log(0));
    let trace = ParityTraceBuilder::new(nodes, PrecompileExclusion::ZeroValue).vm_trace();
    let create = trace.ops.iter().find(|op| op.op.as_deref() == Some("CREATE")).unwrap();
    assert_eq!(create.cost, 32_000 + child_gas);
    assert!(create.sub.is_some());
}

#[test]
fn call_like_step_is_not_paired_with_the_child_of_a_left_out_step() {
    // The first step makes no child: an Amsterdam CREATE that fails its balance precheck, or a
    // CALL to an excluded precompile. A step limit or an opcode filter leaves out the next call or
    // create step, whose child then follows the first step.
    let configs = |step_limit, op: OpCode| {
        [
            TracingInspectorConfig {
                step_limit: core::num::NonZeroU64::new(step_limit),
                ..TracingInspectorConfig::parity_vm_trace()
            },
            TracingInspectorConfig {
                record_opcodes_filter: Some([op.get()].into_iter().collect()),
                ..TracingInspectorConfig::parity_vm_trace()
            },
        ]
    };
    let first = |code: &[u8], config, name| {
        let trace = inspect_code(code, &hex!("00"), SpecId::AMSTERDAM, config)
            .into_parity_builder()
            .vm_trace();
        trace.ops.into_iter().find(|op| op.op.as_deref() == Some(name)).unwrap()
    };

    for config in configs(4, OpCode::CREATE) {
        let create = first(&hex!("5f5f6001f0505f5f5f5ff500"), config, "CREATE");
        assert_eq!(create.cost, 12_000);
        assert_eq!(create.sub, None);
    }
    for config in configs(8, OpCode::CALL) {
        let call = first(&hex!("5f5f5f5f5f600461fffff1505f5f5f5f604361fffffa00"), config, "CALL");
        assert_eq!(call.sub, Some(VmTrace::default()));
    }
}

#[test]
fn call_step_is_not_paired_with_the_precompile_call_of_a_left_out_step() {
    // The filter leaves out a STATICCALL to an excluded precompile. The recorded CALL after it,
    // whose value transfer fails its balance precheck, has no child and gets none of its own.
    let config = TracingInspectorConfig {
        record_opcodes_filter: Some([op::CALL].into_iter().collect()),
        ..TracingInspectorConfig::parity_vm_trace()
    };
    let code = hex!("5f5f5f5f600461fffffa505f5f5f5f6001600461fffff100");
    let trace = inspect_code(&code, &[], SpecId::AMSTERDAM, config)
        .into_flat_call_builder(&FlatCallConfig::default())
        .vm_trace();
    let call = trace.ops.into_iter().find(|op| op.op.as_deref() == Some("CALL")).unwrap();
    assert_eq!(call.sub, None);
}

#[test]
fn call_like_step_used_gas_is_the_gas_after_the_child_returns() {
    // `ex.used` of a call or create step is the parent's gas once the child returned, which the
    // next step reports as its remaining gas, whatever the config records.
    let codes = [&hex!("5f5f5f5f5f604361fffff100")[..], &hex!("5f5f5ff000"), &hex!("5f5f5f5ff500")];
    for spec in [SpecId::PRAGUE, SpecId::AMSTERDAM] {
        for code in codes {
            for child in [&hex!("00")[..], &hex!("5f5ffd"), &[]] {
                for config in [
                    TracingInspectorConfig::default_geth(),
                    TracingInspectorConfig::parity_vm_trace(),
                    TracingInspectorConfig::parity_vm_trace().set_step_deltas(false),
                    TracingInspectorConfig::all(),
                ] {
                    let inspector = inspect_code(code, child, spec, config);
                    let after =
                        inspector.traces().nodes()[0].trace.steps.last().unwrap().gas_remaining;
                    let trace = inspector.into_parity_builder().vm_trace();
                    let used = trace.ops[trace.ops.len() - 2].ex.as_ref().unwrap().used;
                    assert_eq!(used, after, "{code:x?} {child:x?} {spec:?}");
                }
            }
        }
    }
}

#[test]
fn nested_call_step_used_gas_is_the_gas_after_the_child_returns() {
    let code = hex!("5f5f5f5f5f604361fffff100");
    let child = hex!("5f5f5f5f5f600461fffff100");
    for config in [
        TracingInspectorConfig::default_geth(),
        TracingInspectorConfig::parity_vm_trace().set_step_deltas(false),
    ] {
        let inspector = inspect_code(&code, &child, SpecId::AMSTERDAM, config);
        let nodes = inspector.traces().nodes();
        let after =
            [&nodes[0], &nodes[1]].map(|node| node.trace.steps.last().unwrap().gas_remaining);
        let trace = inspector.into_parity_builder().vm_trace();
        let outer = &trace.ops[trace.ops.len() - 2];
        let inner = &outer.sub.as_ref().unwrap().ops;
        let inner = &inner[inner.len() - 2];
        assert_eq!(outer.ex.as_ref().unwrap().used, after[0]);
        assert_eq!(inner.ex.as_ref().unwrap().used, after[1]);
    }
}

#[test]
fn nested_calls_keep_each_forwarded_cost() {
    let trace = trace_vm_code(&hex!("5f5f5f5f5f604361fffff100"), &hex!("5f5f5f5f5f60046103e8f100"));
    let outer = &trace.ops[7];
    let child = outer.sub.as_ref().unwrap();
    let inner = &child.ops[7];
    assert_eq!(outer.cost, 2_600 + 65_535);
    assert_eq!(inner.cost, 100 + 1_000);
    assert_eq!(
        outer.ex.as_ref().unwrap().used,
        trace.ops[6].ex.as_ref().unwrap().used - 2_600 - 16 - 100 - 15
    );
    assert_eq!(inner.ex.as_ref().unwrap().used, child.ops[6].ex.as_ref().unwrap().used - 100 - 15);
}

#[test]
fn parity_traces_leave_out_zero_value_precompile_calls() {
    let contract = Address::with_last_byte(0x42);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &contract,
        AccountInfo::default().with_balance(U256::from(1)).with_code(Bytecode::new_raw(
            // CALL 0x04 with no value, CALL 0x04 with value 1, CALL 0x99 with no value.
            hex!("5f5f5f5f5f60045af1505f5f5f5f600160045af1505f5f5f5f5f60995af15000").into(),
        )),
    );
    let mut evm = Context::mainnet().with_db(db).build_mainnet_with_inspector(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
    );
    evm.inspect_tx(TxEnv {
        gas_limit: 1_000_000,
        kind: TransactTo::Call(contract),
        ..Default::default()
    })
    .unwrap();

    let traces = evm.inspector.clone().into_parity_builder().into_transaction_traces();
    let calls: Vec<_> = traces
        .iter()
        .map(|trace| {
            let Action::Call(call) = &trace.action else { panic!("expected a call") };
            (call.to, call.value, trace.trace_address.clone())
        })
        .collect();
    assert_eq!(
        calls,
        [
            (contract, U256::ZERO, vec![]),
            (Address::with_last_byte(4), U256::from(1), vec![0]),
            (Address::with_last_byte(0x99), U256::ZERO, vec![1]),
        ]
    );
    assert_eq!(traces[0].subtraces, 2);
}

#[path = "parity/vm_bytecode.rs"]
mod vm_bytecode;

#[path = "parity/state_diff_7702.rs"]
mod state_diff_7702;

#[path = "parity/state_diff_birth.rs"]
mod state_diff_birth;

#[path = "parity/state_diff_selfdestruct.rs"]
mod state_diff_selfdestruct;

#[path = "parity/oog_cost.rs"]
mod oog_cost;

#[path = "parity/state_gas_cost.rs"]
mod state_gas_cost;
