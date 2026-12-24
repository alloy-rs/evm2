//! Stack snapshot tests

use crate::utils::{Context, SpecId, inspect_deploy_contract};
use alloy_primitives::{Address, U256, bytes};
use evm2::evm::InMemoryDB;
use evm2_inspectors::tracing::{StackSnapshotType, TracingInspector, TracingInspectorConfig};

/// Runs `PUSH1 1; PUSH1 2; PUSH1 3; STOP` as create init code and returns the recorded stack
/// snapshot of each step.
fn stack_snapshots(snapshot_type: StackSnapshotType) -> Vec<Option<Box<[U256]>>> {
    let mut insp = TracingInspector::new(
        TracingInspectorConfig::none().steps().set_stack_snapshots(snapshot_type),
    );

    let mut evm =
        Context::mainnet().with_db(InMemoryDB::default()).build_mainnet().with_inspector(&mut insp);

    let res =
        inspect_deploy_contract(&mut evm, bytes!("60016002600300"), Address::ZERO, SpecId::CANCUN);
    assert!(res.result.is_success());

    let nodes = insp.traces().nodes();
    assert_eq!(nodes.len(), 1);

    nodes[0].trace.steps.iter().map(|step| step.stack.clone()).collect()
}

#[test]
fn test_top_stack_snapshots() {
    let snapshots = stack_snapshots(StackSnapshotType::Top);

    assert_eq!(
        snapshots,
        vec![
            // The stack is recorded before each step executes.
            Some(Box::default()),
            Some(Box::from([U256::ONE])),
            Some(Box::from([U256::from(2)])),
            Some(Box::from([U256::from(3)])),
        ]
    );
}

#[test]
fn test_top_stack_snapshots_match_the_top_of_full_snapshots() {
    let full = stack_snapshots(StackSnapshotType::Full);
    let top = stack_snapshots(StackSnapshotType::Top);

    assert_eq!(full.len(), top.len());
    for (full, top) in full.iter().zip(top) {
        let full_top: &[U256] =
            full.as_ref().unwrap().last().map(core::slice::from_ref).unwrap_or_default();
        assert_eq!(top.as_deref(), Some(full_top));
    }
}

#[test]
fn test_failed_push_records_no_push_stack() {
    let mut insp = TracingInspector::new(
        TracingInspectorConfig::none().steps().set_stack_snapshots(StackSnapshotType::Pushes),
    );
    let mut evm =
        Context::mainnet().with_db(InMemoryDB::default()).build_mainnet().with_inspector(&mut insp);

    // The 1025th `PUSH0` overflows the stack.
    let code = vec![0x5f; 1025];
    let res = inspect_deploy_contract(&mut evm, code.into(), Address::ZERO, SpecId::CANCUN);
    assert!(!res.result.is_success());

    let steps = &insp.traces().nodes()[0].trace.steps;
    assert_eq!(steps.len(), 1025);
    assert_eq!(steps[1023].push_stack.as_deref(), Some(&[U256::ZERO][..]));
    assert_eq!(steps[1024].push_stack.as_deref(), Some(&[][..]));
}
