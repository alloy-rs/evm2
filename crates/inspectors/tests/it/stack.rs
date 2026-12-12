//! Stack snapshot tests

use crate::utils::{Context, SpecId, inspect_deploy_contract};
use alloy_primitives::{Address, U256, bytes};
use evm2::{evm::InMemoryDB, interpreter::InstrStop};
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
fn failed_step_records_no_pushes() {
    // `PUSH1 0x42; ADD`: ADD underflows with one word on the stack and pushes nothing, so the 0x42
    // that PUSH1 left below it is not ADD's output.
    for snapshot_type in [StackSnapshotType::Pushes, StackSnapshotType::All] {
        let mut insp = TracingInspector::new(
            TracingInspectorConfig::none().steps().set_stack_snapshots(snapshot_type),
        );
        let mut evm = Context::mainnet()
            .with_db(InMemoryDB::default())
            .build_mainnet()
            .with_inspector(&mut insp);

        let res =
            inspect_deploy_contract(&mut evm, bytes!("604201"), Address::ZERO, SpecId::CANCUN);
        assert!(!res.result.is_success(), "{snapshot_type:?}");

        let nodes = insp.traces().nodes();
        assert_eq!(nodes.len(), 1, "{snapshot_type:?}");
        let pushes: Vec<_> = nodes[0]
            .trace
            .steps
            .iter()
            .map(|step| (step.status, step.push_stack.clone()))
            .collect();
        assert_eq!(
            pushes,
            vec![
                (None, Some(Box::from([U256::from(0x42)]))),
                (Some(InstrStop::StackUnderflow), Some(Box::default())),
            ],
            "{snapshot_type:?}"
        );
    }
}
