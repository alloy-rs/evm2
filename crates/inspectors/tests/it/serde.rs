//! Serialized form of the trace types.

use evm2_inspectors::tracing::types::{CallLog, CallLogKind, CallTrace, CallTraceStep};

const FULL_STEP: &str = r#"{"pc":7,"op":96,"op_naming":"Table","stack":["0x1"],"push_stack":["0x2"],"memory":"0x00ff","returndata":"0xabcd","gas_remaining":100,"gas_refund_counter":5,"storage_change":{"key":"0x1","value":"0x2","had_value":"0x3","reason":"SSTORE"},"gas_cost":3,"state_gas_cost":-4,"gas_cost_with_forwarded":6,"state_gas_reservoir":9,"status":"Revert","immediate_bytes":"0x80","decoded":{"InternalCall":[{"func_name":"f","args":["a"],"return_data":null},3]}}"#;
const EMPTY_STEP: &str = r#"{"pc":0,"op":0,"op_naming":"Table","stack":null,"push_stack":null,"memory":null,"returndata":"0x","gas_remaining":0,"gas_refund_counter":0,"storage_change":null,"gas_cost":0,"state_gas_cost":null,"gas_cost_with_forwarded":null,"state_gas_reservoir":null,"status":null,"immediate_bytes":null,"decoded":null}"#;
const NO_SELFDESTRUCT: &str = r#""selfdestruct_address":null,"selfdestruct_refund_target":null,"selfdestruct_transferred_value":null"#;
const SELFDESTRUCT: &str = r#""selfdestruct_address":"0x3333333333333333333333333333333333333333","selfdestruct_refund_target":"0x4444444444444444444444444444444444444444","selfdestruct_transferred_value":"0x9""#;
// A selfdestruct frame of a remote trace can lack the refund target and the value.
const PARTIAL_SELFDESTRUCT: &str = r#""selfdestruct_address":"0x3333333333333333333333333333333333333333","selfdestruct_refund_target":null,"selfdestruct_transferred_value":null"#;

fn trace_json(selfdestruct: &str) -> String {
    format!(
        r#"{{"depth":3,"success":true,"caller":"0x1111111111111111111111111111111111111111","address":"0x2222222222222222222222222222222222222222","maybe_precompile":false,{selfdestruct},"kind":"DELEGATECALL","value":"0x5","data":"0x01","output":"0x02","bytecode":"0x6000","gas_used":1,"gas_limit":2,"state_gas_reservoir":null,"state_gas_used":-6,"state_gas_spilled":7,"gas_refund_counter":3,"status":"SelfDestruct","steps":[{FULL_STEP},{EMPTY_STEP}],"step_deltas":[{{"step":0,"memory":null,"store":null,"gas_remaining_after":8,"state_gas_reservoir_after":10}}],"decoded":{{"label":"l","return_data":null,"call_data":null}}}}"#
    )
}

/// The boxed step and selfdestruct data serialize as fields of the step and of the call trace.
#[test]
fn call_trace_serializes_as_flat_structs() {
    let create_step =
        EMPTY_STEP.replace(r#""gas_cost_with_forwarded":null"#, r#""gas_cost_with_forwarded":6"#);
    for step in [FULL_STEP, EMPTY_STEP, &create_step] {
        let value = serde_json::from_str::<CallTraceStep>(step).unwrap();
        assert_eq!(value.extra.is_some(), step != EMPTY_STEP);
        assert_eq!(serde_json::to_string(&value).unwrap(), step);
    }

    for selfdestruct in [NO_SELFDESTRUCT, SELFDESTRUCT, PARTIAL_SELFDESTRUCT] {
        let json = trace_json(selfdestruct);
        let value = serde_json::from_str::<CallTrace>(&json).unwrap();
        assert_eq!(value.selfdestruct.is_some(), selfdestruct != NO_SELFDESTRUCT);
        assert_eq!(serde_json::to_string(&value).unwrap(), json);
    }
}

#[test]
fn call_trace_preserves_entry_reservoir() {
    for reservoir in [None, Some(0), Some(97_920)] {
        let mut trace: CallTrace = serde_json::from_str(&trace_json(NO_SELFDESTRUCT)).unwrap();
        trace.state_gas_reservoir = reservoir;
        let json = serde_json::to_value(&trace).unwrap();
        assert_eq!(json["state_gas_reservoir"], serde_json::json!(reservoir));
        assert_eq!(serde_json::from_value::<CallTrace>(json).unwrap(), trace);
        let bytes = rmp_serde::to_vec_named(&trace).unwrap();
        assert_eq!(rmp_serde::from_slice::<CallTrace>(&bytes).unwrap(), trace);
    }
}

#[test]
fn legacy_call_log_keeps_its_serialized_shape() {
    let log = CallLog::default();
    let value = serde_json::to_value(&log).unwrap();
    assert!(value.get("kind").is_none());
    assert_eq!(serde_json::from_value::<CallLog>(value).unwrap(), log);
    let legacy = (&log.address, &log.raw_log, &log.decoded, log.position, log.index);
    let bytes = rmp_serde::to_vec(&legacy).unwrap();
    assert_eq!(rmp_serde::to_vec(&log).unwrap(), bytes);
    assert_eq!(rmp_serde::from_slice::<CallLog>(&bytes).unwrap(), log);

    for kind in [CallLogKind::Transaction, CallLogKind::Reverted] {
        let log = CallLog { kind, ..Default::default() };
        assert_eq!(
            rmp_serde::from_slice::<CallLog>(&rmp_serde::to_vec(&log).unwrap()).unwrap(),
            log
        );
    }
}

/// An opcode that no fork defines keeps its byte when a step is deserialized.
#[test]
fn undefined_opcode_survives_a_round_trip() {
    let step =
        EMPTY_STEP.replace(r#""op":0,"op_naming":"Table""#, r#""op":12,"op_naming":"Undefined""#);
    let value = serde_json::from_str::<CallTraceStep>(&step).unwrap();
    assert_eq!(value.op.get(), 12);
    assert_eq!(serde_json::to_string(&value).unwrap(), step);
}
