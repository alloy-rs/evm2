//! SELFDESTRUCT frame values and nested execution refunds.

use super::*;

fn trace_tx(code: &str, db: InMemoryDB, tx: TxEnv) -> serde_json::Value {
    let insp = JsInspector::new(code.to_string(), serde_json::Value::Null).unwrap();
    let mut evm = Context::mainnet()
        .modify_cfg_chained(|cfg| cfg.spec = SpecId::CANCUN)
        .with_db(db)
        .build_mainnet_with_inspector(insp);
    let res = evm.inspect_tx(tx).unwrap();
    let (ctx, inspector) = evm.ctx_inspector();
    js_result(inspector, &res, ctx)
}

fn funded_db() -> InMemoryDB {
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &Address::ZERO,
        AccountInfo { balance: U256::from(1e18), ..Default::default() },
    );
    db
}

#[test]
fn frame_input_is_available_to_each_observing_hook() {
    let outer = Address::with_last_byte(0x42);
    let child = Address::with_last_byte(0x43);
    let mut db = funded_db();
    // CALL with the byte at offset zero (0xab), then CREATE with the byte at offset one (STOP).
    for (addr, code) in
        [(outer, bytes!("60ab5f535f5f60015f5f60435af150600160015ff05000")), (child, bytes!("00"))]
    {
        db.insert_account_info(
            &addr,
            AccountInfo { code: Some(Bytecode::new_legacy(code)), ..Default::default() },
        );
    }
    let tx = TxEnv {
        gas_limit: 1_000_000,
        kind: TransactTo::Call(outer),
        data: bytes!("cafe"),
        ..Default::default()
    };
    for (hooks, seen) in [
        ("", json!([])),
        ("enter(f){this.seen.push(toHex(f.getInput()))},exit(){},", json!(["0xab", "0x00"])),
        (
            // The step of a CALL or CREATE sees the caller's input, not the child's. Initcode runs
            // without input, only `enter` reports it.
            "step(l){if([0x00,0xf0,0xf1].includes(l.op.toNumber()))this.seen.push(toHex(l.contract.getInput()))},",
            json!(["0xcafe", "0xab", "0xcafe", "0x", "0xcafe"]),
        ),
    ] {
        let tracer = format!(
            "{{seen:[],{hooks}fault(){{}},result(ctx){{return [toHex(ctx.input),this.seen]}}}}"
        );
        assert_eq!(trace_tx(&tracer, db.clone(), tx.clone()), json!(["0xcafe", seen]));
    }
}

#[test]
fn test_selfdestruct_frame_describes_the_destruction() {
    let contract = Address::repeat_byte(0xaa);
    let beneficiary = Address::repeat_byte(0xcc);
    let mut db = funded_db();
    // PUSH20 <beneficiary>, SELFDESTRUCT
    let mut code = vec![0x73];
    code.extend_from_slice(beneficiary.as_slice());
    code.push(0xff);
    db.insert_account_info(
        &contract,
        AccountInfo {
            balance: U256::from(5),
            code: Some(Bytecode::new_legacy(code.into())),
            ..Default::default()
        },
    );

    let tracer = r#"{f:[],step:function(){},fault:function(){},enter:function(fr){this.f.push([fr.getType(),toHex(fr.getFrom()),toHex(fr.getTo()),fr.getValue().toString(),fr.getGas(),toHex(fr.getInput())])},exit:function(){},result:function(){return this.f}}"#;
    let res = trace_tx(
        tracer,
        db,
        TxEnv { gas_limit: 1_000_000, kind: TransactTo::Call(contract), ..Default::default() },
    );
    assert_eq!(
        res,
        json!([[
            "SELFDESTRUCT",
            format!("{contract:#x}"),
            format!("{beneficiary:#x}"),
            "5",
            0,
            "0x"
        ]])
    );
}

// Slot 0 starts at 1 in every account so SSTORE-to-zero earns a refund.
fn refund_steps(accounts: &[(Address, Vec<u8>)], outer: Address) -> serde_json::Value {
    let mut db = funded_db();
    for (addr, code) in accounts {
        db.insert_account_info(
            addr,
            AccountInfo {
                code: Some(Bytecode::new_legacy(code.clone().into())),
                ..Default::default()
            },
        );
        db.insert_account_storage(addr, &U256::ZERO, &U256::ONE);
    }
    let code = r#"{r:[],step:function(log){if(['SSTORE','CALL','DELEGATECALL','CREATE','STOP'].includes(log.op.toString()))this.r.push([log.getDepth(),log.op.toString(),log.getRefund()])},fault:function(){},result:function(){return this.r}}"#;
    trace_tx(
        code,
        db,
        TxEnv { gas_limit: 1_000_000, kind: TransactTo::Call(outer), ..Default::default() },
    )
}

/// `SSTORE slot0 = 0`, then `op` (CALL or DELEGATECALL) to `target`, then `STOP`.
fn clear_then_call(op: u8, target: Address) -> Vec<u8> {
    let mut code = hex!("6000600055").to_vec();
    code.extend_from_slice(&hex!("6000600060006000"));
    if op == 0xf1 {
        code.extend_from_slice(&hex!("6000")); // value
    }
    code.push(0x73);
    code.extend_from_slice(target.as_slice());
    code.extend_from_slice(&hex!("61ffff"));
    code.push(op);
    code.push(0x00);
    code
}

#[test]
fn refund_includes_ancestors_and_negative_child_counters() {
    let (outer, inner, restorer) =
        (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb), Address::repeat_byte(0xcc));
    // Each caller clears slot 0; the delegate restores it, earning a negative local refund.
    let steps = refund_steps(
        &[
            (outer, clear_then_call(0xf1, inner)),
            (inner, clear_then_call(0xf4, restorer)),
            (restorer, hex!("600160005500").to_vec()),
        ],
        outer,
    );
    assert_eq!(
        steps,
        json!([
            [1, "SSTORE", 4800],
            [1, "CALL", 4800],
            [2, "SSTORE", 9600],
            [2, "DELEGATECALL", 9600],
            [3, "SSTORE", 7600],
            [3, "STOP", 7600],
            [2, "STOP", 7600],
            [1, "STOP", 7600]
        ])
    );
}

#[test]
fn test_get_refund_drops_a_reverted_frame() {
    let (outer, inner) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb));
    let steps = refund_steps(
        &[(outer, clear_then_call(0xf1, inner)), (inner, hex!("600060005560006000fd").to_vec())],
        outer,
    );
    assert_eq!(
        steps,
        json!([[1, "SSTORE", 4800], [1, "CALL", 4800], [2, "SSTORE", 9600], [1, "STOP", 4800]])
    );
}

#[test]
fn test_get_refund_at_create_excludes_the_unfinished_child() {
    let outer = Address::repeat_byte(0xaa);
    // SSTORE slot0 = 0 earns 4800, then CREATE initcode that sets and resets its own slot 1.
    let steps = refund_steps(
        &[(outer, hex!("60006000556a6001600155600060015500600052600b60156000f000").to_vec())],
        outer,
    );
    assert_eq!(
        steps,
        json!([
            [1, "SSTORE", 4800],
            [1, "CREATE", 4800],
            [2, "SSTORE", 4800],
            [2, "SSTORE", 24700],
            [2, "STOP", 24700],
            [1, "STOP", 24700]
        ])
    );
}

#[test]
fn js_storage_observes_pre_op_then_committed_state_after_a_reverted_delegatecall() {
    let outer = Address::with_last_byte(0x42);
    let child = Address::with_last_byte(0x43);
    let mut db = funded_db();
    // Set outer slot 0 to 42, then delegate to code that writes 7 and reverts.
    for (addr, code) in
        [(outer, bytes!("602a5f555f5f5f5f60435af45000")), (child, bytes!("60075f555f5ffd"))]
    {
        db.insert_account_info(
            &addr,
            AccountInfo { code: Some(Bytecode::new_legacy(code)), ..Default::default() },
        );
    }
    db.insert_account_storage(&outer, &U256::ZERO, &U256::ONE);
    let tracer = r#"{
        seen: [], read(db, addr) { return toHex(db.getState(addr, toWord('0x00'))).slice(-2) },
        step(l, db) {
            if (['SSTORE', 'REVERT', 'STOP'].includes(l.op.toString()))
                this.seen.push([l.op.toString(), this.read(db, l.contract.getAddress())])
        },
        fault() {}, result(ctx, db) { return [this.seen, this.read(db, ctx.to)] }
    }"#;
    let tx = TxEnv { gas_limit: 1_000_000, kind: TransactTo::Call(outer), ..Default::default() };
    assert_eq!(
        trace_tx(tracer, db, tx),
        json!([[["SSTORE", "01"], ["SSTORE", "2a"], ["REVERT", "07"], ["STOP", "2a"]], "2a"])
    );
}

#[test]
fn js_selfdestruct_balances_and_events_follow_geth_order() {
    let source = Address::with_last_byte(0x42);
    let mut db = funded_db();
    db.insert_account_info(
        &source,
        AccountInfo {
            balance: U256::from(5),
            code: Some(Bytecode::new_legacy(bytes!("6043ff"))),
            ..Default::default()
        },
    );
    let tracer = r#"{
        events: [], balances(db, src) {
            return [db.getBalance(src).toString(), db.getBalance(toAddress('43')).toString()]
        },
        step(l, db) {
            if (l.op.toNumber() === 255) this.events.push(this.balances(db, l.contract.getAddress()))
        },
        enter(f) { this.events.push(f.getType()) }, exit() { this.events.push('exit') }, fault() {},
        result(ctx, db) { return [this.events, this.balances(db, ctx.to)] }
    }"#;
    let tx = TxEnv { gas_limit: 1_000_000, kind: TransactTo::Call(source), ..Default::default() };
    assert_eq!(trace_tx(tracer, db, tx), json!([[["5", "0"], "SELFDESTRUCT", "exit"], ["0", "5"]]));
}

#[test]
fn js_db_queries_leave_access_warmth_unchanged() {
    let contract = Address::with_last_byte(0x42);
    let mut db = funded_db();
    // SLOAD of slot 5 and BALANCE of 0x44, each queried by an earlier step.
    db.insert_account_info(
        &contract,
        AccountInfo {
            code: Some(Bytecode::new_legacy(bytes!("6005545060443150"))),
            ..Default::default()
        },
    );
    let tracer = r#"{
        costs: [],
        step(l, db) {
            db.getState(l.contract.getAddress(), toWord('0x05')); db.getBalance(toAddress('44'));
            if (['SLOAD', 'BALANCE'].includes(l.op.toString())) this.costs.push(l.getCost())
        },
        fault() {}, result() { return this.costs }
    }"#;
    let tx = TxEnv { gas_limit: 1_000_000, kind: TransactTo::Call(contract), ..Default::default() };
    assert_eq!(trace_tx(tracer, db, tx), json!([2100, 2600]));
}

#[test]
fn legacy_terminal_parent_step_matches_geth() {
    use evm2::interpreter::opcode::op::{REVERT, SELFDESTRUCT, STOP};

    // Captured from Geth 849a9dfa with debug_traceCall and callTracerLegacy.
    // The parent calls a child containing STOP, then immediately executes the final opcode.
    let parent = Address::with_last_byte(0x42);
    let child = Address::with_last_byte(0x44);
    for terminal in [SELFDESTRUCT, REVERT, STOP] {
        let mut code = bytes!("5f5f5f5f5f5f60445af1").to_vec();
        code.push(terminal);
        let mut db = funded_db();
        db.insert_account_info(
            &parent,
            AccountInfo::default().with_code(Bytecode::new_legacy(code.into())),
        );
        db.insert_account_info(
            &child,
            AccountInfo::default().with_code(Bytecode::new_legacy(bytes!("00"))),
        );
        let tx =
            TxEnv { gas_limit: 1_000_000, kind: TransactTo::Call(parent), ..Default::default() };
        let result = trace_tx("callTracerLegacy", db, tx);
        if terminal == STOP {
            let calls = result["calls"].as_array().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0]["type"], "CALL");
            assert_eq!(calls[0]["to"], json!(child));
        } else {
            assert!(result.get("calls").is_none());
        }
        if terminal == REVERT {
            assert_eq!(result["error"], "execution reverted");
        } else {
            assert!(result.get("error").is_none());
        }
    }
}
