//! Measures warm EVM execution, tracing and response serialization on legacy transaction fixtures.
//!
//! Run from the workspace root with a fixture name, tracer and iterations per batch. For example,
//! `cargo run --release -p evm2-inspectors --features serde,js-tracer --example trace_probe -- usdt
//! geth 20`. The CSV row gives fixture, tracer, median/min/max microseconds, allocation calls,
//! total requested bytes (including reallocations), and response bytes. Timings are the median of
//! seven batches. A fourth argument writes the complete JSON response. `probe` reads options from
//! TRACE_OPTIONS. For a fixture with multiple top-level cases, set `TRACE_CASE` to the full case
//! name, e.g. `TRACE_CASE=precompile/ecrecover` with the `precompile-ecrecover` fixture.
//! The fork comes from the fixture's post section; set `TRACE_SPEC` to override it.

use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::{Address, TxKind, U256};
use alloy_rpc_types_trace::geth::{GethDebugTracerType, GethDebugTracingOptions};
use evm2::{
    BaseEvmTypes, Evm, Precompiles, SpecId,
    bytecode::Bytecode,
    env::{BlockEnv, BlockEnvExt},
    ethereum::{RecoveredTxEnvelope, TxEnvelope, ethereum_tx_registry},
    evm::{AccountInfo, InMemoryDB},
};
use evm2_inspectors::tracing::{
    DebugInspector, StructLogMode, TracingInspector, TracingInspectorConfig,
};
use serde_json::Value;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::{Cell, RefCell},
    hint::black_box,
    str::FromStr,
    time::Instant,
};

thread_local! { static COUNTS: Cell<Option<(usize, usize)>> = const { Cell::new(None) }; }

thread_local! { static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }

fn take_buffer() -> Vec<u8> {
    OUTPUT.with(|buf| std::mem::take(&mut *buf.borrow_mut()))
}

fn release_output(bytes: Vec<u8>, mode: &str) {
    if mode == "raw-pooled" && bytes.capacity() <= 8 * 1024 * 1024 {
        OUTPUT.with(|buf| *buf.borrow_mut() = bytes);
    }
}

struct Meter;

fn count(n: usize) {
    let _ = COUNTS.try_with(|c| {
        if let Some((a, b)) = c.get() {
            c.set(Some((a + 1, b + n)))
        }
    });
}

unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        count(l.size());
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        count(n);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static ALLOC: Meter = Meter;

/// Parses the string `v`, panicking with `what` if it is missing or malformed.
fn parse<T: FromStr>(v: &Value, what: &str) -> T {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("fixture field {what} is missing or malformed: {v}"))
}

/// Parses a required hex quantity.
fn word(v: &Value, what: &str) -> U256 {
    parse(v, what)
}

/// Parses a hex quantity that the fixture format allows to be absent.
fn optional_word(obj: &Value, key: &str) -> U256 {
    obj.get(key).map_or(U256::ZERO, |v| word(v, key))
}

struct Case {
    spec: SpecId,
    block: BlockEnv,
    tx: RecoveredTxEnvelope,
    db: InMemoryDB,
}

impl Case {
    fn new(name: &str, case_name: Option<&str>, spec: Option<SpecId>) -> Self {
        let suite =
            serde_json::from_slice::<Value>(&std::fs::read(format!("data/{name}.json")).unwrap())
                .unwrap();
        let cases = suite.as_object().expect("fixture must contain named test cases");
        let unit = match case_name {
            Some(key) => cases.get(key).unwrap_or_else(|| panic!("no case {key:?} in {name}")),
            None if cases.len() == 1 => cases.values().next().unwrap(),
            None => panic!(
                "{name} has {} cases; select one with TRACE_CASE. Available cases: {:?}",
                cases.len(),
                cases.keys().collect::<Vec<_>>()
            ),
        };
        let t = &unit["transaction"];
        let e = &unit["env"];
        let post = unit["post"].as_object().expect("fixture must have a post section");
        let spec = spec.unwrap_or_else(|| {
            let mut forks = post.keys();
            match (forks.next(), forks.next()) {
                (Some(fork), None) => {
                    fork.parse().unwrap_or_else(|_| panic!("{name} has unknown post fork {fork:?}"))
                }
                _ => panic!("{name} has {} post forks; select one with TRACE_SPEC", post.len()),
            }
        });
        let variants = post
            .values()
            .flat_map(|forks| forks.as_array().expect("post forks must be arrays"))
            .map(|post| &post["indexes"])
            .collect::<Vec<_>>();
        assert!(
            variants.first().is_some_and(|first| variants.iter().all(|v| v == first)),
            "{name} must have one transaction variant to measure"
        );
        let index = |key: &str| {
            variants[0][key]
                .as_u64()
                .unwrap_or_else(|| panic!("fixture post index {key} is missing"))
                as usize
        };
        let mut db = InMemoryDB::default();
        for (addr, account) in unit["pre"].as_object().unwrap() {
            let addr: Address = addr.parse().unwrap();
            let code = Bytecode::from_stored(parse(&account["code"], "code"));
            let _ = code.legacy_jump_table();
            let mut info = AccountInfo::default().with_code(code);
            info.balance = word(&account["balance"], "balance");
            info.nonce = word(&account["nonce"], "account nonce").to();
            db.insert_account_info(&addr, info);
            for (key, value) in account["storage"].as_object().expect("account storage is required")
            {
                db.insert_account_storage(&addr, &key.parse().unwrap(), &word(value, "storage"));
            }
        }
        let block = BlockEnvExt {
            number: word(&e["currentNumber"], "currentNumber"),
            timestamp: word(&e["currentTimestamp"], "currentTimestamp"),
            basefee: optional_word(e, "currentBaseFee"),
            beneficiary: parse(&e["currentCoinbase"], "currentCoinbase"),
            gas_limit: word(&e["currentGasLimit"], "currentGasLimit"),
            prevrandao: optional_word(e, "currentRandom"),
            difficulty: optional_word(e, "currentDifficulty"),
            ..Default::default()
        };
        let tx = Recovered::new_unchecked(
            TxEnvelope::Legacy(TxLegacy {
                chain_id: None,
                nonce: word(&t["nonce"], "nonce").to(),
                gas_price: optional_word(t, "gasPrice").to(),
                gas_limit: word(&t["gasLimit"][index("gas")], "gasLimit").to(),
                to: match t.get("to").expect("fixture field to is required").as_str() {
                    Some("") | None => TxKind::Create,
                    Some(to) => TxKind::Call(to.parse().unwrap()),
                },
                value: word(&t["value"][index("value")], "value"),
                input: parse(&t["data"][index("data")], "data"),
            }),
            parse(&t["sender"], "sender"),
        );
        Self { spec, db, tx, block }
    }
}

fn run(
    evm: &mut Evm<'_, BaseEvmTypes>,
    case: &Case,
    mode: &str,
    opts: &GethDebugTracingOptions,
) -> Vec<u8> {
    if mode == "untraced" {
        let res = evm.transact(&case.tx).unwrap().discard();
        assert!(res.is_success());
        return Vec::new();
    }
    if mode == "parity" {
        let mut ins = TracingInspector::new(TracingInspectorConfig::default_parity());
        let res = evm.transact_with_inspector(&case.tx, &mut ins).unwrap().detach();
        assert!(res.result.is_success());
        let traces = ins
            .into_parity_builder()
            .with_transaction_gas_used(res.result.tx_gas_used())
            .into_transaction_traces();
        serde_json::to_vec(&traces).unwrap()
    } else {
        let mut ins = DebugInspector::new_with_struct_log_mode(
            opts.clone(),
            if mode == "typed-probe" { StructLogMode::Typed } else { StructLogMode::Raw },
        )
        .unwrap();
        let res = evm.transact_with_inspector(&case.tx, &mut ins).unwrap().detach();
        if mode != "probe" && mode != "typed-probe" {
            assert!(res.result.is_success());
        }
        let out = ins
            .get_trace::<BaseEvmTypes>(None, &case.tx, &case.block, &res, evm.overlay_db_mut())
            .unwrap();
        if mode == "raw-pooled" {
            let mut buf = take_buffer();
            buf.clear();
            serde_json::to_writer(&mut buf, &out).unwrap();
            return buf;
        }
        serde_json::to_vec(&out).unwrap()
    }
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    assert!((3..=4).contains(&args.len()), "usage: trace_probe FIXTURE MODE ITERATIONS [OUTPUT]");
    assert!(
        matches!(
            args[1].as_str(),
            "untraced"
                | "parity"
                | "geth"
                | "raw"
                | "raw-pooled"
                | "js-step"
                | "js-call"
                | "probe"
                | "typed-probe"
        ),
        "unknown tracer mode"
    );
    let (fixture, mode, n) = (&args[0], args[1].as_str(), args[2].parse::<usize>().unwrap());
    let case_name = std::env::var("TRACE_CASE").ok();
    let spec = std::env::var("TRACE_SPEC").ok().map(|s| s.parse::<SpecId>().unwrap());
    let case = Case::new(fixture, case_name.as_deref(), spec);
    let spec = case.spec;
    let mut evm = Evm::new(
        spec,
        case.block,
        ethereum_tx_registry(spec),
        case.db.clone(),
        Precompiles::base(spec),
    );
    let opts = match mode {
        "probe" | "typed-probe" => {
            serde_json::from_slice(&std::fs::read(std::env::var("TRACE_OPTIONS").unwrap()).unwrap())
                .unwrap()
        }
        "geth" => GethDebugTracingOptions::call_tracer(Default::default()),
        "js-step" | "js-call" => {
            let code = if mode == "js-step" {
                "{n:0,step:function(log){this.n+=log.getDepth()},fault:function(){},result:function(){return this.n}}"
            } else {
                "{n:0,enter:function(){this.n++},exit:function(){},fault:function(){},result:function(){return this.n}}"
            };
            GethDebugTracingOptions::default()
                .with_tracer(GethDebugTracerType::JsTracer(code.into()))
        }
        _ => Default::default(),
    };
    let expected = run(&mut evm, &case, mode, &opts);
    if let Some(path) = args.get(3) {
        std::fs::write(path, &expected).unwrap()
    }
    if mode == "raw-pooled" {
        release_output(run(&mut evm, &case, mode, &opts), mode);
    }
    COUNTS.with(|c| c.set(Some((0, 0))));
    let measured = run(&mut evm, &case, mode, &opts);
    let (allocs, bytes) = COUNTS.with(|c| c.take()).unwrap();
    assert_eq!(measured, expected);
    release_output(measured, mode);
    if n == 0 {
        return;
    }
    let mut samples = Vec::new();
    for _ in 0..7 {
        let start = Instant::now();
        for _ in 0..n {
            release_output(black_box(run(&mut evm, &case, mode, &opts)), mode);
        }
        samples.push(start.elapsed().as_secs_f64() * 1e6 / n as f64);
    }
    samples.sort_by(f64::total_cmp);
    let fixture = case_name.map_or_else(|| fixture.clone(), |key| format!("{fixture}#{key}"));
    println!(
        "{fixture},{mode},{:.3},{:.3},{:.3},{allocs},{bytes},{}",
        samples[3],
        samples[0],
        samples[6],
        expected.len()
    );
}
