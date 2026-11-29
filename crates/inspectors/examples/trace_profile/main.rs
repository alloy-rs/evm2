//! Profiles recording, output construction and the combined transaction lifecycle.
//!
//! Run `cargo run --release -p evm2-inspectors --example trace_profile`. Set `TRACE_ALLOC=1`
//! when building to count allocations and requested bytes, including reallocation requests.
//! For byte-for-byte comparisons, set `TRACE_OUTPUT` to an existing directory when running.
//! Pass `-- --survey` to measure the specialized tracers on the router fixture. Enabling
//! `--features js-tracer` also measures a JavaScript opcode counter. Pass `-- --round2`
//! for the four-fixture RPC profiling matrix, including plain Parity and noop controls.

mod alloc_stats;

use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::{Address, Bytes, TxKind, U256, hex};
use alloy_rpc_types_trace::geth::{CallConfig, GethDebugTracingOptions, GethDefaultTracingOptions};
use evm2::{
    AccountInfo, BaseEvmTypes, Evm, Precompiles, SpecId,
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{RecoveredTxEnvelope, TxEnvelope, ethereum_tx_registry},
    evm::InMemoryDB,
};
use evm2_inspectors::{
    access_list::AccessListInspector,
    opcode::OpcodeGasInspector,
    otterscan::InternalOperationsInspector,
    storage::StorageInspector,
    tracing::{
        DebugInspector, OpcodeCountInspector, StructLogMode, TracingInspector,
        TracingInspectorConfig,
    },
    transfer::TransferInspector,
};
use serde_json::Value;
use std::{hint::black_box, path::Path, time::Instant};

type Fixture = (Evm<'static, BaseEvmTypes>, RecoveredTxEnvelope);

fn fixture(name: &str) -> Fixture {
    let spec = SpecId::OSAKA;
    let mut db = InMemoryDB::default();
    let mut block = BlockEnv::<BaseEvmTypes>::default();
    let (sender, tx) = if name == "router" {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/aggregation_router_v6.json");
        let json: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let case = &json["aggregation_router_v6"];
        let word = |v: &Value| v.as_str().unwrap().parse::<U256>().unwrap();
        let addr = |v: &Value| v.as_str().unwrap().parse::<Address>().unwrap();
        let bytes = |v: &Value| v.as_str().unwrap().parse::<Bytes>().unwrap();
        for (address, info) in case["pre"].as_object().unwrap() {
            let address = address.parse().unwrap();
            let mut acc =
                AccountInfo::default().with_code(Bytecode::from_stored(bytes(&info["code"])));
            acc.nonce = word(&info["nonce"]).to();
            acc.balance = word(&info["balance"]);
            db.insert_account_info(&address, acc);
            for (key, val) in info["storage"].as_object().unwrap() {
                db.insert_account_storage(&address, &key.parse().unwrap(), &word(val));
            }
        }
        let env = &case["env"];
        block.beneficiary = addr(&env["currentCoinbase"]);
        block.timestamp = word(&env["currentTimestamp"]);
        block.gas_limit = word(&env["currentGasLimit"]);
        block.number = word(&env["currentNumber"]);
        block.basefee = word(&env["currentBaseFee"]);
        block.prevrandao = word(&env["currentRandom"]);
        let t = &case["transaction"];
        (
            addr(&t["sender"]),
            TxLegacy {
                to: TxKind::Call(addr(&t["to"])),
                nonce: word(&t["nonce"]).to(),
                gas_price: word(&t["gasPrice"]).to(),
                value: word(&t["value"][0]),
                gas_limit: word(&t["gasLimit"][0]).to(),
                input: bytes(&t["data"][0]),
                ..Default::default()
            },
        )
    } else {
        let root = Address::with_last_byte(0x42);
        let child = Address::with_last_byte(0x43);
        // Call a LOG0-emitting leaf with 32 bytes of input, then discard the success flag.
        let call = hex!("5f5f60205f5f60435af150");
        let mut code = match name {
            "wide" => call.repeat(256),
            "five" => call.repeat(4),
            "pair" => call.to_vec(),
            "deep" => call.to_vec(),
            "single" => vec![],
            _ => panic!("unknown fixture {name}"),
        };
        code.push(0);
        for (address, code) in [(root, code), (child, hex!("5f5fa000").to_vec())] {
            db.insert_account_info(
                &address,
                AccountInfo::default().with_code(Bytecode::new_raw(code.into())),
            );
        }
        if name == "deep" {
            for level in 1..63_u8 {
                let mut code = call.to_vec();
                code[7] = 0x42 + level + 1;
                db.insert_account_info(
                    &Address::with_last_byte(0x42 + level),
                    AccountInfo::default().with_code(Bytecode::new_raw(code.into())),
                );
            }
        }
        (
            Address::with_last_byte(0x99),
            TxLegacy { gas_limit: 10_000_000, to: root.into(), ..Default::default() },
        )
    };
    let tx = Recovered::new_unchecked(TxEnvelope::Legacy(tx), sender);
    (Evm::new(spec, block, ethereum_tx_registry(spec), db, Precompiles::base(spec)), tx)
}

#[derive(Clone, Copy)]
struct Sample {
    ns: u128,
    calls: usize,
    bytes: usize,
}

fn measure<R>(f: impl FnOnce() -> R) -> (R, Sample) {
    let (calls, bytes) = alloc_stats::read();
    let start = Instant::now();
    let result = black_box(f());
    let ns = start.elapsed().as_nanos();
    let (end_calls, end_bytes) = alloc_stats::read();
    (result, Sample { ns, calls: end_calls - calls, bytes: end_bytes - bytes })
}

fn run(case: &str, mode: &str, iterations: usize) {
    let (mut evm, tx) = fixture(case);
    let mut record = Vec::new();
    let mut build = Vec::new();
    let opts = CallConfig { with_log: Some(mode == "logs"), ..Default::default() };
    let limited = GethDefaultTracingOptions { limit: Some(512), ..Default::default() };
    let cfg = match mode {
        "parity" => TracingInspectorConfig::default_parity(),
        "vm" => TracingInspectorConfig::parity_vm_trace(),
        "struct" => TracingInspectorConfig::default_geth(),
        "limit" => TracingInspectorConfig::from_geth_config(&limited),
        _ => TracingInspectorConfig::from_geth_call_config(&opts),
    };
    let mut nodes = 0;
    let mut step_capacity = 0;
    let mut reused = TracingInspector::new(TracingInspectorConfig::default_geth());
    for i in 0..iterations + 5 {
        let mut tracer = TracingInspector::new(cfg);
        let (result, rec) = measure(|| match mode {
            "reuse" => {
                reused.fuse();
                evm.transact_with_inspector(&tx, &mut reused).unwrap().discard()
            }
            "none" => evm.transact(&tx).unwrap().discard(),
            "storage" => {
                evm.transact_with_inspector(&tx, &mut StorageInspector::new()).unwrap().discard()
            }
            "access" => evm
                .transact_with_inspector(&tx, &mut AccessListInspector::default())
                .unwrap()
                .discard(),
            _ => evm.transact_with_inspector(&tx, &mut tracer).unwrap().discard(),
        });
        assert!(result.is_success(), "{case}: {:?}", result.stop);
        let recorded = if mode == "reuse" { &reused } else { &tracer };
        nodes = if matches!(mode, "none" | "access" | "storage") {
            0
        } else {
            recorded.traces().nodes().len()
        };
        step_capacity = recorded
            .traces()
            .nodes()
            .iter()
            .map(|node| {
                node.trace.steps.capacity()
                    * size_of::<evm2_inspectors::tracing::types::CallTraceStep>()
            })
            .sum::<usize>();
        macro_rules! output {
            ($e:expr) => {{
                let (out, sample) = measure(|| $e);
                if i == 0
                    && let Ok(dir) = std::env::var("TRACE_OUTPUT")
                {
                    let json = serde_json::to_vec(&out).unwrap();
                    std::fs::write(format!("{dir}/{case}-{mode}.json"), json).unwrap();
                }
                sample
            }};
        }
        let populate = match mode {
            "none" | "access" | "storage" | "reuse" => Sample { ns: 0, bytes: 0, calls: 0 },
            "geth" | "logs" => {
                output!(tracer.geth_builder().geth_call_traces(opts, result.tx_gas_used()))
            }
            "vm" => output!(tracer.into_parity_builder().vm_trace()),
            "limit" => output!(tracer.geth_builder().geth_traces(
                result.tx_gas_used(),
                result.output.clone(),
                limited
            )),
            "struct" => output!(tracer.geth_builder().geth_traces(
                result.tx_gas_used(),
                result.output.clone(),
                Default::default()
            )),
            "parity" => output!(tracer.into_parity_builder().into_transaction_traces()),
            _ => unreachable!(),
        };
        if i >= 5 {
            record.push(rec);
            build.push(populate);
        }
    }
    for (phase, mut samples) in [("record", record), ("build", build)] {
        samples.sort_by_key(|s| s.ns);
        let Sample { ns, calls, bytes } = samples[samples.len() / 2];
        println!("{case},{mode},{phase},{nodes},{ns},{calls},{bytes},{step_capacity}");
    }
}

// Time the complete transaction and output lifecycle with a fresh inspector. Exclude RPC
// serialization and I/O. Geth modes use the normal DebugInspector result entry point.
fn combined(case: &str, mode: &str) {
    let (mut evm, tx) = fixture(case);
    let block = *evm.block();
    let tracer = match mode {
        "geth" | "logs" | "top" | "toplogs" => "callTracer",
        "prestate" | "diff" => "prestateTracer",
        "flat" => "flatCallTracer",
        "parity" | "raw" | "typed" | "statediff" | "opcount" | "opcodegas" | "transfer"
        | "otterscan" => "",
        "4byte" => "4byteTracer",
        "keccak" => "keccak256PreimageTracer",
        "erc7562" => "erc7562Tracer",
        "noop" => "noopTracer",
        "stategas" => "stateGasTracer",
        "mux" | "muxtop" => "muxTracer",
        "js" => {
            "({n:0,step:function(){this.n++},fault:function(){},result:function(){return this.n}})"
        }
        _ => unreachable!(),
    };
    let config = match mode {
        "logs" => serde_json::json!({"withLog": true}),
        "toplogs" => serde_json::json!({"onlyTopCall": true, "withLog": true}),
        "diff" => serde_json::json!({"diffMode": true}),
        "muxtop" => {
            serde_json::json!({"callTracer": {"onlyTopCall": true, "withLog": true}, "prestateTracer": {}})
        }
        "top" => serde_json::json!({"onlyTopCall": true}),
        "mux" => serde_json::json!({"callTracer": {}, "flatCallTracer": {}}),
        _ => serde_json::json!({}),
    };
    let opts: GethDebugTracingOptions = serde_json::from_value(serde_json::json!({
        "tracer": tracer, "tracerConfig": config
    }))
    .unwrap();
    let output_dir = std::env::var("TRACE_OUTPUT").ok();
    let mut samples = Vec::new();
    let iterations = match mode {
        "js" => 6,
        "raw" | "typed" => 25,
        _ => 301,
    };
    let diff = [alloy_rpc_types_trace::parity::TraceType::StateDiff].into_iter().collect();
    for i in 0..iterations + 5 {
        let (_, sample) = measure(|| {
            if mode == "parity" {
                let mut inspector = TracingInspector::new(TracingInspectorConfig::default_parity());
                let result = evm.transact_with_inspector(&tx, &mut inspector).unwrap().discard();
                let traces = inspector
                    .with_transaction_gas_used(result.tx_gas_used())
                    .into_parity_builder()
                    .into_transaction_traces();
                if i == 0
                    && let Some(dir) = &output_dir
                {
                    std::fs::write(
                        format!("{dir}/{case}-{mode}.json"),
                        serde_json::to_vec(&traces).unwrap(),
                    )
                    .unwrap();
                }
                black_box(traces);
            } else if mode == "statediff" {
                let mut inspector =
                    TracingInspector::new(TracingInspectorConfig::parity_statediff());
                let res = evm.transact_with_inspector(&tx, &mut inspector).unwrap().detach();
                black_box(
                    inspector
                        .into_parity_builder()
                        .into_trace_results_with_state(&res, &diff, evm.database_mut())
                        .unwrap(),
                );
            } else if matches!(mode, "opcount" | "opcodegas" | "transfer" | "otterscan") {
                let mut inspector: Box<dyn evm2::Inspector<BaseEvmTypes>> = match mode {
                    "opcount" => Box::new(OpcodeCountInspector::default()),
                    "opcodegas" => Box::new(OpcodeGasInspector::new()),
                    "transfer" => Box::new(TransferInspector::default().with_logs(true)),
                    _ => Box::new(InternalOperationsInspector::default()),
                };
                let res = evm.transact_with_inspector(&tx, inspector.as_mut()).unwrap().discard();
                drop(black_box((res, inspector)));
            } else if mode == "raw" {
                let mut inspector =
                    DebugInspector::new_with_struct_log_mode(opts.clone(), StructLogMode::Raw)
                        .unwrap();
                let res = evm.transact_with_inspector(&tx, &mut inspector).unwrap().detach();
                let trace =
                    inspector.get_trace(None, &tx, &block, &res, evm.database_mut()).unwrap();
                if i == 0
                    && let Some(dir) = &output_dir
                    && let evm2_inspectors::tracing::DebugTrace::RawDefault(raw) = &trace
                {
                    std::fs::write(format!("{dir}/{case}-{mode}.json"), raw.struct_logs.get())
                        .unwrap();
                }
                black_box(trace);
            } else {
                let mut inspector = DebugInspector::new(opts.clone()).unwrap();
                let res = evm.transact_with_inspector(&tx, &mut inspector).unwrap().detach();
                let frame =
                    inspector.get_result(None, &tx, &block, &res, evm.database_mut()).unwrap();
                if i == 0
                    && let Some(dir) = &output_dir
                {
                    // Canonical key order also covers mux maps with randomized iteration order.
                    let value = serde_json::to_value(&frame).unwrap();
                    std::fs::write(
                        format!("{dir}/{case}-{mode}.json"),
                        serde_json::to_vec(&value).unwrap(),
                    )
                    .unwrap();
                }
                black_box(frame);
            }
        });
        if i >= 5 {
            samples.push(sample);
        }
    }
    samples.sort_by_key(|s| s.ns);
    let Sample { ns, calls, bytes } = samples[samples.len() / 2];
    println!("{case},{mode},combined,,{ns},{calls},{bytes},");
}

fn main() {
    println!(
        "fixture,mode,phase,arena_nodes,median_ns,allocs,requested_bytes,retained_step_capacity_bytes"
    );
    if std::env::args().any(|arg| arg == "--round2") {
        for case in ["single", "router", "wide", "deep"] {
            for mode in [
                "geth", "top", "toplogs", "prestate", "diff", "flat", "mux", "muxtop", "raw",
                "typed", "parity", "noop",
            ] {
                combined(case, mode);
            }
        }
        return;
    }
    if std::env::args().any(|arg| arg == "--survey") {
        for mode in [
            "noop",
            "stategas",
            "4byte",
            "keccak",
            "opcount",
            "opcodegas",
            "otterscan",
            "transfer",
            "statediff",
            "prestate",
            "erc7562",
            "mux",
            "raw",
            "typed",
        ] {
            combined("router", mode);
        }
        #[cfg(feature = "js-tracer")]
        combined("router", "js");
        return;
    }
    for case in ["single", "pair", "five", "router", "wide", "deep"] {
        for mode in [
            "none", "storage", "access", "geth", "logs", "parity", "vm", "struct", "limit", "reuse",
        ] {
            let iterations = if matches!(mode, "struct" | "vm" | "reuse") { 25 } else { 301 };
            run(case, mode, iterations);
        }
        for mode in ["geth", "logs", "top", "flat", "prestate", "parity"] {
            combined(case, mode);
        }
    }
}
