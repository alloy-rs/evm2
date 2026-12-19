use crate::EvmCompiler;
use crate::tests::{DEF_SPEC, with_evm_context};
use alloy_primitives::U256;
use evm2::{SpecId, interpreter::{InstrStop, op}};
use evm2_jit_backend::{Backend, OptimizationLevel};
use std::{fs, path::Path, time::Instant};

#[rustfmt::skip]
const FIB_CODE: &[u8] = &[
    op::JUMPDEST, op::JUMPDEST, op::JUMPDEST,
    op::PUSH1, 0, op::PUSH1, 1,
    op::JUMPDEST,
    op::DUP3, op::ISZERO, op::PUSH1, 28, op::JUMPI,
    op::DUP2, op::DUP2, op::ADD, op::SWAP2, op::POP, op::SWAP1,
    op::SWAP2, op::PUSH1, 1, op::SWAP1, op::SUB, op::SWAP2,
    op::PUSH1, 7, op::JUMP,
    op::JUMPDEST, op::SWAP2, op::POP, op::POP, op::STOP,
];

fn extract_largest_contract(json_path: &Path) -> Option<(String, Vec<u8>)> {
    let text = fs::read_to_string(json_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&text).ok()?;
    let obj = val.as_object()?;
    let mut best: Option<Vec<u8>> = None;
    for unit in obj.values() {
        if let Some(pre) = unit.get("pre").and_then(|p| p.as_object()) {
            for acct in pre.values() {
                if let Some(code_hex) = acct.get("code").and_then(|c| c.as_str()) {
                    let s = code_hex.strip_prefix("0x").unwrap_or(code_hex);
                    if s.len() >= 4 && s.len().is_multiple_of(2) {
                        let bytes: Vec<u8> = (0..s.len())
                            .step_by(2)
                            .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                            .collect();
                        if best.as_ref().is_none_or(|b| bytes.len() > b.len()) {
                            best = Some(bytes);
                        }
                    }
                }
            }
        }
    }
    let name = json_path.file_stem()?.to_string_lossy().into_owned();
    best.map(|b| (name, b))
}

#[test]
#[ignore]
fn bench_synth_vs_llvm() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let data_dir = root.join("data");

    let fixtures = [
        "counter.json",
        "factorial.json",
        "fibonacci-calldata.json",
        "erc20_transfer.json",
        "hash_10k.json",
        "bswap64.json",
        "curve_3pool.json",
        "burntpix.json",
        "entry_point_v0_7.json",
        "balancer_vault.json",
        "aggregation_router_v6.json",
    ];

    println!("\n=== COMPILE TIME & CODE SIZE: LLVM vs SYNTH (opt=Default) ===");
    println!(
        "{:<24} {:>8} {:>10} {:>10} {:>8} {:>10} {:>10}",
        "Contract", "EVM B", "LLVM ms", "Synth ms", "Speedup", "LLVM sz", "Synth sz"
    );

    let mut total_llvm_us = 0u128;
    let mut total_synth_us = 0u128;

    for file in fixtures {
        let path = data_dir.join(file);
        let Some((name, bytecode)) = extract_largest_contract(&path) else {
            continue;
        };

        let mut llvm = EvmCompiler::new_llvm(false).unwrap();
        llvm.set_opt_level(OptimizationLevel::Default);
        let t0 = Instant::now();
        let _ = unsafe { llvm.jit(&name, &bytecode, SpecId::CANCUN) }.unwrap();
        let llvm_dt = t0.elapsed();
        let llvm_sz: usize = llvm.backend().function_sizes().iter().map(|(_, s)| *s).sum();

        let mut synth = EvmCompiler::new_synth(false).unwrap();
        synth.set_opt_level(OptimizationLevel::Default);
        let t1 = Instant::now();
        let _ = unsafe { synth.jit(&name, &bytecode, SpecId::CANCUN) }.unwrap();
        let synth_dt = t1.elapsed();
        let synth_sz: usize = synth.backend().function_sizes().iter().map(|(_, s)| *s).sum();

        total_llvm_us += llvm_dt.as_micros();
        total_synth_us += synth_dt.as_micros();
        let speedup = llvm_dt.as_secs_f64() / synth_dt.as_secs_f64().max(1e-9);
        println!(
            "{:<24} {:>8} {:>10.2} {:>10.2} {:>7.1}x {:>10} {:>10}",
            name,
            bytecode.len(),
            llvm_dt.as_secs_f64() * 1000.0,
            synth_dt.as_secs_f64() * 1000.0,
            speedup,
            llvm_sz,
            synth_sz,
        );
    }
    println!(
        "TOTAL: LLVM {:.2} ms vs Synth {:.2} ms ({:.1}x faster compile)",
        total_llvm_us as f64 / 1000.0,
        total_synth_us as f64 / 1000.0,
        total_llvm_us as f64 / (total_synth_us as f64).max(1.0)
    );

    // Runtime benchmark on fibonacci(1000) x 10,000 iterations!
    let mut llvm = EvmCompiler::new_llvm(false).unwrap();
    llvm.set_opt_level(OptimizationLevel::Default);
    llvm.set_inspect_stack(true);
    let f_llvm = unsafe { llvm.jit("fib_llvm", FIB_CODE, DEF_SPEC) }.unwrap();

    let mut synth = EvmCompiler::new_synth(false).unwrap();
    synth.set_opt_level(OptimizationLevel::Default);
    synth.set_inspect_stack(true);
    let f_synth = unsafe { synth.jit("fib_synth", FIB_CODE, DEF_SPEC) }.unwrap();

    let iters = 10_000u32;
    let mut llvm_run = std::time::Duration::ZERO;
    let mut synth_run = std::time::Duration::ZERO;

    with_evm_context(FIB_CODE, DEF_SPEC, |ecx, stack, stack_len| {
        let t0 = Instant::now();
        for _ in 0..iters {
            ecx.gas = evm2::interpreter::Gas::new(100_000);
            stack.set(0, U256::from(1000u64).into());
            *stack_len = 1;
            let r = unsafe { f_llvm.call(ecx, stack, stack_len) };
            debug_assert_eq!(r, InstrStop::Stop);
        }
        llvm_run = t0.elapsed();
        let llvm_out = unsafe { stack.as_slice(*stack_len) }[0].to_u256();

        let t1 = Instant::now();
        for _ in 0..iters {
            ecx.gas = evm2::interpreter::Gas::new(100_000);
            stack.set(0, U256::from(1000u64).into());
            *stack_len = 1;
            let r = unsafe { f_synth.call(ecx, stack, stack_len) };
            debug_assert_eq!(r, InstrStop::Stop);
        }
        synth_run = t1.elapsed();
        let synth_out = unsafe { stack.as_slice(*stack_len) }[0].to_u256();
        assert_eq!(llvm_out, synth_out);
    });

    println!(
        "\n=== RUNTIME: fibonacci(1000) x {iters} ==="
    );
    println!(
        "LLVM:  {:.2} ms ({:.2} us/run)",
        llvm_run.as_secs_f64() * 1000.0,
        llvm_run.as_secs_f64() * 1e6 / iters as f64
    );
    println!(
        "Synth: {:.2} ms ({:.2} us/run)",
        synth_run.as_secs_f64() * 1000.0,
        synth_run.as_secs_f64() * 1e6 / iters as f64
    );
}
