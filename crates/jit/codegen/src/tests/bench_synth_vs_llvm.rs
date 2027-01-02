use crate::{
    EvmCompiler,
    tests::{DEF_SPEC, prepare_host, test_message},
};
use alloy_primitives::U256;
use evm2::{
    BaseEvmTypes, SpecId,
    interpreter::{Gas, InstrStop, Interpreter, op},
};
use evm2_jit_backend::{Backend, OptimizationLevel};
use evm2_jit_context::{EvmCompilerFn, EvmContext};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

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

// Multiplication / factorial loop: stack=[N] -> computes N! mod 2^256
#[rustfmt::skip]
const FACT_CODE: &[u8] = &[
    op::PUSH1, 1, // [N, acc=1]
    op::JUMPDEST, // pc=2
    op::DUP2, op::ISZERO, op::PUSH1, 19, op::JUMPI,
    op::DUP2, op::MUL, // [N, acc*N]
    op::SWAP1, op::PUSH1, 1, op::SWAP1, op::SUB, op::SWAP1, // [N-1, acc*N]
    op::PUSH1, 2, op::JUMP,
    op::JUMPDEST, op::SWAP1, op::POP, op::STOP, // pc=19
];

#[test]
fn nonzero_factorial_matches_both_jits() {
    // 500! vanishes modulo 2^256. Exercise a nonzero multi-limb result as well.
    let expected = (1..=50).fold(U256::ONE, |acc, i| acc * U256::from(i));
    assert_ne!(expected, U256::ZERO);
    let (_, result) = run_workload(FACT_CODE, 50, 100_000, 1);
    assert_eq!(result, expected);
}

/// These workloads only touch the stack and gas. Compare the complete observable
/// frame outside the timed loops, using independent hosts with identical messages.
fn run_workload(code: &[u8], arg: u64, gas_limit: u64, iters: u32) -> ([Duration; 3], U256) {
    let mut llvm = EvmCompiler::new_llvm(false).unwrap();
    llvm.set_opt_level(OptimizationLevel::Default);
    llvm.set_inspect_stack(true);
    let mut synth = EvmCompiler::new_synth(false).unwrap();
    synth.set_opt_level(OptimizationLevel::Default);
    synth.set_inspect_stack(true);

    // SAFETY: both compiler modules remain live until the final calls below.
    let f_llvm = unsafe { llvm.jit("w_llvm", code, DEF_SPEC) }.unwrap();
    let f_synth = unsafe { synth.jit("w_synth", code, DEF_SPEC) }.unwrap();
    let msg = test_message(gas_limit, code, None);
    let input = U256::from(arg);
    let mut host = prepare_host(DEF_SPEC);
    let mut oracle = Interpreter::<BaseEvmTypes>::new(&msg);
    oracle.stack_mut().push(input).unwrap();
    let stop = oracle.run(&mut host).unwrap();
    assert_eq!(stop, InstrStop::Stop);
    assert_eq!(oracle.stack().as_slice().len(), 1);

    let start = Instant::now();
    for _ in 0..iters {
        let mut interp = Interpreter::<BaseEvmTypes>::new(&msg);
        interp.stack_mut().push(input).unwrap();
        assert_eq!(interp.run(&mut host).unwrap(), stop);
    }
    let interp_dt = start.elapsed();

    let time_jit = |name: &str, f: EvmCompilerFn| {
        let mut host = prepare_host(DEF_SPEC);
        let mut interp = Interpreter::<BaseEvmTypes>::new(&msg);
        interp.prepare_run(&mut host);
        // SAFETY: initialize the sole input before each call and check the
        // returned length before inspecting the initialized stack.
        let (mut ecx, stack, len) = unsafe { EvmContext::from_interpreter_with_stack(&mut interp) };
        let start = Instant::now();
        for _ in 0..iters {
            ecx.gas = Gas::new(gas_limit);
            stack.set(0, input.into());
            *len = 1;
            // SAFETY: the function and frame use the same code, spec and entry stack.
            assert_eq!(unsafe { f.call(&mut ecx, stack, len) }, stop, "{name}: stop");
        }
        let elapsed = start.elapsed();
        assert_eq!(*len, oracle.stack().as_slice().len(), "{name}: stack length");
        let words = unsafe { stack.as_slice(*len) };
        for (word, expected) in words.iter().zip(oracle.stack().as_slice()) {
            assert_eq!(word.to_u256(), *expected, "{name}: stack");
        }
        assert_eq!(ecx.gas, oracle.gas(), "{name}: gas");
        assert_eq!(ecx.memory().as_slice(), oracle.memory().as_slice(), "{name}: memory");
        assert_eq!(ecx.interpreter().output(), oracle.output(), "{name}: output");
        assert_eq!(ecx.return_data(), oracle.return_data(), "{name}: return data");
        elapsed
    };
    (
        [interp_dt, time_jit("LLVM", f_llvm), time_jit("Synth", f_synth)],
        oracle.stack().peek(0).unwrap(),
    )
}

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

    // The out-of-range CALLDATALOAD supplies a dynamic jump back to pc 0.
    let mut dyn_jump_code = Vec::with_capacity(24_004);
    dyn_jump_code.extend_from_slice(&[
        op::JUMPDEST, // pc 0
        op::DUP1,     // pc 1
        op::ISZERO,   // pc 2
        op::PUSH1,
        16,        // pc 3..5
        op::JUMPI, // pc 5
        op::PUSH1,
        1,         // pc 6..8
        op::SWAP1, // pc 8
        op::SUB,   // pc 9
        op::PUSH1,
        64,
        op::CALLDATALOAD, // pc 10..13 (beyond 64B DEF_CD -> 0, dynamic!)
        op::JUMP,         // pc 13
        op::INVALID,
        op::INVALID,  // pc 14..16
        op::JUMPDEST, // pc 16
        op::STOP,     // pc 17
    ]);
    while dyn_jump_code.len() < 24_004 {
        dyn_jump_code.push(op::JUMPDEST);
    }

    // Heavy bitwise/shift/comparison loop: stack=[N] -> mixes x = ((x << 7) ^ (x >> 3) +
    // 0xdeadbeef)
    #[rustfmt::skip]
    const BITMIX_CODE: &[u8] = &[
        op::PUSH4, 0xde, 0xad, 0xbe, 0xef, // [N, x]
        op::JUMPDEST, // pc=5
        op::DUP2, op::ISZERO, op::PUSH1, 30, op::JUMPI,
        op::DUP1, op::PUSH1, 7, op::SHL,
        op::DUP2, op::PUSH1, 3, op::SHR,
        op::XOR, op::ADD,
        op::SWAP1, op::PUSH1, 1, op::SWAP1, op::SUB, op::SWAP1,
        op::PUSH1, 5, op::JUMP,
        op::JUMPDEST, op::SWAP1, op::POP, op::STOP, // pc=30
    ];

    let workloads: &[(&str, &[u8], u64, u64, u32)] = &[
        ("fibonacci(1000)", FIB_CODE, 1000, 100_000, 5_000),
        ("factorial(500)", FACT_CODE, 500, 100_000, 5_000),
        ("bitmix(1000)", BITMIX_CODE, 1000, 200_000, 5_000),
        ("dynjump_24kb(500)", &dyn_jump_code, 500, 100_000, 2_000),
    ];

    println!(
        "
=== RUNTIME EXECUTION: INTERPRETER vs LLVM JIT vs SYNTH JIT ==="
    );
    println!(
        "{:<20} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "Workload", "Interp us", "LLVM us", "Synth us", "vs Interp", "vs LLVM"
    );

    for &(wname, code, arg, gas_limit, iters) in workloads {
        let ([interp_dt, llvm_dt, synth_dt], _) = run_workload(code, arg, gas_limit, iters);

        let i_us = interp_dt.as_secs_f64() * 1e6 / iters as f64;
        let l_us = llvm_dt.as_secs_f64() * 1e6 / iters as f64;
        let s_us = synth_dt.as_secs_f64() * 1e6 / iters as f64;
        println!(
            "{:<20} {:>10.2} {:>10.2} {:>10.2} {:>9.2}x {:>9.2}x",
            wname,
            i_us,
            l_us,
            s_us,
            i_us / s_us.max(1e-9),
            l_us / s_us.max(1e-9),
        );
    }
}
