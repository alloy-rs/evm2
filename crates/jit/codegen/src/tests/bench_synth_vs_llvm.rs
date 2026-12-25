use crate::{
    EvmCompiler,
    tests::{DEF_SPEC, with_evm_context},
};
use alloy_primitives::U256;
use evm2::{
    SpecId,
    interpreter::{InstrStop, op},
};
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

    // Build a 24,004-byte adversarial dynamic-jump contract (~11,990 JUMPDESTs) that loops
    // 500 times via unresolved dynamic JUMP!
    let mut dyn_jump_code = Vec::with_capacity(24_004);
    // Entry: stack has [N]. Loop: DUP1 ISZERO PUSH2 end JUMPI; PUSH1 1 SWAP1 SUB;
    // CALLDATASIZE (0, opaque to static analysis) PUSH1 15 ADD JUMP -> lands on JUMPDEST at pc=15?
    // Even simpler: compute target = 0 + 15 via CALLVALUE (0) + 15 so block_analysis leaves it
    // dynamic! PC 0: JUMPDEST
    // PC 1: DUP1
    // PC 2: ISZERO
    // PC 3: PUSH1 16
    // PC 5: JUMPI
    // PC 6: PUSH1 1
    // PC 8: SWAP1
    // PC 9: SUB
    // PC 10: CALLVALUE (0, dynamic!)
    // PC 11: JUMP (jumps to PC 0!)
    // PC 12..15: INVALID
    // PC 16: JUMPDEST
    // PC 17: STOP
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

    // Multiplication / factorial loop: stack=[N] -> computes N! mod 2^256
    #[rustfmt::skip]
    const FACT_CODE: &[u8] = &[
        op::PUSH1, 1, // [N, acc=1]
        op::JUMPDEST, // pc=2
        op::DUP2, op::ISZERO, op::PUSH1, 21, op::JUMPI,
        op::DUP2, op::MUL, // [N, acc*N]
        op::SWAP1, op::PUSH1, 1, op::SWAP1, op::SUB, op::SWAP1, // [N-1, acc*N]
        op::PUSH1, 2, op::JUMP,
        op::JUMPDEST, op::SWAP1, op::POP, op::STOP, // pc=21
    ];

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
        op::JUMPDEST, op::SWAP1, op::POP, op::STOP, // pc=37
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
        let mut llvm = EvmCompiler::new_llvm(false).unwrap();
        llvm.set_opt_level(OptimizationLevel::Default);
        llvm.set_inspect_stack(true);
        let f_llvm = unsafe { llvm.jit("w_llvm", code, DEF_SPEC) }.unwrap();

        let mut synth = EvmCompiler::new_synth(false).unwrap();
        synth.set_opt_level(OptimizationLevel::Default);
        synth.set_inspect_stack(true);
        let f_synth = unsafe { synth.jit("w_synth", code, DEF_SPEC) }.unwrap();

        let mut interp_dt = std::time::Duration::ZERO;
        let mut llvm_dt = std::time::Duration::ZERO;
        let mut synth_dt = std::time::Duration::ZERO;

        with_evm_context(code, DEF_SPEC, |ecx, stack, stack_len| {
            // Interpreter baseline
            let mut host = crate::tests::prepare_host(DEF_SPEC);
            let msg = crate::tests::test_message(
                gas_limit,
                code,
                Some(|m| {
                    m.value = U256::ZERO;
                }),
            );
            let t_i = Instant::now();
            let mut interp_out = U256::ZERO;
            for _ in 0..iters {
                let mut interp = evm2::interpreter::Interpreter::<evm2::BaseEvmTypes>::new(&msg);
                interp.prepare_run(&mut host);
                interp.stack_mut().push(U256::from(arg)).unwrap();
                let stop = interp.run(&mut host).unwrap();
                debug_assert_eq!(stop, InstrStop::Stop);
                interp_out = interp.stack().peek(0).unwrap_or(U256::ZERO);
            }
            interp_dt = t_i.elapsed();

            let t0 = Instant::now();
            for _ in 0..iters {
                ecx.gas = evm2::interpreter::Gas::new(gas_limit);
                stack.set(0, U256::from(arg).into());
                *stack_len = 1;
                let r = unsafe { f_llvm.call(ecx, stack, stack_len) };
                debug_assert_eq!(r, InstrStop::Stop);
            }
            llvm_dt = t0.elapsed();
            let llvm_out = unsafe { stack.as_slice(*stack_len) }[0].to_u256();

            let t1 = Instant::now();
            for _ in 0..iters {
                ecx.gas = evm2::interpreter::Gas::new(gas_limit);
                stack.set(0, U256::from(arg).into());
                *stack_len = 1;
                let r = unsafe { f_synth.call(ecx, stack, stack_len) };
                debug_assert_eq!(r, InstrStop::Stop);
            }
            synth_dt = t1.elapsed();
            let synth_out = unsafe { stack.as_slice(*stack_len) }[0].to_u256();

            assert_eq!(interp_out, llvm_out, "{wname}: interp vs llvm mismatch");
            assert_eq!(llvm_out, synth_out, "{wname}: llvm vs synth mismatch");
        });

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
