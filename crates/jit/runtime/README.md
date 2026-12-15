# evm2-jit-runtime

Runtime JIT/AOT backend for evm2-jit.

This crate owns the runtime compilation infrastructure: the compile service, resident-code management, background worker scheduling and the evm2 execution wrapper. It does not decide when to compile. The tiering policy of `evm2` counts the work of each bytecode and asks for compiled code when the bytecode is hot enough.

It builds on `evm2-jit-codegen` for compilation and is re-exported by the umbrella `evm2-jit` crate.

## Integration

Everything is configured once, at startup, with plain data. Nothing public changes the policy afterwards.

```rust,ignore
use evm2::tier::TierConfig;
use evm2_jit::runtime::{JitBackend, JitMode, RuntimeConfig, maybe_run_jit_helper};

// main(): run as the compile helper when spawned as one.
if maybe_run_jit_helper()?.is_break() {
    return Ok(());
}

// Node startup, once. `exec` is the `ExecutionConfig` that the EVMs run with.
let jit = JitBackend::new(
    RuntimeConfig {
        tier: TierConfig { compile: args.jit, ..TierConfig::reth() },
        mode: JitMode::OutOfProcess,
        ..Default::default()
    },
    &exec,
)?;

// Each EVM. The EVM applies the `TierConfig` of the backend.
evm.set_interpreter_runner(jit.runner());

// While the machine has no CPU to spare for compiling, such as validating a payload.
let _pause = jit.pause();

// Metrics.
metrics.record(jit.stats());
```

`JitBackend::new` derives the host type, the gas schedule and the opcode table from `exec`. A runner checks them against the active execution config of the EVM before it executes compiled code, and a frame whose config differs runs on the interpreter. A backend built from the base table of one spec serves every spec; a backend built from a gas schedule or opcode table of its own serves only EVMs that have it.

`JitBackend::pause` returns a guard. Compiled code keeps running while it lives, and compile requests queue. In out-of-process mode the helper process stops until every guard has dropped. `RuntimeStatsSnapshot` reports compile counts and time, resident code, and whether a guard is alive.

Without the JIT, the interpreter and superinstructions need only `ExecutionConfig::with_tier(TierConfig::reth())`.

## Compiled code

One `RuntimeConfig` configures the whole path. Its `tier` (`evm2::tier::TierConfig`) is the policy that `evm2` reads: `compile`, `entry_cost`, `frame_gas_cap`, the thresholds and the length limit. The EVM applies it when the runner is set. The other fields (`compile_mode`, `worker_count`, `worker_queue_capacity`, `max_pending_jobs`, `code_cache_bytes`, `idle_evict`, `eviction_sweep_interval`, `compile_timeout`, `sync_compile_timeout`) are the compile pool and cache, which this crate reads. `RuntimeConfig::default()` suits `reth`, `RuntimeConfig::tempo()` is the preset for `tempo`, and `RuntimeConfig::eager()` compiles every bytecode at its first frame and waits for it, for tests and debugging. With `compile` off, the backend spawns no threads and its runner runs nothing.

The runner of a frame:

- A bytecode that holds compiled code of this backend and the frame's spec calls it, without hashing the code or reading the backend.
- A bytecode below the compile threshold, over the length limit, or that failed to compile returns to the interpreter at once.
- A hot bytecode reads the backend by code hash, and stores the compiled code in the bytecode if there is any. If not, it asks the backend once, which never blocks, and goes on in the interpreter. With `CompileMode::Blocking`, the frame waits for the compilation instead.

The backend advances an epoch on each eviction sweep, and runners store it into the programs they run, so idle eviction needs no per-frame event. Bytecode keeps the compiled code it holds after the backend evicts it, until the bytecode drops.

## Custom hosts

`JitBackend::new` selects the concrete message layout and the monomorphized host builtins of the `EvmTypesHost` of `exec`.

A host with its own opcode table passes an `exec` that has it. Compiled code then charges the table's static gas and runs the host's own instruction for overridden `SLOAD`, `SSTORE`, `TLOAD`, `TSTORE`, `BALANCE`, `EXTCODESIZE`, `EXTCODECOPY`, `EXTCODEHASH`, `BLOCKHASH`, `NUMBER`, `SELFBALANCE` and `LOG0` to `LOG4`. An override must keep the opcode's stack effect, must not shrink memory and must not change the program counter; compiled code halts with a fatal error if it does. A contract that uses an opcode the host adds, or overrides any other opcode, stays on the interpreter. The backend serves only frames whose execution config has the same opcode table and gas schedule.

Custom hosts support in-process and out-of-process JIT, without AOT: function pointers and custom layouts are process-local. An out-of-process helper compiles against the host's layout and opcode table, which the runtime sends at startup, and the runtime links the compiled object's builtins to the addresses of the host type.

`RuntimeConfig::single_error` collapses every failure of a compiled frame to `OutOfGas`. Set it to `false` when transaction results expose the halt reason.
