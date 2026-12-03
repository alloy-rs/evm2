# evm2-jit-runtime

Runtime JIT/AOT backend for evm2-jit.

This crate owns the runtime compilation infrastructure: the compile service, resident-code management, artifact storage, background worker scheduling, AOT preloading, and evm2 execution wrappers. It does not decide when to compile. The tiering policy of `evm2` counts the work of each bytecode and asks for compiled code when the bytecode is hot enough.

It builds on `evm2-jit-codegen` for compilation and is re-exported by the umbrella `evm2-jit` crate.

## Tier 2

One `evm2::tier::TierConfig` configures the whole path. `evm2` reads its policy fields (`tier2_enabled`, `entry_cost`, `frame_gas_cap`, `tier2_base`, `tier2_per_byte`, `tier2_max_bytecode_len`, `tier2_compile`) from the `ExecutionConfig` of the `Evm`, and this crate reads its resource fields (`worker_count`, `worker_queue_capacity`, `max_pending_jobs`, `code_cache_bytes`, `idle_evict`, `eviction_sweep_interval`, `compile_timeout`, `sync_compile_timeout`) from `RuntimeConfig::tier`. Build the `Evm` and the `RuntimeConfig` from the same value. `TierConfig::reth()` and `TierConfig::tempo()` are presets, and every field is public. Compiler options stay in `RuntimeConfig`.

`JitInterpreterRunner` runs the compiled code of a frame:

- A bytecode that holds compiled code of this backend and the frame's spec calls it, without hashing the code or reading the backend.
- A bytecode below the tier-2 threshold, over the length limit, or that failed to compile returns to the interpreter at once.
- A hot bytecode reads the backend by code hash, which fills its slot if the code is compiled. If not, it asks the backend once with `JitBackend::compile_jit`, which never blocks, and goes on in the interpreter. With `Tier2Compile::Blocking`, the frame waits for the compilation instead.

`JitBackend::status` reports the resident program, or whether a request is pending, failed or unknown. The backend advances an epoch on each eviction sweep, and runners store it into the programs they run, so idle eviction needs no per-frame event. Bytecode keeps the compiled code it holds after the backend evicts it, until the bytecode drops.

## Custom hosts

Set `RuntimeConfig::host` to `HostConfig::for_types::<T>()` before creating a backend for a custom `EvmTypesHost`. This selects the concrete message layout and monomorphized host builtins. A runner checks the host type, the active gas schedule and the opcode table before executing compiled code; a mismatch falls back to the interpreter. `for_types` expects the base opcode table.

A host with its own opcode table uses `HostConfig::for_config::<T>(&execution_config)`. Compiled code then charges the table's static gas and runs the host's own instruction for overridden `SLOAD`, `SSTORE`, `TLOAD`, `TSTORE`, `BALANCE`, `EXTCODESIZE`, `EXTCODECOPY`, `EXTCODEHASH`, `BLOCKHASH`, `SELFBALANCE` and `LOG0` to `LOG4`. An override must keep the opcode's stack effect, must not shrink memory and must not change the program counter; compiled code halts with a fatal error if it does. A contract that uses an opcode the host adds, or overrides any other opcode, stays on the interpreter. The backend serves only frames whose execution config has the same opcode table.

Chains with custom opcode semantics can replace the builtin resolver with unsafe `HostConfig::with_resolver`. The resolver must preserve each builtin's C ABI and use the same host type as the configuration. Configure matching gas parameters as well. Custom hosts support in-process and out-of-process JIT, without persistent artifact storage or AOT: function pointers and custom layouts are process-local. An out-of-process helper compiles against the host's layout and opcode table, which the runtime sends at startup, and the runtime links the compiled object's builtins to the addresses of the host type.
