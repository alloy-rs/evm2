# evm2-jit-synth

Fast, correct-by-construction x86-64 JIT backend for `evm2-jit` combining:

- **Denotational semantics** (`semantics.rs`): executable arbitrary-width bitvector semantics for every IR operator and target x86-64 instruction, plus a JitSynth state-refinement relation.
- **Acyclic e-graph optimizer** (`aegraph.rs`): linear-time single-pass SSA GVN, e-class unions, and verified algebraic rewrite rules (inspired by Cranelift's aegraph).
- **JitSynth + ISLE instruction selector** (`isle.rs`, `jitsynth.rs`): declarative term-rewriting lowering rules (with native 4-limb `i256` and 3-limb `i160` carry-chain lowering) verified against the denotational semantics, plus an enumerative mini-compiler synthesizer.
- **Linear-time register allocator + symbolic checker** (`regalloc.rs`, `regalloc_checker.rs`): `regalloc2`-inspired fastalloc with callee-saved hot-value pinning, parallel-copy cycle breaking, and a symbolic dataflow checker that translation-validates every allocation.
- **Direct x86-64 machine code emitter** (`x64_emit.rs`, `jit_mem.rs`): zero-LLVM, W^X `mmap`/`mprotect` code generation.
