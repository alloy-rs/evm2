# evm2 fuzzer

By default, the fuzzer compares revm and the evm2 interpreter. Each backend
builds an `Outcome` from all transaction receipts. Equality checks each receipt's
success, revert or halt category, gas used after refunds and the floor, return
or revert data, ordered logs, normalized error, and account and storage changes.
The summary uses the last receipt and concatenates logs from all receipts.
The revm comparison groups reverts and halts and does not check refunds separately.

Run generated cases:

```sh
cargo run -q -p evm2-cli -- fuzzer --seed 1 --cases 100000 -j 0
```

Run by duration with a random seed:

```sh
cargo run -q -p evm2-cli -- fuzzer --duration 5m -j 0
```

`-j`/`--threads` controls worker threads. `0` uses logical cores. The fuzzer
prints the seed for replayability.

Force an evm2 dispatch backend with `EVM2_DISPATCH_BACKEND`:

```sh
EVM2_DISPATCH_BACKEND=packed cargo run -q -p evm2-cli -- fuzzer --duration 1m -j 0
```

Accepted backends are `auto`, `tco`, `match`, `packed`, and `unpacked`.

## LLVM JIT

Build with LLVM 23 and select the comparison for generation, replay, corpus or
minimization. Add `,revm` for a three-way run. Use `--backends evm2` alone
to time generation and interpretation.

```sh
cargo run -p evm2-cli --features jit -- fuzzer --backends evm2,evm2-jit --seed 1 --cases 100 --control-flow-weight 100
cargo run -p evm2-cli --features jit -- fuzzer --backends evm2,evm2-jit corpus crates/cli/fuzzer/corpus/failures
```

Each worker owns one blocking runtime. The JIT comparison also checks every
evm2 transaction result, including the exact stop reason, created address,
gas before refunds, state gas, refund, intrinsic gas and gas floor. The compiler
can report a different exceptional halt when it checks stack or gas for a whole
section. Inspect the receipts to distinguish those differences from state changes.

A runtime fallback marks the case as uncompiled and fails the run after the
summary. A case with no compiled lookup, such as a rejected transaction, is
counted separately. Neither counts as a completed comparison or a reproducer.
Replay requires every case to compile.

`--control-flow-weight` selects a percentage of cases from 0 to 100. Zero keeps
the original seed stream. Selected cases start with a call to the target and
favor Amsterdam to exercise relative stack operations. The bytecode counts
include dead code and exclude immediate bytes. Backward jumps count direct
PUSH1 or PUSH2 destinations at earlier JUMPDEST instructions.

## Corpus and replay

Failing generated cases are written to:

```text
crates/cli/fuzzer/corpus/failures/
```

Replay one saved case:

```sh
cargo run -q -p evm2-cli -- fuzzer replay crates/cli/fuzzer/corpus/failures/case-....json
```

Replay every JSON case in a corpus directory:

```sh
cargo run -q -p evm2-cli -- fuzzer corpus crates/cli/fuzzer/corpus/failures
```

Minimize a reproducing case:

```sh
cargo run -q -p evm2-cli -- fuzzer minimize crates/cli/fuzzer/corpus/failures/case-....json
```

## Coverage report

Generate an HTML coverage report from fuzzer execution, excluding the fuzzer
module itself:

```sh
./scripts/fuzzer_coverage.py --duration 3m -j 0 --open
```

For a smaller report:

```sh
./scripts/fuzzer_coverage.py --cases 1000 --backend packed --open
```

Use `--all-backends` to merge coverage from all explicit dispatch backends.
