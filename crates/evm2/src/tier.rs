//! Tiered execution.
//!
//! Every [`Bytecode`](crate::bytecode::Bytecode) runs in one of three tiers:
//!
//! - Tier 0 is the interpreter.
//! - Tier 1 is the interpreter on a rewritten copy of the code in which each site of a fixed set of
//!   opcode sequences starts with a reserved *super opcode* byte. The super opcode runs the whole
//!   sequence in one dispatch.
//! - Tier 2 is compiled code that an [`InterpreterRunner`](crate::InterpreterRunner) installs in
//!   the bytecode.
//!
//! A bytecode counts the work of its frames in a hotness counter, and the [`TierConfig`] of the
//! execution config says how much hotness each tier takes. Tiers change only when a frame starts.

use crate::{EvmTypesHost, OpcodeConfig, interpreter::op};
use alloc::{boxed::Box, vec::Vec};
use core::time::Duration;

/// How tier 2 compiles code that became hot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tier2Compile {
    /// A frame asks for the compilation and goes on in the interpreter. A worker thread compiles
    /// the code, and later frames run it.
    #[default]
    Background,
    /// A frame waits for the compilation and runs the compiled code. For tests and debugging.
    Blocking,
}

/// Every knob of the tiers.
///
/// A frame adds [`entry_cost`](Self::entry_cost) plus the gas it spent, at most
/// [`frame_gas_cap`](Self::frame_gas_cap), to the hotness of its bytecode when it exits. Frames
/// start on the tier-1 copy at [`tier1_threshold`](Self::tier1_threshold), and ask for tier 2 at
/// `tier2_base` plus `tier2_per_byte` for each byte of the bytecode.
///
/// The policy fields are read by `evm2`, and the resource fields by the JIT runtime that compiles
/// tier 2, so one value configures both. [`reth`](Self::reth) and [`tempo`](Self::tempo) are
/// starting points for the two clients, not tuned optima.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierConfig {
    /// Whether frames run the tier-1 copy of hot bytecode.
    ///
    /// Tier 1 assumes that instructions move the program counter only past their own immediates,
    /// or to a valid jump destination, as the base opcodes do. A config whose handlers move it
    /// elsewhere, such as into the data of a `PUSH`, turns tier 1 off.
    pub tier1_enabled: bool,
    /// Whether frames run tier 1 under an opcode config that adds opcodes, which the base specs
    /// leave undefined. The copy is built by walking the code with the instruction lengths of the
    /// base opcodes, so setting this asserts that every added opcode reads no immediate bytes
    /// after itself, and that every override keeps the immediates of its opcode. Without it, a
    /// config that adds opcodes runs tier 0.
    pub tier1_added_opcodes: bool,
    /// Whether hot bytecode is compiled for tier 2. The runner that runs compiled code must be
    /// set on the EVM as well.
    pub tier2_enabled: bool,
    /// What each frame adds to the hotness of its bytecode, in gas, whatever it spends.
    pub entry_cost: u32,
    /// The most gas that one frame adds to the hotness, so a frame that spends its gas on storage
    /// or on its callees does not promote the code alone.
    pub frame_gas_cap: u32,
    /// The hotness at which a frame runs the tier-1 copy of empty bytecode, in gas. One entry cost
    /// is the second entry, since the first one adds at least that. Zero makes every entry tier 1.
    pub tier1_threshold: u32,
    /// What each byte of bytecode adds to the tier-1 threshold, in gas, since building the copy
    /// costs time in proportion to the bytecode: about 1.7 ns per byte, measured on the build of a
    /// 20 KB contract.
    ///
    /// The `evm` bench measured the first run of its 31 transactions, on bytecode that no tier has
    /// counted, against the interpreter alone, as a geometric mean over the cases (the worst case
    /// in brackets). Zero, the second entry whatever the length, took 1.13 (2.94), 4 took 1.05
    /// (1.71) and 16 took 1.00 (1.04), which is the noise of the bench. 64 and 256 took 1.01. The
    /// repeated runs of the same bytecode took 0.93 to 0.96 of the time of the interpreter at
    /// every value, so the knob only delays promotion.
    pub tier1_per_byte: u32,
    /// The tier-2 threshold of empty bytecode, in gas.
    pub tier2_base: u32,
    /// What each byte of bytecode adds to the tier-2 threshold, in gas.
    pub tier2_per_byte: u32,
    /// The hotness above which a frame adds nothing. Zero derives it: the highest threshold that
    /// applies to the bytecode, where the hotness saturates at [`u32::MAX`] so that a hot bytecode
    /// costs frames one load.
    pub max_hotness: u32,
    /// The longest bytecode that tier 2 compiles, in bytes. Zero is no limit.
    pub tier2_max_bytecode_len: u32,
    /// Whether a frame that asks for tier 2 waits for it.
    pub tier2_compile: Tier2Compile,
    /// The number of threads that compile tier 2. Zero derives it from the CPU count as
    /// `clamp(ceil(cpus / 2), 1, 4)`.
    pub worker_count: usize,
    /// The number of compile jobs that each worker queues.
    pub worker_queue_capacity: usize,
    /// The most compile jobs in flight. Requests above it are dropped.
    pub max_pending_jobs: usize,
    /// The most compiled code that the runtime keeps resident, in bytes. Zero is no limit. When
    /// the code exceeds it, the least recently used programs are evicted.
    pub code_cache_bytes: usize,
    /// How long a resident program may go unused before the runtime evicts it, or `None` to keep
    /// it. Recency has the resolution of the sweep interval.
    ///
    /// Bytecode that holds compiled code keeps it alive after the runtime evicts it, until the
    /// bytecode drops.
    pub idle_evict: Option<Duration>,
    /// How often the runtime sweeps for programs to evict, and the length of one recency epoch.
    pub eviction_sweep_interval: Duration,
    /// How long a compile job may run in a helper process before the runtime kills the process.
    pub compile_timeout: Duration,
    /// How long a caller waits for a compile job that it needs, as in
    /// [`Tier2Compile::Blocking`].
    pub sync_compile_timeout: Duration,
}

impl TierConfig {
    /// The config for `reth`, which also serves as the [default](Default).
    ///
    /// - `entry_cost`: Wasm's 1000 per call in V8's tier-up, so small contracts that run often
    ///   still promote.
    /// - `frame_gas_cap`: about four cold `SSTORE` sets of 22,100 gas, so storage gas alone does
    ///   not promote code. Not yet swept.
    /// - `tier1_threshold`: one entry cost, the second entry, like CPython's specialization of the
    ///   second execution.
    /// - `tier1_per_byte`: 16 gas, the lowest value that left the first run of the `evm` bench
    ///   contracts within its noise.
    /// - `tier2_base` and `tier2_per_byte`: Monad's compile rule, `10 KiB + 32` gas per byte, which
    ///   is about eight frames of 20,000 to 50,000 gas for a 10 KB contract, the 8 misses that
    ///   reth's JIT used.
    /// - `tier2_max_bytecode_len`: no limit, like `--jit.max-bytecode-len`.
    /// - `worker_count`: the runtime's earlier default.
    /// - `worker_queue_capacity`, `eviction_sweep_interval`, `compile_timeout` and
    ///   `sync_compile_timeout`: the runtime's earlier defaults.
    /// - `max_pending_jobs`, `code_cache_bytes` and `idle_evict`: reth's `--jit.max-pending-jobs`,
    ///   `--jit.code-cache-bytes` and `--jit.idle-evict-duration` defaults.
    pub const fn reth() -> Self {
        Self {
            tier1_enabled: true,
            tier1_added_opcodes: false,
            tier2_enabled: true,
            entry_cost: 1_000,
            frame_gas_cap: 100_000,
            tier1_threshold: 1_000,
            tier1_per_byte: 16,
            tier2_base: 10_240,
            tier2_per_byte: 32,
            max_hotness: 0,
            tier2_max_bytecode_len: 0,
            tier2_compile: Tier2Compile::Background,
            worker_count: 0,
            worker_queue_capacity: 64,
            max_pending_jobs: 2_048,
            code_cache_bytes: 1 << 30,
            idle_evict: Some(Duration::from_secs(60 * 60)),
            eviction_sweep_interval: Duration::from_secs(60),
            compile_timeout: Duration::from_secs(5),
            sync_compile_timeout: Duration::from_secs(30),
        }
    }

    /// The config for `tempo`.
    ///
    /// - `tier1_added_opcodes`: on, since `MILLISTIMESTAMP`, the opcode that tempo adds, has no
    ///   immediates.
    /// - `entry_cost`: one cold `CALL`, 2,600 gas, since the zone portal proxies that clones of
    ///   ERC-1167 enter often spend little gas.
    /// - `frame_gas_cap`: 300,000 gas, just above the 250,000 gas of one slot creation under
    ///   TIP-1000, so a 968,000 gas portal settlement counts as 300,000.
    /// - `tier1_per_byte`: that of [`reth`](Self::reth).
    /// - `tier2_base`: 2,000,000 gas, about seven capped frames for a 45 byte proxy.
    /// - `tier2_per_byte`: 200 gas, so the 28,284 byte ZonePortal needs about 7.7 million gas, a
    ///   few blocks of the 30 million gas general lane.
    /// - `tier2_max_bytecode_len`: 32 KiB, which covers the ZonePortal, the hottest bytecode; the
    ///   24 KiB of Ethereum would exclude it.
    /// - `worker_count`: 2, since the 8 core minimum validators also build, prewarm and compute the
    ///   state root within 550 ms blocks.
    /// - `max_pending_jobs`: 256, since the hot set is a few dozen contracts.
    /// - `code_cache_bytes`: 128 MiB of the 16 GB that a validator has at least. The ratio of
    ///   compiled code to bytecode is not measured.
    /// - `idle_evict`: 15 minutes, about 1,600 blocks, which clears spam from a stable hot set.
    /// - The other fields are those of [`reth`](Self::reth).
    pub const fn tempo() -> Self {
        Self {
            tier1_added_opcodes: true,
            entry_cost: 2_600,
            frame_gas_cap: 300_000,
            tier1_threshold: 2_600,
            tier2_base: 2_000_000,
            tier2_per_byte: 200,
            tier2_max_bytecode_len: 32 * 1024,
            worker_count: 2,
            max_pending_jobs: 256,
            code_cache_bytes: 128 << 20,
            idle_evict: Some(Duration::from_secs(15 * 60)),
            ..Self::reth()
        }
    }

    /// Returns a config that runs every frame on the tier-1 copy and compiles every bytecode on its
    /// first frame, which waits for the compilation, for tests and debugging.
    pub const fn eager() -> Self {
        Self {
            tier1_threshold: 0,
            tier1_per_byte: 0,
            tier2_base: 0,
            tier2_per_byte: 0,
            tier2_max_bytecode_len: 0,
            tier2_compile: Tier2Compile::Blocking,
            ..Self::reth()
        }
    }

    /// Returns whether a frame that asks for tier 2 waits for it.
    #[inline]
    pub(crate) const fn is_blocking(&self) -> bool {
        matches!(self.tier2_compile, Tier2Compile::Blocking)
    }

    /// Returns the hotness at which frames run the tier-1 copy of bytecode of `len` bytes.
    #[inline]
    pub(crate) const fn tier1_threshold_for(&self, len: usize) -> u32 {
        self.tier1_threshold.saturating_add(self.tier1_per_byte.saturating_mul(clamp_len(len)))
    }

    /// Returns the hotness at which bytecode of `len` bytes is compiled.
    #[inline]
    pub(crate) const fn tier2_threshold(&self, len: usize) -> u32 {
        self.tier2_base.saturating_add(self.tier2_per_byte.saturating_mul(clamp_len(len)))
    }

    /// Returns whether bytecode of `len` bytes is within the length limit of tier 2, which empty
    /// bytecode never is.
    #[inline]
    pub(crate) const fn tier2_fits(&self, len: usize) -> bool {
        len != 0
            && (self.tier2_max_bytecode_len == 0 || len <= self.tier2_max_bytecode_len as usize)
    }

    /// Returns whether tier 2 is on and compiles bytecode of `len` bytes.
    #[inline]
    pub(crate) const fn tier2_applies(&self, len: usize) -> bool {
        self.tier2_enabled && self.tier2_fits(len)
    }

    /// Returns the hotness above which a frame adds nothing.
    #[inline]
    pub(crate) const fn hotness_cap(&self, len: usize) -> u32 {
        if self.max_hotness != 0 {
            return self.max_hotness;
        }
        let mut cap = 0;
        if self.tier1_enabled {
            cap = self.tier1_threshold_for(len);
        }
        if self.tier2_applies(len) {
            let tier2 = self.tier2_threshold(len);
            if tier2 > cap {
                cap = tier2;
            }
        }
        if cap == u32::MAX { u32::MAX - 1 } else { cap }
    }

    /// Returns the hotness that a frame adds when it exits having spent `gas`.
    #[inline]
    pub(crate) const fn frame_charge(&self, gas: u64) -> u32 {
        let gas = if gas > self.frame_gas_cap as u64 { self.frame_gas_cap } else { gas as u32 };
        self.entry_cost.saturating_add(gas)
    }
}

/// Returns `len` as a `u32`, saturating.
const fn clamp_len(len: usize) -> u32 {
    if len > u32::MAX as usize { u32::MAX } else { len as u32 }
}

impl Default for TierConfig {
    #[inline]
    fn default() -> Self {
        Self::reth()
    }
}

/// The tier-1 copy of a bytecode.
#[derive(Debug)]
pub(crate) struct Tier1Code {
    /// The padded code with the super opcodes in place, or empty if the code has no site.
    pub(crate) bytes: Box<[u8]>,
    /// The patterns the copy uses, and whether it follows the immediates of `DUPN` and its kin.
    pub(crate) mask: u16,
}

impl Tier1Code {
    /// Returns whether a config with the mask `config` can run this copy.
    #[inline]
    pub(crate) const fn usable_with(&self, config: u16) -> bool {
        self.mask & !config == 0 && (self.mask ^ config) & DUPN_BIT == 0
    }
}

/// Calls `$m` with the patterns of opcodes that tier 1 fuses.
///
/// The patterns are no prefix of one another, and a pattern may hold any opcode that has no effect
/// beyond the stack, memory, gas and the program counter. The first opcode of a site is replaced
/// by the super opcode of its pattern.
macro_rules! for_each_super_pattern {
    ($m:ident) => {
        $m! {
            0 => [PUSH1, JUMP],
            1 => [PUSH2, JUMP],
            2 => [PUSH1, JUMPI],
            3 => [PUSH2, JUMPI],
            4 => [ISZERO, PUSH2, JUMPI],
            5 => [LT, ISZERO, PUSH2, JUMPI],
            6 => [DUP1, PUSH4, EQ, PUSH2, JUMPI],
            7 => [DUP1, PUSH4, GT, PUSH2, JUMPI],
            8 => [POP, POP],
        }
    };
}
pub(crate) use for_each_super_pattern;

macro_rules! super_patterns {
    ($($idx:literal => [$($op:ident),+],)*) => {
        &[$(&[$(op::$op),+]),*]
    };
}

/// The opcode sequences that tier 1 fuses, indexed by their super opcode minus [`SUPER_BASE`].
pub(crate) const PATTERNS: &[&[u8]] = for_each_super_pattern!(super_patterns);

/// The first super opcode, an opcode that no fork defines.
pub(crate) const SUPER_BASE: u8 = 0x21;

/// The opcode that replaces a super opcode byte that is not the start of a site.
///
/// It is undefined, like the super opcodes, so it halts the frame as the original byte does.
pub(crate) const SINK: u8 = 0x2f;

/// The bit of a tier-1 mask that tells the code follows the immediates of `DUPN`, `SWAPN` and
/// `EXCHANGE`, which only the specs that define them have.
const DUPN_BIT: u16 = 1 << 15;

/// The patterns that start with each opcode, as a mask, so that the walk over the code skips an
/// instruction that starts none with one load.
const HEADS: [u16; 256] = {
    let mut heads = [0; 256];
    let mut i = 0;
    while i < PATTERNS.len() {
        heads[PATTERNS[i][0] as usize] |= 1 << i;
        i += 1;
    }
    heads
};

const _: () = {
    assert!(PATTERNS.len() < 16);
    assert!(SUPER_BASE as usize + PATTERNS.len() <= SINK as usize);
    let mut i = 0;
    while i < PATTERNS.len() {
        assert!(PATTERNS[i].len() >= 2);
        let mut j = 0;
        while j < PATTERNS.len() {
            // No pattern is a prefix of another, so the order of the patterns does not matter.
            assert!(i == j || !has_prefix(PATTERNS[j], PATTERNS[i]));
            j += 1;
        }
        i += 1;
    }
};

const fn has_prefix(ops: &[u8], prefix: &[u8]) -> bool {
    if ops.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if ops[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns whether `opcode` is a super opcode.
#[inline(always)]
pub(crate) const fn is_super(opcode: u8) -> bool {
    opcode.wrapping_sub(SUPER_BASE) < PATTERNS.len() as u8
}

/// Returns the patterns that a config with `opcode_config` fuses, as a mask with bit `i` set for
/// pattern `i`, and the bit of the immediates of `DUPN`.
///
/// The mask is zero if the config defines a super opcode or [`SINK`], since the frame would run
/// that opcode where the tier-1 copy holds a super opcode. A pattern is off if the config does not
/// define one of its opcodes or replaced the instruction of one.
pub(crate) const fn mask<T: EvmTypesHost>(opcode_config: &OpcodeConfig<T>) -> u16 {
    let mut i = 0;
    while i < PATTERNS.len() {
        if opcode_config.is_defined(SUPER_BASE + i as u8) {
            return 0;
        }
        i += 1;
    }
    if opcode_config.is_defined(SINK) {
        return 0;
    }
    let mut mask = 0;
    let mut i = 0;
    while i < PATTERNS.len() {
        let pattern = PATTERNS[i];
        let mut on = true;
        let mut j = 0;
        while j < pattern.len() {
            on &= opcode_config.is_defined(pattern[j]) && !opcode_config.is_custom(pattern[j]);
            j += 1;
        }
        if on {
            mask |= 1 << i;
        }
        i += 1;
    }
    if mask != 0 && opcode_config.is_defined(op::DUPN) {
        mask |= DUPN_BIT;
    }
    mask
}

/// Builds the tier-1 copy of `code`, the padded bytecode whose first `len` bytes are the code, for
/// a config with `mask`.
///
/// Walks the code by instruction, so the immediates of `PUSH`, and of `DUPN` and its kin where
/// `mask` says so, are never rewritten. Each site of a pattern in `mask` loses its first opcode to
/// the pattern's super opcode, and a super opcode that starts no site becomes [`SINK`].
pub(crate) fn build(code: &[u8], len: usize, mask: u16) -> Tier1Code {
    let dupn = mask & DUPN_BIT != 0;
    let mut bytes = Vec::new();
    let mut used = 0;
    let mut pc = 0;
    while pc < len {
        let opcode = code[pc];
        // The jump table scans the immediate of these as an opcode, so a jump can enter the code
        // where the walk sees data, and run an undefined byte that the copy did not sink. A
        // bytecode that has them stays on tier 0.
        if dupn && matches!(opcode, op::DUPN | op::SWAPN | op::EXCHANGE) {
            return Tier1Code { bytes: Box::default(), mask: mask & DUPN_BIT };
        }
        if HEADS[opcode as usize] & mask != 0
            && let Some((pattern, site_len)) = find_site(code, pc, len, mask, dupn)
        {
            if bytes.is_empty() {
                bytes.extend_from_slice(code);
            }
            bytes[pc] = SUPER_BASE + pattern as u8;
            used |= 1 << pattern;
            pc += site_len;
            continue;
        }
        if is_super(opcode) {
            if bytes.is_empty() {
                bytes.extend_from_slice(code);
            }
            bytes[pc] = SINK;
        }
        pc += instruction_len(opcode, dupn);
    }
    // Without a site the copy differs from the code only where the code halts.
    if used == 0 {
        bytes.clear();
    }
    Tier1Code { bytes: bytes.into_boxed_slice(), mask: used | (mask & DUPN_BIT) }
}

/// Returns the pattern that matches at `pc` and the length of its site.
fn find_site(code: &[u8], pc: usize, len: usize, mask: u16, dupn: bool) -> Option<(usize, usize)> {
    let mut candidates = HEADS[code[pc] as usize] & mask;
    'patterns: while candidates != 0 {
        let index = candidates.trailing_zeros() as usize;
        candidates &= candidates - 1;
        let mut end = pc;
        for &opcode in PATTERNS[index] {
            if end >= len || code[end] != opcode {
                continue 'patterns;
            }
            end += instruction_len(opcode, dupn);
        }
        if end <= len {
            return Some((index, end - pc));
        }
    }
    None
}

/// Returns the length of the instruction that starts with `opcode`.
const fn instruction_len(opcode: u8, dupn: bool) -> usize {
    match opcode {
        op::PUSH1..=op::PUSH32 => (opcode - op::PUSH1 + 2) as usize,
        op::DUPN | op::SWAPN | op::EXCHANGE if dupn => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BaseEvmConfig, BaseEvmConfigSelector, EvmConfig, ExecutionConfig, NoopInspector, SpecId,
        bytecode::Bytecode,
        interpreter::{InstrStop, Interpreter, Message, Word},
        jit_glue::{CompiledEntry, Tier2State},
        test_utils::{TestHost, TestTypes, legacy_bytecode, push, test_message},
        utils::WordExt,
    };
    use alloc::{sync::Arc, vec};
    use evm2_macros::instruction;

    const ALWAYS: TierConfig =
        TierConfig { tier1_threshold: 0, tier1_per_byte: 0, ..TierConfig::reth() };
    const NEVER: TierConfig = TierConfig { tier1_enabled: false, ..TierConfig::reth() };

    /// Everything a frame leaves for the caller to observe.
    #[derive(Debug, PartialEq, Eq)]
    struct Outcome {
        stop: InstrStop,
        stack: Vec<Word>,
        gas_remaining: u64,
        pc: usize,
        opcode: u8,
    }

    fn host(spec: SpecId, tier: TierConfig) -> TestHost {
        TestHost {
            spec_id: spec,
            execution_config: ExecutionConfig::for_base_spec::<BaseEvmConfigSelector>(spec)
                .with_tier(tier),
            ..TestHost::default()
        }
    }

    /// Runs `code` once and returns the outcome and whether the frame ran the tier-1 copy.
    fn run(code: &Bytecode, host: &mut TestHost, gas_limit: u64) -> (Outcome, bool) {
        let message = Message::<TestTypes> { code: code.clone(), gas_limit, ..test_message() };
        let mut interp = Interpreter::<TestTypes>::new(&message);
        let stop = interp.run(host).unwrap();
        let outcome = Outcome {
            stop,
            stack: interp.stack().to_vec(),
            gas_remaining: interp.gas().remaining(),
            pc: interp.pc(),
            opcode: interp.opcode(),
        };
        (outcome, interp.is_tier1())
    }

    /// Runs `code` on a fresh bytecode in tier 0 and in tier 1, and asserts the outcomes agree and
    /// that the second one used a site.
    #[track_caller]
    fn assert_tiers_agree(code: &[u8], spec: SpecId, gas_limit: u64) -> Outcome {
        let (plain, plain_tier1) = run(&legacy_bytecode(code), &mut host(spec, NEVER), gas_limit);
        let (fused, fused_tier1) = run(&legacy_bytecode(code), &mut host(spec, ALWAYS), gas_limit);
        assert!(!plain_tier1);
        assert!(fused_tier1, "no site in {code:02x?}");
        assert_eq!(plain, fused, "code {code:02x?}, gas {gas_limit}, {spec:?}");
        plain
    }

    /// The stack contents that the programs run on, each from the bottom up.
    const PRELUDES: &[&[u64]] = &[
        &[],
        &[0],
        &[1],
        &[1, 2],
        &[2, 1],
        &[2, 2],
        &[1, 2, 3],
        &[0x0102_0304],
        &[0x0102_0304, 0x0102_0304],
    ];

    fn prelude_code(values: &[u64]) -> Vec<u8> {
        let mut code = Vec::new();
        for &value in values {
            push(&mut code, value);
        }
        code
    }

    /// One program per pattern, in the order of the patterns, each run after `base` bytes of
    /// prelude. Every jump goes to the `JUMPDEST` in the program, and the code before it halts.
    fn programs(base: usize) -> Vec<Vec<u8>> {
        let at = |offset: usize| (base + offset) as u8;
        let tail = [op::PUSH1, 9, op::STOP];
        let program = |site: &[u8]| [site, &[op::STOP, op::JUMPDEST], &tail[..]].concat();
        vec![
            // PUSH1 JUMP.
            [&[op::PUSH1, at(4), op::JUMP, op::INVALID, op::JUMPDEST][..], &tail].concat(),
            // PUSH2 JUMP.
            [&[op::PUSH2, 0, at(5), op::JUMP, op::INVALID, op::JUMPDEST][..], &tail].concat(),
            // PUSH1 JUMPI.
            program(&[op::PUSH1, at(4), op::JUMPI]),
            // PUSH2 JUMPI.
            program(&[op::PUSH2, 0, at(5), op::JUMPI]),
            // ISZERO PUSH2 JUMPI.
            program(&[op::ISZERO, op::PUSH2, 0, at(6), op::JUMPI]),
            // LT ISZERO PUSH2 JUMPI.
            program(&[op::LT, op::ISZERO, op::PUSH2, 0, at(7), op::JUMPI]),
            // DUP1 PUSH4 EQ PUSH2 JUMPI.
            program(&[op::DUP1, op::PUSH4, 1, 2, 3, 4, op::EQ, op::PUSH2, 0, at(13), op::JUMPI]),
            // DUP1 PUSH4 GT PUSH2 JUMPI.
            program(&[op::DUP1, op::PUSH4, 1, 2, 3, 4, op::GT, op::PUSH2, 0, at(13), op::JUMPI]),
            // POP POP.
            [&[op::POP, op::POP][..], &tail].concat(),
        ]
    }

    /// Runs every pattern's program on every prelude with every gas limit that makes an
    /// instruction run out of gas, and on every spec for a limit that does not.
    #[test]
    fn sites_match_the_interpreter() {
        assert_eq!(programs(0).len(), PATTERNS.len());
        for prelude in PRELUDES {
            let prelude = prelude_code(prelude);
            for (index, site) in programs(prelude.len()).into_iter().enumerate() {
                let code = [&prelude[..], &site].concat();
                let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 10_000);
                let spent = 10_000 - outcome.gas_remaining;
                for gas_limit in 0..=spent + 1 {
                    assert_tiers_agree(&code, SpecId::OSAKA, gas_limit);
                }
                // The copy holds the super opcode of the pattern where the site starts.
                let bytecode = legacy_bytecode(code.clone());
                let mask = mask(
                    ExecutionConfig::<TestTypes>::for_base_spec::<BaseEvmConfigSelector>(
                        SpecId::OSAKA,
                    )
                    .opcode_config(),
                );
                let copy = bytecode.tier1(mask).unwrap();
                assert!(
                    copy.bytes.contains(&(SUPER_BASE + index as u8)),
                    "pattern {index} unused in {code:02x?}"
                );
            }
        }
    }

    #[test]
    fn sites_match_the_interpreter_on_every_spec() {
        for spec in SpecId::FRONTIER as u32..=SpecId::AMSTERDAM as u32 {
            let spec = SpecId::try_from_u32(spec).unwrap();
            for prelude in [&[1u64, 2][..], &[0, 0], &[0x0102_0304]] {
                let prelude = prelude_code(prelude);
                for site in programs(prelude.len()) {
                    assert_tiers_agree(&[&prelude[..], &site].concat(), spec, 10_000);
                }
            }
        }
    }

    /// A site runs out of stack or room at its own instruction and not before.
    #[test]
    fn sites_overflow_the_stack_like_the_interpreter() {
        for depth in [1022, 1023, 1024] {
            let prelude = vec![op::PUSH0; depth];
            for site in programs(prelude.len().min(250)) {
                let code = [&prelude[..], &site].concat();
                let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 100_000);
                let spent = 100_000 - outcome.gas_remaining;
                for gas_limit in spent.saturating_sub(40)..=spent + 1 {
                    assert_tiers_agree(&code, SpecId::OSAKA, gas_limit);
                }
            }
        }
        // The stack is full: the site's first push overflows.
        let code = [&vec![op::PUSH0; 1024][..], &[op::PUSH2, 0, 0, op::JUMPI]].concat();
        let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 100_000);
        assert_eq!(outcome.stop, InstrStop::StackOverflow);
    }

    #[test]
    fn jumps_to_the_inside_of_a_site_are_invalid() {
        // The second instruction of each site is no `JUMPDEST`, nor is a byte of a push.
        let jump = |target: u8| {
            vec![op::PUSH1, target, op::JUMP, op::PUSH1, 0x5b, op::JUMP, op::JUMPDEST, op::STOP]
        };
        for target in [4, 5, 6] {
            let outcome = assert_tiers_agree(&jump(target), SpecId::OSAKA, 1_000);
            assert_eq!(
                outcome.stop,
                if target == 6 { InstrStop::Stop } else { InstrStop::InvalidJump }
            );
        }
        // A jump to a site is a jump to its super opcode.
        let outcome = assert_tiers_agree(
            &[
                op::PUSH1,
                3,
                op::JUMP,
                op::JUMPDEST,
                op::PUSH1,
                9,
                op::JUMP,
                op::INVALID,
                op::JUMPDEST,
                op::STOP,
            ],
            SpecId::OSAKA,
            1_000,
        );
        assert_eq!(outcome.stop, InstrStop::InvalidJump);
    }

    #[test]
    fn stray_super_opcodes_halt_like_the_original() {
        for stray in [SUPER_BASE, SUPER_BASE + PATTERNS.len() as u8 - 1, SINK] {
            // A site first, so that the frame runs a copy; the stray byte is an instruction that a
            // jump reaches.
            let code = [op::PUSH1, 4, op::JUMP, op::INVALID, op::JUMPDEST, stray, op::STOP];
            let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 1_000);
            assert_eq!(outcome.stop, InstrStop::OpcodeNotFound);

            // The same byte as an immediate is data.
            let code =
                [op::PUSH1, 4, op::JUMP, op::INVALID, op::JUMPDEST, op::PUSH1, stray, op::STOP];
            let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 1_000);
            assert_eq!(outcome.stop, InstrStop::Stop);
            assert_eq!(outcome.stack, [Word::from(stray)]);
        }
    }

    #[test]
    fn pc_opcode_and_pc_instruction_read_the_original() {
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::PC, op::STOP];
        let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 1_000);
        assert_eq!(outcome.stack, [Word::from(4)]);

        // Out of gas at the first instruction of a site leaves the program counter on the super
        // opcode, which reads as the opcode it replaced.
        let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 2);
        assert_eq!(outcome.stop, InstrStop::OutOfGas);
        assert_eq!((outcome.pc, outcome.opcode), (0, op::PUSH1));
    }

    #[test]
    fn set_pc_and_pc_follow_the_copy() {
        let code = legacy_bytecode([op::JUMPDEST, op::PUSH1, 0, op::JUMP]);
        let message = Message::<TestTypes> { code, gas_limit: 100, ..test_message() };
        let mut interp = Interpreter::<TestTypes>::new(&message);
        interp.run(&mut host(SpecId::OSAKA, ALWAYS)).unwrap();
        assert!(interp.is_tier1());
        // Runs until it is out of gas, and shows the bytes of the bytecode.
        assert_eq!(interp.opcode(), interp.original_bytecode_slice()[interp.pc()]);
        interp.set_pc(1);
        assert_eq!((interp.pc(), interp.opcode()), (1, op::PUSH1));
    }

    #[test]
    fn build_rewrites_sites_and_strays_only() {
        let all = mask(
            ExecutionConfig::<TestTypes>::for_base_spec::<BaseEvmConfigSelector>(SpecId::OSAKA)
                .opcode_config(),
        );
        assert_eq!(all & !DUPN_BIT, (1 << PATTERNS.len()) - 1);
        let stray = SUPER_BASE + 1;
        let code = legacy_bytecode([
            op::PUSH1,
            stray, // Data.
            op::POP,
            op::PUSH2,
            op::POP,
            op::POP, // Data that would be a site.
            op::POP,
            op::POP, // Site 8.
            stray,   // Stray.
            op::PUSH1,
            1,
            op::JUMPI, // Site 2.
            op::PUSH1,
            1, // Truncated site.
        ]);
        let copy = build(code.bytes_slice(), code.len(), all);
        assert_eq!(copy.mask, (1 << 8) | (1 << 2) | (all & DUPN_BIT));
        let mut expected = code.bytes_slice().to_vec();
        expected[6] = SUPER_BASE + 8;
        expected[8] = SINK;
        expected[9] = SUPER_BASE + 2;
        assert_eq!(&copy.bytes[..], &expected[..]);
        // Without a site there is no copy.
        let plain = legacy_bytecode([op::PUSH1, 1, op::STOP, stray]);
        assert!(build(plain.bytes_slice(), plain.len(), all).bytes.is_empty());
    }

    #[test]
    fn build_follows_the_immediates_of_dupn() {
        let dupn =
            ExecutionConfig::<TestTypes>::for_base_spec::<BaseEvmConfigSelector>(SpecId::AMSTERDAM);
        let before =
            ExecutionConfig::<TestTypes>::for_base_spec::<BaseEvmConfigSelector>(SpecId::OSAKA);
        let (with, without) = (mask(dupn.opcode_config()), mask(before.opcode_config()));
        assert_eq!(with & DUPN_BIT, DUPN_BIT);
        assert_eq!(without & DUPN_BIT, 0);
        // The immediate of `DUPN` that is `POP`, followed by `POP`, is no site where `DUPN` has
        // one.
        let code = legacy_bytecode([op::DUPN, op::POP, op::POP, op::STOP]);
        assert!(build(code.bytes_slice(), code.len(), with).bytes.is_empty());
        let copy = build(code.bytes_slice(), code.len(), without);
        assert_eq!(copy.bytes[1], SUPER_BASE + 8);
        // A copy follows one convention only.
        assert!(copy.usable_with(without));
        assert!(!copy.usable_with(with));
        assert!(!Tier1Code { bytes: Box::default(), mask: with }.usable_with(without));
    }

    /// A frame that starts away from the first byte may start in the data of a `PUSH`, where the
    /// instructions differ from those that the copy was rewritten along.
    #[test]
    fn a_frame_that_starts_after_the_first_byte_runs_tier_0() {
        let code = legacy_bytecode([op::PUSH1, op::PUSH2, op::PUSH1, 3, op::JUMP, op::JUMPDEST]);
        let message = Message::<TestTypes> { code, gas_limit: 1_000, ..test_message() };
        for (pc, tier1) in [(0, true), (1, false)] {
            let mut tiered = host(SpecId::OSAKA, ALWAYS);
            let mut interp = Interpreter::<TestTypes>::new(&message);
            interp.set_pc(pc);
            let stop = interp.run(&mut tiered).unwrap();
            assert_eq!(interp.is_tier1(), tier1, "pc {pc}");
            let mut plain = host(SpecId::OSAKA, NEVER);
            let mut reference = Interpreter::<TestTypes>::new(&message);
            reference.set_pc(pc);
            assert_eq!(reference.run(&mut plain).unwrap(), stop, "pc {pc}");
            assert_eq!(reference.stack(), interp.stack(), "pc {pc}");
        }
    }

    #[test]
    fn tier1_is_entered_on_the_second_entry() {
        let code = legacy_bytecode([op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::STOP]);
        let mut host = host(SpecId::OSAKA, TierConfig { tier1_per_byte: 0, ..TierConfig::reth() });
        let (first, tier1) = run(&code, &mut host, 1_000);
        assert!(!tier1);
        let spent = 1_000 - first.gas_remaining;
        assert_eq!(code.hotness() as u64, 1_000 + spent);
        let (second, tier1) = run(&code, &mut host, 1_000);
        assert!(tier1);
        assert_eq!(first, second);
        assert_eq!(code.hotness() as u64, 2 * (1_000 + spent));

        // A copy of the bytes is another bytecode that starts cold.
        let fresh = legacy_bytecode(code.original_bytes());
        assert_eq!(fresh.hotness(), 0);
        assert!(!run(&fresh, &mut host, 1_000).1);
        // A clone shares the hotness and the copy.
        assert!(run(&code.clone(), &mut host, 1_000).1);
    }

    #[test]
    fn tier1_threshold_is_inclusive() {
        let code = legacy_bytecode([op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::STOP]);
        let (outcome, _) = run(&code, &mut host(SpecId::OSAKA, NEVER), 1_000);
        let charge = 1_000 + (1_000 - outcome.gas_remaining) as u32;
        let tier =
            TierConfig { tier1_threshold: 2 * charge, tier1_per_byte: 0, ..TierConfig::reth() };
        let mut host = host(SpecId::OSAKA, tier);
        let code = legacy_bytecode(code.original_bytes());
        // Hotness 0, `charge`, then `2 * charge`, which is the threshold.
        assert!(!run(&code, &mut host, 1_000).1);
        assert!(!run(&code, &mut host, 1_000).1);
        assert_eq!(code.hotness(), 2 * charge);
        assert!(run(&code, &mut host, 1_000).1);

        // Tier 1 is off at the largest threshold, whatever the hotness.
        let code = legacy_bytecode(code.original_bytes());
        let mut host = crate::tier::tests::host(SpecId::OSAKA, NEVER);
        for _ in 0..100 {
            assert!(!run(&code, &mut host, 1_000).1);
        }
        assert_eq!(code.hotness(), u32::MAX);
    }

    #[test]
    fn hotness_stops_at_the_cap_and_charges_at_most_the_frame_cap() {
        // A frame that spends far more gas than the frame cap adds the cap.
        let code = legacy_bytecode([
            op::PUSH1,
            3,
            op::JUMP,
            op::JUMPDEST,
            op::GAS,
            op::PUSH1,
            3,
            op::JUMP,
        ]);
        let tier = TierConfig { frame_gas_cap: 10, ..TierConfig::reth() };
        let mut host = host(SpecId::OSAKA, tier);
        let (outcome, _) = run(&code, &mut host, 5_000);
        assert_eq!(outcome.stop, InstrStop::OutOfGas);
        assert_eq!(code.hotness(), 1_000 + 10);

        // Hotness stops at the tier-2 threshold, which grows with the length.
        let cap = tier.tier2_threshold(code.len());
        assert_eq!(cap, 10_240 + 32 * code.len() as u32);
        for _ in 0..cap {
            run(&code, &mut host, 100);
        }
        // The hotness saturates at the highest threshold, which a derived cap makes `u32::MAX`.
        assert_eq!(code.hotness(), u32::MAX);

        // An explicit cap is where the hotness stops.
        let explicit = TierConfig { max_hotness: 5_000, ..tier };
        let mut capped = crate::tier::tests::host(SpecId::OSAKA, explicit);
        let code = legacy_bytecode(code.original_bytes());
        for _ in 0..20 {
            run(&code, &mut capped, 100);
        }
        assert_eq!(code.hotness(), 5_000);

        // Tier 1 stays reachable if its threshold is the higher one.
        let tier =
            TierConfig { tier1_threshold: 1_000_000, tier1_per_byte: 0, ..TierConfig::reth() };
        assert_eq!(tier.hotness_cap(0), 1_000_000);
        assert_eq!(TierConfig { tier2_base: u32::MAX, ..tier }.hotness_cap(1), u32::MAX - 1);
    }

    #[test]
    fn hotness_cap_follows_the_tiers_that_apply() {
        let tier = TierConfig::reth();
        assert_eq!(tier.hotness_cap(100), 10_240 + 3_200);
        // Tier 2 does not apply to code over the limit, nor when it is off.
        let limited = TierConfig { tier2_max_bytecode_len: 99, ..tier };
        assert_eq!(limited.hotness_cap(100), 1_000 + 16 * 100);
        assert_eq!(limited.hotness_cap(99), 10_240 + 99 * 32);
        let off = TierConfig { tier2_enabled: false, ..tier };
        assert_eq!(off.hotness_cap(100), 1_000 + 16 * 100);
        // Nothing counts when no tier applies.
        assert_eq!(TierConfig { tier1_enabled: false, ..off }.hotness_cap(100), 0);
        // An explicit cap wins.
        assert_eq!(TierConfig { max_hotness: 7, ..tier }.hotness_cap(100), 7);
        // Empty code never compiles.
        assert!(!tier.tier2_applies(0));
        assert!(tier.tier2_applies(1));
    }

    #[test]
    fn tier1_threshold_grows_with_the_length() {
        let tier = TierConfig::reth();
        assert_eq!(tier.tier1_threshold_for(0), 1_000);
        assert_eq!(tier.tier1_threshold_for(20_000), 1_000 + 16 * 20_000);
        assert_eq!(
            TierConfig { tier1_per_byte: u32::MAX, ..tier }.tier1_threshold_for(2),
            u32::MAX
        );

        // A frame promotes the code once its hotness reaches the threshold for its length.
        let code = legacy_bytecode([op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::STOP]);
        let (outcome, _) = run(&code, &mut host(SpecId::OSAKA, NEVER), 1_000);
        let charge = 1_000 + (1_000 - outcome.gas_remaining) as u32;
        let tier =
            TierConfig { tier1_threshold: charge, tier1_per_byte: charge, ..TierConfig::reth() };
        let long = legacy_bytecode(code.original_bytes());
        let mut host = host(SpecId::OSAKA, tier);
        // The threshold is `charge * (1 + 5)`: the sixth entry after five charges.
        for entry in 0..6 {
            assert!(!run(&long, &mut host, 1_000).1, "entry {entry}");
        }
        assert!(run(&long, &mut host, 1_000).1);
    }

    #[test]
    fn presets_differ_from_reth_where_documented() {
        assert_eq!(TierConfig::default(), TierConfig::reth());
        let (reth, tempo) = (TierConfig::reth(), TierConfig::tempo());
        assert_eq!((reth.entry_cost, reth.tier2_base, reth.tier2_per_byte), (1_000, 10_240, 32));
        assert_eq!(
            (tempo.entry_cost, tempo.tier2_base, tempo.tier2_per_byte),
            (2_600, 2_000_000, 200)
        );
        assert_eq!(reth.tier1_threshold, reth.entry_cost);
        assert_eq!(tempo.tier1_threshold, tempo.entry_cost);
        // The ZonePortal of tempo is under its length limit and reaches about 7.7 million gas.
        assert!(tempo.tier2_applies(28_284));
        assert!(!tempo.tier2_applies(32 * 1024 + 1));
        assert_eq!(tempo.tier2_threshold(28_284), 2_000_000 + 200 * 28_284);
    }

    #[test]
    fn tier2_state_moves_once_from_idle_to_requested() {
        let code = legacy_bytecode([op::STOP, op::STOP]);
        assert_eq!(code.tier2_state(), Tier2State::Idle);
        assert!(code.request_tier2());
        assert!(!code.request_tier2());
        assert_eq!(code.tier2_state(), Tier2State::Requested);
        code.set_tier2_state(Tier2State::Failed);
        assert_eq!(code.tier2_state(), Tier2State::Failed);
        assert!(!code.request_tier2());
        // A clone shares the state, and a copy of the bytes starts over.
        assert_eq!(code.tier2_state(), Tier2State::Failed);
        assert_eq!(legacy_bytecode(code.original_bytes()).tier2_state(), Tier2State::Idle);
        // Code that never tiers up is failed from the start.
        for never in [Bytecode::new(), Bytecode::new_eip7702(Default::default())] {
            assert_eq!(never.tier2_state(), Tier2State::Failed);
            assert!(!never.request_tier2());
        }
    }

    #[test]
    fn empty_and_delegated_code_never_tier_up() {
        let mut host = host(SpecId::OSAKA, ALWAYS);
        let empty = Bytecode::new();
        assert!(!run(&empty, &mut host, 1_000).1);
        assert_eq!(empty.hotness(), 0);
        assert!(empty.tier1(u16::MAX).is_none());

        let delegated = Bytecode::new_eip7702(Default::default());
        delegated.set_hotness(7);
        assert_eq!(delegated.hotness(), 0);
        assert!(delegated.tier1(u16::MAX).is_none());
        let entry = CompiledEntry::new(0, SpecId::OSAKA, core::ptr::null(), Arc::new(()));
        assert!(delegated.set_compiled(entry).is_err());
        assert!(delegated.compiled().is_none());
    }

    #[test]
    fn inspected_frames_stay_in_tier0_and_count_nothing() {
        let code = legacy_bytecode([op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::STOP]);
        let mut host = host(SpecId::OSAKA, ALWAYS);
        for _ in 0..3 {
            let message =
                Message::<TestTypes> { code: code.clone(), gas_limit: 1_000, ..test_message() };
            let mut interp = Interpreter::<TestTypes>::new(&message);
            assert_eq!(
                interp.run_inspect(&mut host, &mut NoopInspector::default()).unwrap(),
                InstrStop::Stop
            );
            assert!(!interp.is_tier1());
        }
        assert_eq!(code.hotness(), 0);
        assert!(run(&code, &mut host, 1_000).1);
    }

    /// A run on another spec or config than the copy was built for falls back to tier 0.
    #[test]
    fn a_copy_runs_only_under_a_compatible_config() {
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::POP, op::POP, op::STOP];
        let bytecode = legacy_bytecode(code);
        assert!(run(&bytecode, &mut host(SpecId::OSAKA, ALWAYS), 1_000).1);
        // Another spec with the same conventions reuses it.
        assert!(run(&bytecode, &mut host(SpecId::CANCUN, ALWAYS), 1_000).1);
        // One that follows the immediates of `DUPN` does not, and runs in tier 0 with the same
        // result.
        let (outcome, tier1) = run(&bytecode, &mut host(SpecId::AMSTERDAM, ALWAYS), 1_000);
        assert!(!tier1);
        assert_eq!(
            outcome,
            run(&legacy_bytecode(code), &mut host(SpecId::AMSTERDAM, NEVER), 1_000).0
        );

        // A config without the patterns of the copy runs in tier 0 as well.
        let mut custom = host(SpecId::OSAKA, ALWAYS);
        custom.execution_config = ExecutionConfig::for_config::<OverridesPop>().with_tier(ALWAYS);
        let (outcome, tier1) = run(&bytecode, &mut custom, 1_000);
        assert!(!tier1);
        assert_eq!(outcome.stop, InstrStop::Stop);
    }

    /// The jump table reads the immediate of `DUPN` as an opcode, so a jump may enter the code
    /// where the walk of the copy sees the data of a `PUSH`, and run the byte after it.
    #[test]
    fn code_with_dupn_stays_on_tier_zero_where_the_jump_table_disagrees() {
        // The jump table sees `PUSH1 0x61`, then the `JUMPDEST` at 6, then an undefined byte. The
        // walk sees `DUPN 0x60`, then `PUSH2` with the `JUMPDEST` and that byte as data.
        let code = [
            op::PUSH1,
            6,
            op::JUMP,
            op::DUPN,
            op::PUSH1,
            op::PUSH2,
            op::JUMPDEST,
            SUPER_BASE + 8,
            op::STOP,
        ];
        let (outcome, tier1) =
            run(&legacy_bytecode(code), &mut host(SpecId::AMSTERDAM, ALWAYS), 1_000);
        assert!(!tier1);
        assert_eq!(
            outcome,
            run(&legacy_bytecode(code), &mut host(SpecId::AMSTERDAM, NEVER), 1_000).0
        );
        assert_eq!(outcome.stop, InstrStop::OpcodeNotFound);
    }

    /// A pop that needs no stack. The patterns with `POP` are off where it replaces the pop.
    #[instruction(no_stack_preamble, EvmTypes = TestTypes)]
    fn lenient_pop() -> Result {}

    #[instruction(no_stack_preamble, EvmTypes = TestTypes)]
    fn push_seven() -> Result {
        stack.push(Word::from(7))
    }

    /// Pushes the first byte of the code, as an instruction that reads the code would.
    #[instruction(EvmTypes = TestTypes)]
    fn first_code_byte(cx: _) -> out {
        // SAFETY: The code is not empty.
        out.write_u64(unsafe { cx.state.bytecode().code_slice_unchecked(0, 1)[0] } as u64);
    }

    struct ReadsCode;

    impl EvmConfig<TestTypes> for ReadsCode {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_instruction::<first_code_byte>(0x0c, 1);
            config
        };
    }

    struct OverridesPop;

    impl EvmConfig<TestTypes> for OverridesPop {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_instruction::<lenient_pop>(op::POP, 2);
            config
        };
    }

    struct DefinesSuperOpcode;

    impl EvmConfig<TestTypes> for DefinesSuperOpcode {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_instruction::<push_seven>(SUPER_BASE + 3, 1);
            config
        };
    }

    /// A config with a static gas of its own, which the sites must charge.
    struct DearJumpi;

    impl EvmConfig<TestTypes> for DearJumpi {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_static_gas(op::JUMPI, 99);
            config
        };
    }

    struct AddsOpcode;

    impl EvmConfig<TestTypes> for AddsOpcode {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_instruction::<push_seven>(0x0c, 1);
            config
        };
    }

    /// The copy cannot tell where an added opcode has immediates, so a config that adds one runs
    /// tier 0 unless the integrator asserts that it has none.
    #[test]
    fn a_config_that_adds_opcodes_runs_tier_1_only_when_allowed() {
        let allowed = TierConfig { tier1_added_opcodes: true, ..ALWAYS };
        let adds = ExecutionConfig::<TestTypes>::for_config::<AddsOpcode>();
        assert!(!adds.clone().with_tier(ALWAYS).tier1_active);
        assert!(adds.clone().with_tier(allowed).tier1_active);
        // An override adds no opcode.
        assert!(
            ExecutionConfig::<TestTypes>::for_config::<OverridesPop>()
                .with_tier(ALWAYS)
                .tier1_active
        );

        let code = legacy_bytecode([op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::STOP]);
        let mut custom = host(SpecId::OSAKA, ALWAYS);
        custom.execution_config = adds.clone().with_tier(ALWAYS);
        assert!(!run(&code, &mut custom, 1_000).1);
        custom.execution_config = adds.with_tier(allowed);
        assert!(run(&code, &mut custom, 1_000).1);
    }

    /// The view of the bytecode that instructions get shows its own bytes while the frame runs the
    /// copy, so what an instruction reads does not depend on the hotness.
    #[test]
    fn instructions_read_the_bytecode_and_not_the_copy() {
        let tier = TierConfig { tier1_added_opcodes: true, ..ALWAYS };
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, 0x0c, op::PC, op::STOP];
        let mut host = host(SpecId::OSAKA, tier);
        host.execution_config = ExecutionConfig::for_config::<ReadsCode>().with_tier(tier);
        let (outcome, tier1) = run(&legacy_bytecode(code), &mut host, 1_000);
        assert!(tier1);
        assert_eq!(outcome.stack, [Word::from(op::PUSH1), Word::from(5)]);
        host.execution_config = ExecutionConfig::for_config::<ReadsCode>().with_tier(NEVER);
        assert_eq!(run(&legacy_bytecode(code), &mut host, 1_000).0, outcome);
    }

    #[test]
    fn a_custom_config_turns_off_the_patterns_it_changes() {
        let base =
            ExecutionConfig::<TestTypes>::for_config::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
        assert_eq!(base.tier1_mask & !DUPN_BIT, 0x1ff);

        // `POP POP` is the only pattern with `POP`.
        let pop = ExecutionConfig::<TestTypes>::for_config::<OverridesPop>();
        assert_eq!(pop.tier1_mask, base.tier1_mask & !(1 << 8));
        // The instruction that the config set runs where the site was.
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::POP, op::POP, op::PUSH1, 1, op::STOP];
        let mut custom = host(SpecId::OSAKA, ALWAYS);
        custom.execution_config = pop.with_tier(ALWAYS);
        let (outcome, tier1) = run(&legacy_bytecode(code), &mut custom, 1_000);
        assert!(tier1);
        assert_eq!(outcome.stop, InstrStop::Stop);
        assert_eq!(outcome.stack, [Word::from(1)]);
        assert_eq!(1_000 - outcome.gas_remaining, 3 + 8 + 1 + 2 + 2 + 3);

        // A config that defines a super opcode runs it, and runs no copy.
        let defined = ExecutionConfig::<TestTypes>::for_config::<DefinesSuperOpcode>();
        assert_eq!(defined.tier1_mask, 0);
        custom.execution_config = defined.with_tier(ALWAYS);
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, SUPER_BASE + 3, op::STOP];
        let (outcome, tier1) = run(&legacy_bytecode(code), &mut custom, 1_000);
        assert!(!tier1);
        assert_eq!((outcome.stop, outcome.stack), (InstrStop::Stop, vec![Word::from(7)]));
    }

    /// The handler of a super opcode charges the static gas of its own config, and not that of the
    /// table it was inherited from.
    #[test]
    fn sites_charge_the_static_gas_of_their_config() {
        let program =
            [op::PUSH1, 1, op::PUSH2, 0, 7, op::JUMPI, op::INVALID, op::JUMPDEST, op::STOP];
        let mut base = host(SpecId::OSAKA, ALWAYS);
        let (fused, tier1) = run(&legacy_bytecode(program), &mut base, 1_000);
        assert!(tier1);
        let mut dear = host(SpecId::OSAKA, ALWAYS);
        dear.execution_config = ExecutionConfig::for_config::<DearJumpi>().with_tier(ALWAYS);
        let (fused_dear, tier1) = run(&legacy_bytecode(program), &mut dear, 1_000);
        assert!(tier1);
        dear.execution_config = ExecutionConfig::for_config::<DearJumpi>().with_tier(NEVER);
        let (plain_dear, _) = run(&legacy_bytecode(program), &mut dear, 1_000);
        assert_eq!(fused_dear, plain_dear);
        assert_eq!(fused.gas_remaining - fused_dear.gas_remaining, 99 - 10);
    }

    #[test]
    fn sites_cover_the_bytes_that_the_code_hash_does_not() {
        // The copy has the length of the padded code, so a site at the end reads its immediates.
        let code = [op::PUSH1, 0, op::STOP, op::PUSH2, 0, 0, op::JUMPI];
        let bytecode = legacy_bytecode(code);
        let copy = build(bytecode.bytes_slice(), bytecode.len(), 0x1ff);
        assert_eq!(copy.bytes.len(), bytecode.bytes_slice().len());
        assert_eq!(copy.bytes[3], SUPER_BASE + 3);
    }
}
