//! Tiered execution.
//!
//! A [`Bytecode`] runs in one of three ways, which its hotness decides:
//!
//! - The interpreter.
//! - The interpreter on a rewritten copy of the code with *superinstructions*: each site of a fixed
//!   set of opcode sequences starts with a reserved opcode that runs the whole sequence in one
//!   dispatch.
//! - Compiled code that an [`InterpreterRunner`](crate::InterpreterRunner) installs in the
//!   bytecode.
//!
//! A bytecode counts the work of its frames in its [`BytecodeTier`], and the [`TierConfig`] of the
//! execution config says how much hotness each way takes. The way changes only when a frame starts.

use crate::{
    EvmTypesHost, OpcodeConfig, SpecId,
    bytecode::Bytecode,
    interpreter::{Gas, op},
    once_lock::OnceLock,
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    any::Any,
    fmt,
    sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed},
    time::Duration,
};

/// How a frame that asks for compiled code gets it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompileMode {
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
/// start on the copy with superinstructions at
/// [`superinstructions_threshold`](Self::superinstructions_threshold), and ask for compiled code at
/// `compile_threshold` plus `compile_per_byte` for each byte of the bytecode.
///
/// The policy fields are read by `evm2`, and the resource fields by the JIT runtime that compiles
/// the code, so one value configures both. [`reth`](Self::reth) and [`tempo`](Self::tempo) are
/// starting points for the two clients, not tuned optima.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierConfig {
    /// Whether frames run the copy with superinstructions of hot bytecode.
    ///
    /// Superinstructions assume that instructions move the program counter only past their own
    /// immediates, or to a valid jump destination, as the base opcodes do. A config whose handlers
    /// move it elsewhere, such as into the data of a `PUSH`, turns them off.
    pub superinstructions: bool,
    /// Whether frames run superinstructions under an opcode config that adds opcodes, which the
    /// base specs leave undefined. The copy is built by walking the code with the instruction
    /// lengths of the base opcodes, so setting this asserts that every added opcode reads no
    /// immediate bytes after itself, and that every override keeps the immediates of its opcode.
    /// Without it, a config that adds opcodes runs the interpreter alone.
    pub superinstructions_added_opcodes: bool,
    /// Whether hot bytecode is compiled. The runner that runs compiled code must be set on the EVM
    /// as well.
    pub compile: bool,
    /// What each frame adds to the hotness of its bytecode, in gas, whatever it spends.
    pub entry_cost: u32,
    /// The most gas that one frame adds to the hotness, so a frame that spends its gas on storage
    /// or on its callees does not promote the code alone.
    pub frame_gas_cap: u32,
    /// The hotness at which a frame runs the copy with superinstructions of empty bytecode, in
    /// gas. One entry cost is the second entry, since the first one adds at least that. Zero makes
    /// every entry run the copy.
    pub superinstructions_threshold: u32,
    /// What each byte of bytecode adds to the superinstructions threshold, in gas, since building
    /// the copy costs time in proportion to the bytecode: about 1.7 ns per byte, measured on the
    /// build of a 20 KB contract.
    ///
    /// The `evm` bench measured the first run of its 31 transactions, on bytecode that no tier has
    /// counted, against the interpreter alone, as a geometric mean over the cases (the worst case
    /// in brackets). Zero, the second entry whatever the length, took 1.13 (2.94), 4 took 1.05
    /// (1.71) and 16 took 1.00 (1.04), which is the noise of the bench. 64 and 256 took 1.01. The
    /// repeated runs of the same bytecode took 0.93 to 0.96 of the time of the interpreter at
    /// every value, so the knob only delays promotion.
    pub superinstructions_per_byte: u32,
    /// The compile threshold of empty bytecode, in gas.
    pub compile_threshold: u32,
    /// What each byte of bytecode adds to the compile threshold, in gas.
    pub compile_per_byte: u32,
    /// The hotness above which a frame adds nothing. Zero derives it: the highest threshold that
    /// applies to the bytecode, where the hotness saturates at [`u32::MAX`] so that a hot bytecode
    /// costs frames one load.
    pub max_hotness: u32,
    /// The longest bytecode that is compiled, in bytes. Zero is no limit.
    pub compile_max_bytecode_len: u32,
    /// Whether a frame that asks for compiled code waits for it.
    pub compile_mode: CompileMode,
    /// The number of threads that compile. Zero derives it from the CPU count as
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
    /// How long a caller waits for a compile job that it needs, as in [`CompileMode::Blocking`].
    pub sync_compile_timeout: Duration,
}

impl TierConfig {
    /// The config for `reth`, which also serves as the [default](Default).
    ///
    /// - `entry_cost`: Wasm's 1000 per call in V8's tier-up, so small contracts that run often
    ///   still promote.
    /// - `frame_gas_cap`: about four cold `SSTORE` sets of 22,100 gas, so storage gas alone does
    ///   not promote code. Not yet swept.
    /// - `superinstructions_threshold`: one entry cost, the second entry, like CPython's
    ///   specialization of the second execution.
    /// - `superinstructions_per_byte`: 16 gas, the lowest value that left the first run of the
    ///   `evm` bench contracts within its noise.
    /// - `compile_threshold` and `compile_per_byte`: Monad's compile rule, `10 KiB + 32` gas per
    ///   byte, which is about eight frames of 20,000 to 50,000 gas for a 10 KB contract, the 8
    ///   misses that reth's JIT used.
    /// - `compile_max_bytecode_len`: no limit, like `--jit.max-bytecode-len`.
    /// - `worker_count`: the runtime's earlier default.
    /// - `worker_queue_capacity`, `eviction_sweep_interval`, `compile_timeout` and
    ///   `sync_compile_timeout`: the runtime's earlier defaults.
    /// - `max_pending_jobs`, `code_cache_bytes` and `idle_evict`: reth's `--jit.max-pending-jobs`,
    ///   `--jit.code-cache-bytes` and `--jit.idle-evict-duration` defaults.
    pub const fn reth() -> Self {
        Self {
            superinstructions: true,
            superinstructions_added_opcodes: false,
            compile: true,
            entry_cost: 1_000,
            frame_gas_cap: 100_000,
            superinstructions_threshold: 1_000,
            superinstructions_per_byte: 16,
            compile_threshold: 10_240,
            compile_per_byte: 32,
            max_hotness: 0,
            compile_max_bytecode_len: 0,
            compile_mode: CompileMode::Background,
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
    /// - `superinstructions_added_opcodes`: on, since `MILLISTIMESTAMP`, the opcode that tempo
    ///   adds, has no immediates.
    /// - `entry_cost`: one cold `CALL`, 2,600 gas, since the zone portal proxies that clones of
    ///   ERC-1167 enter often spend little gas.
    /// - `frame_gas_cap`: 300,000 gas, just above the 250,000 gas of one slot creation under
    ///   TIP-1000, so a 968,000 gas portal settlement counts as 300,000.
    /// - `superinstructions_per_byte`: that of [`reth`](Self::reth).
    /// - `compile_threshold`: 2,000,000 gas, about seven capped frames for a 45 byte proxy.
    /// - `compile_per_byte`: 200 gas, so the 28,284 byte ZonePortal needs about 7.7 million gas, a
    ///   few blocks of the 30 million gas general lane.
    /// - `compile_max_bytecode_len`: 32 KiB, which covers the ZonePortal, the hottest bytecode; the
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
            superinstructions_added_opcodes: true,
            entry_cost: 2_600,
            frame_gas_cap: 300_000,
            superinstructions_threshold: 2_600,
            compile_threshold: 2_000_000,
            compile_per_byte: 200,
            compile_max_bytecode_len: 32 * 1024,
            worker_count: 2,
            max_pending_jobs: 256,
            code_cache_bytes: 128 << 20,
            idle_evict: Some(Duration::from_secs(15 * 60)),
            ..Self::reth()
        }
    }

    /// Returns a config that runs every frame on the copy with superinstructions and compiles every
    /// bytecode on its first frame, which waits for the compilation, for tests and debugging.
    pub const fn eager() -> Self {
        Self {
            superinstructions_threshold: 0,
            superinstructions_per_byte: 0,
            compile_threshold: 0,
            compile_per_byte: 0,
            compile_max_bytecode_len: 0,
            compile_mode: CompileMode::Blocking,
            ..Self::reth()
        }
    }

    /// Returns whether a frame that asks for compiled code waits for it.
    #[doc(hidden)]
    #[inline]
    pub const fn is_blocking(&self) -> bool {
        matches!(self.compile_mode, CompileMode::Blocking)
    }

    /// Returns the hotness at which bytecode of `len` bytes is compiled.
    #[doc(hidden)]
    #[inline]
    pub const fn compile_threshold_for(&self, len: usize) -> u32 {
        self.compile_threshold.saturating_add(self.compile_per_byte.saturating_mul(clamp_len(len)))
    }

    /// Returns whether bytecode of `len` bytes is within the length limit for compiling, which
    /// empty bytecode never is.
    #[doc(hidden)]
    #[inline]
    pub const fn compile_fits(&self, len: usize) -> bool {
        len != 0
            && (self.compile_max_bytecode_len == 0 || len <= self.compile_max_bytecode_len as usize)
    }

    /// Returns whether compiling is on and applies to bytecode of `len` bytes.
    #[doc(hidden)]
    #[inline]
    pub const fn compile_applies(&self, len: usize) -> bool {
        self.compile && self.compile_fits(len)
    }

    /// Returns the hotness at which frames run the copy with superinstructions of bytecode of `len`
    /// bytes.
    #[inline]
    const fn superinstructions_threshold_for(&self, len: usize) -> u32 {
        self.superinstructions_threshold
            .saturating_add(self.superinstructions_per_byte.saturating_mul(clamp_len(len)))
    }

    /// Returns the hotness above which a frame adds nothing.
    #[inline]
    const fn hotness_cap(&self, len: usize) -> u32 {
        if self.max_hotness != 0 {
            return self.max_hotness;
        }
        let mut cap = 0;
        if self.superinstructions {
            cap = self.superinstructions_threshold_for(len);
        }
        if self.compile_applies(len) {
            let compile = self.compile_threshold_for(len);
            if compile > cap {
                cap = compile;
            }
        }
        if cap == u32::MAX { u32::MAX - 1 } else { cap }
    }

    /// Returns the hotness that a frame adds when it exits having spent `gas`.
    #[inline]
    const fn frame_charge(&self, gas: u64) -> u32 {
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

/// What the frames of an execution config do with the tiers: its [`TierConfig`], and what follows
/// from that and from the opcode config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Policy {
    pub(crate) config: TierConfig,
    /// The superinstruction patterns that frames run, with the bit of the immediates of `DUPN`, or
    /// zero if frames run none: they are off, or the opcode config allows none.
    mask: u16,
    /// Whether frames count their work: some way of running is on.
    counts: bool,
}

impl Policy {
    /// Returns the policy of `config` under `opcode_config`.
    pub(crate) const fn new<T: EvmTypesHost>(
        config: TierConfig,
        opcode_config: &OpcodeConfig<T>,
    ) -> Self {
        let runs = config.superinstructions
            && (!opcode_config.adds_opcodes() || config.superinstructions_added_opcodes);
        Self {
            config,
            mask: if runs { mask(opcode_config) } else { 0 },
            counts: config.superinstructions || config.compile,
        }
    }
}

/// Returns the copy with superinstructions that a frame of `code` starts on, or `None` if it runs
/// the bytecode: the code is not hot, has no site, or never tiers up.
///
/// The copy is built when the first frame that needs it enters.
#[inline(always)]
pub(crate) fn enter<'a>(code: &'a Bytecode, policy: &Policy) -> Option<&'a Superinstructions> {
    if policy.mask == 0 {
        return None;
    }
    let config = &policy.config;
    let tier = code.tier()?;
    let hotness = tier.hotness();
    // The threshold for the length is at least the base one, which cold code fails without reading
    // its length.
    if hotness < config.superinstructions_threshold
        || hotness < config.superinstructions_threshold_for(code.len())
    {
        return None;
    }
    let copy = tier.superinstructions(code, policy.mask);
    // A bytecode without sites, or built for another config, runs the original.
    (!copy.bytes.is_empty() && copy.usable_with(policy.mask)).then_some(copy)
}

/// Adds the work of a frame of `code` that spent `gas` to its hotness, until the hotness is high
/// enough for every way of running, where it saturates.
#[inline(always)]
pub(crate) fn exit(code: &Bytecode, policy: &Policy, gas: &Gas) {
    if !policy.counts {
        return;
    }
    let Some(tier) = code.tier() else { return };
    let hotness = tier.hotness();
    if hotness == u32::MAX {
        return;
    }
    let config = &policy.config;
    let cap = config.hotness_cap(code.len());
    if hotness >= cap {
        return;
    }
    // A frame that ran out of gas leaves its remaining gas wrapped, and has spent all of it.
    let (limit, remaining) = (gas.limit(), gas.remaining());
    let charge = config.frame_charge(limit.checked_sub(remaining).unwrap_or(limit));
    let hotness = hotness.saturating_add(charge).min(cap);
    // A derived cap is the highest threshold, which a bytecode that reached it keeps passing, so
    // later frames need not compute it again.
    let saturated = hotness == cap && config.max_hotness == 0;
    tier.set_hotness(if saturated { u32::MAX } else { hotness });
}

/// What a [`Bytecode`] has done and gained on the way up the tiers. Empty and EIP-7702 bytecode
/// have none, since they never tier up.
///
/// Frames read the hotness on every entry, and write it only while it is below its cap. The rest
/// is for hot code.
#[doc(hidden)]
#[derive(Debug)]
#[repr(C)]
pub struct BytecodeTier {
    /// Where the bytecode is on its way to compiled code, as a [`CompileState`].
    compile_state: AtomicU8,
    /// The work that frames of the bytecode did. Updated without read-modify-write, so frames that
    /// run in parallel may lose some of it.
    hotness: AtomicU32,
    /// The copy with superinstructions.
    superinstructions: OnceLock<Superinstructions>,
    /// The compiled code.
    compiled: OnceLock<CompiledCode>,
}

impl BytecodeTier {
    /// Returns the state of bytecode that no frame ran.
    pub(crate) const fn new() -> Self {
        Self {
            compile_state: AtomicU8::new(CompileState::Idle as u8),
            hotness: AtomicU32::new(0),
            superinstructions: OnceLock::new(),
            compiled: OnceLock::new(),
        }
    }

    /// Returns the work that frames of the bytecode did.
    #[inline]
    pub fn hotness(&self) -> u32 {
        self.hotness.load(Relaxed)
    }

    /// Sets the hotness.
    ///
    /// Not a read-modify-write: if frames of the bytecode run in parallel, one may overwrite the
    /// hotness another one set.
    #[inline]
    pub(crate) fn set_hotness(&self, hotness: u32) {
        self.hotness.store(hotness, Relaxed);
    }

    /// Returns the copy with superinstructions for a config with the patterns `mask`, building it
    /// from `code` unless the bytecode has one.
    #[inline]
    fn superinstructions(&self, code: &Bytecode, mask: u16) -> &Superinstructions {
        self.superinstructions.get_or_init(|| build(code.bytes_slice(), code.len(), mask))
    }

    /// Returns where the bytecode is on its way to compiled code.
    #[inline]
    pub fn compile_state(&self) -> CompileState {
        match self.compile_state.load(Relaxed) {
            0 => CompileState::Idle,
            1 => CompileState::Requested,
            _ => CompileState::Failed,
        }
    }

    /// Moves the bytecode from [`CompileState::Idle`] to [`CompileState::Requested`], and returns
    /// whether this call did, so that one caller asks for the compiled code.
    #[inline]
    pub fn request_compile(&self) -> bool {
        self.compile_state
            .compare_exchange(
                CompileState::Idle as u8,
                CompileState::Requested as u8,
                Relaxed,
                Relaxed,
            )
            .is_ok()
    }

    /// Sets where the bytecode is on its way to compiled code.
    #[inline]
    pub fn set_compile_state(&self, state: CompileState) {
        self.compile_state.store(state as u8, Relaxed);
    }

    /// Returns the compiled code of the bytecode, if a runner installed it.
    #[inline]
    pub fn compiled(&self) -> Option<&CompiledCode> {
        self.compiled.get()
    }

    /// Installs compiled code in the bytecode, which keeps the code it has already.
    #[inline]
    pub fn set_compiled(&self, code: CompiledCode) {
        let _ = self.compiled.set(code);
    }
}

/// Where one bytecode is on its way to compiled code.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CompileState {
    /// No frame has asked for compiled code.
    Idle = 0,
    /// A frame asked for compiled code, which the bytecode awaits.
    Requested = 1,
    /// The bytecode never runs compiled code: it cannot be compiled, or compiling failed.
    Failed = 2,
}

/// Compiled code that a bytecode runs.
///
/// What the code is belongs to the runner that created it, which tells its code from that of other
/// runners by [`owner`](Self::owner).
#[doc(hidden)]
pub struct CompiledCode {
    owner: usize,
    spec: SpecId,
    keepalive: Arc<dyn Any + Send + Sync>,
}

impl CompiledCode {
    /// Creates the compiled code that `keepalive` holds, for frames of `spec`.
    ///
    /// `owner` identifies what compiled the code, such as the address of a backend.
    #[inline]
    pub fn new(owner: usize, spec: SpecId, keepalive: Arc<dyn Any + Send + Sync>) -> Self {
        Self { owner, spec, keepalive }
    }

    /// Returns what compiled the code.
    #[inline]
    pub const fn owner(&self) -> usize {
        self.owner
    }

    /// Returns the spec the code was compiled for.
    #[inline]
    pub const fn spec(&self) -> SpecId {
        self.spec
    }

    /// Returns the compiled code, which only the owner knows the type of.
    #[inline]
    pub fn keepalive(&self) -> &(dyn Any + Send + Sync) {
        &*self.keepalive
    }
}

impl fmt::Debug for CompiledCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledCode")
            .field("owner", &self.owner)
            .field("spec", &self.spec)
            .field("keepalive_refs", &Arc::strong_count(&self.keepalive))
            .finish()
    }
}

/// The copy of a bytecode with superinstructions.
#[derive(Debug)]
pub(crate) struct Superinstructions {
    /// The padded code with the superinstruction opcodes in place, or empty if the code has no
    /// site.
    pub(crate) bytes: Box<[u8]>,
    /// The patterns the copy uses, and whether it follows the immediates of `DUPN` and its kin.
    pub(crate) mask: u16,
}

impl Superinstructions {
    /// Returns whether a config with the mask `config` can run this copy.
    #[inline]
    pub(crate) const fn usable_with(&self, config: u16) -> bool {
        self.mask & !config == 0 && (self.mask ^ config) & DUPN_BIT == 0
    }
}

/// Calls `$m` with the patterns of opcodes that superinstructions replace.
///
/// The patterns are no prefix of one another, and a pattern may hold any opcode that has no effect
/// beyond the stack, memory, gas and the program counter. The first opcode of a site is replaced
/// by the opcode of its pattern.
macro_rules! for_each_superinstruction {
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
pub(crate) use for_each_superinstruction;

macro_rules! patterns {
    ($($idx:literal => [$($op:ident),+],)*) => {
        &[$(&[$(op::$op),+]),*]
    };
}

/// The opcode sequences that superinstructions replace, indexed by their opcode minus
/// [`FIRST_SUPERINSTRUCTION`].
pub(crate) const PATTERNS: &[&[u8]] = for_each_superinstruction!(patterns);

/// The opcode of the first superinstruction, an opcode that no fork defines.
pub(crate) const FIRST_SUPERINSTRUCTION: u8 = 0x21;

/// The opcode that replaces a superinstruction opcode that is not the start of a site.
///
/// It is undefined, like the superinstruction opcodes, so it halts the frame as the original byte
/// does.
pub(crate) const SINK: u8 = 0x2f;

/// The bit of a mask of patterns that tells the code follows the immediates of `DUPN`, `SWAPN` and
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
    assert!(FIRST_SUPERINSTRUCTION as usize + PATTERNS.len() <= SINK as usize);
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

/// Returns whether `opcode` is the opcode of a superinstruction.
#[inline(always)]
pub(crate) const fn is_superinstruction(opcode: u8) -> bool {
    opcode.wrapping_sub(FIRST_SUPERINSTRUCTION) < PATTERNS.len() as u8
}

/// Returns the patterns that a config with `opcode_config` replaces, as a mask with bit `i` set for
/// pattern `i`, and the bit of the immediates of `DUPN`.
///
/// The mask is zero if the config defines a superinstruction opcode or [`SINK`], since the frame
/// would run that opcode where the copy holds a superinstruction. A pattern is off if the config
/// does not define one of its opcodes or replaced the instruction of one.
const fn mask<T: EvmTypesHost>(opcode_config: &OpcodeConfig<T>) -> u16 {
    let mut i = 0;
    while i < PATTERNS.len() {
        if opcode_config.is_defined(FIRST_SUPERINSTRUCTION + i as u8) {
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

/// Builds the copy of `code` with superinstructions, the padded bytecode whose first `len` bytes
/// are the code, for a config with `mask`.
///
/// Walks the code by instruction, so the immediates of `PUSH`, and of `DUPN` and its kin where
/// `mask` says so, are never rewritten. Each site of a pattern in `mask` loses its first opcode to
/// the opcode of the pattern, and a superinstruction opcode that starts no site becomes [`SINK`].
fn build(code: &[u8], len: usize, mask: u16) -> Superinstructions {
    let dupn = mask & DUPN_BIT != 0;
    let mut bytes = Vec::new();
    let mut used = 0;
    let mut pc = 0;
    while pc < len {
        let opcode = code[pc];
        // The jump table scans the immediate of these as an opcode, so a jump can enter the code
        // where the walk sees data, and run an undefined byte that the copy did not sink. A
        // bytecode that has them stays on the interpreter alone.
        if dupn && matches!(opcode, op::DUPN | op::SWAPN | op::EXCHANGE) {
            return Superinstructions { bytes: Box::default(), mask: mask & DUPN_BIT };
        }
        if HEADS[opcode as usize] & mask != 0
            && let Some((pattern, site_len)) = find_site(code, pc, len, mask, dupn)
        {
            if bytes.is_empty() {
                bytes.extend_from_slice(code);
            }
            bytes[pc] = FIRST_SUPERINSTRUCTION + pattern as u8;
            used |= 1 << pattern;
            pc += site_len;
            continue;
        }
        if is_superinstruction(opcode) {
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
    Superinstructions { bytes: bytes.into_boxed_slice(), mask: used | (mask & DUPN_BIT) }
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
        test_utils::{TestHost, TestTypes, legacy_bytecode, push, test_message},
        utils::WordExt,
    };
    use alloc::vec;
    use evm2_macros::instruction;

    const ALWAYS: TierConfig = TierConfig {
        superinstructions_threshold: 0,
        superinstructions_per_byte: 0,
        ..TierConfig::reth()
    };
    const NEVER: TierConfig = TierConfig { superinstructions: false, ..TierConfig::reth() };

    /// Everything a frame leaves for the caller to observe.
    #[derive(Debug, PartialEq, Eq)]
    struct Outcome {
        stop: InstrStop,
        stack: Vec<Word>,
        gas_remaining: u64,
        pc: usize,
        opcode: u8,
    }

    fn hotness(code: &Bytecode) -> u32 {
        code.tier().unwrap().hotness()
    }

    fn host(spec: SpecId, tier: TierConfig) -> TestHost {
        TestHost {
            spec_id: spec,
            execution_config: ExecutionConfig::for_base_spec::<BaseEvmConfigSelector>(spec)
                .with_tier(tier),
            ..TestHost::default()
        }
    }

    /// Runs `code` once and returns the outcome and whether the frame ran the copy with
    /// superinstructions.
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
        (outcome, interp.has_superinstructions())
    }

    /// Runs `code` on a fresh bytecode in the interpreter and with superinstructions, and asserts
    /// the outcomes agree and that the second one used a site.
    #[track_caller]
    fn assert_tiers_agree(code: &[u8], spec: SpecId, gas_limit: u64) -> Outcome {
        let (plain, plain_superinstructions) =
            run(&legacy_bytecode(code), &mut host(spec, NEVER), gas_limit);
        let (fused, fused_superinstructions) =
            run(&legacy_bytecode(code), &mut host(spec, ALWAYS), gas_limit);
        assert!(!plain_superinstructions);
        assert!(fused_superinstructions, "no site in {code:02x?}");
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
                // The copy holds the superinstruction opcode of the pattern where the site starts.
                let bytecode = legacy_bytecode(code.clone());
                let mask = mask(
                    ExecutionConfig::<TestTypes>::for_base_spec::<BaseEvmConfigSelector>(
                        SpecId::OSAKA,
                    )
                    .opcode_config(),
                );
                let copy = bytecode.tier().unwrap().superinstructions(&bytecode, mask);
                assert!(
                    copy.bytes.contains(&(FIRST_SUPERINSTRUCTION + index as u8)),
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
        // A jump to a site is a jump to its superinstruction opcode.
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
        for stray in
            [FIRST_SUPERINSTRUCTION, FIRST_SUPERINSTRUCTION + PATTERNS.len() as u8 - 1, SINK]
        {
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
        assert!(interp.has_superinstructions());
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
        let stray = FIRST_SUPERINSTRUCTION + 1;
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
        expected[6] = FIRST_SUPERINSTRUCTION + 8;
        expected[8] = SINK;
        expected[9] = FIRST_SUPERINSTRUCTION + 2;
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
        assert_eq!(copy.bytes[1], FIRST_SUPERINSTRUCTION + 8);
        // A copy follows one convention only.
        assert!(copy.usable_with(without));
        assert!(!copy.usable_with(with));
        assert!(!Superinstructions { bytes: Box::default(), mask: with }.usable_with(without));
    }

    /// A frame that starts away from the first byte may start in the data of a `PUSH`, where the
    /// instructions differ from those that the copy was rewritten along.
    #[test]
    fn a_frame_that_starts_after_the_first_byte_runs_tier_0() {
        let code = legacy_bytecode([op::PUSH1, op::PUSH2, op::PUSH1, 3, op::JUMP, op::JUMPDEST]);
        let message = Message::<TestTypes> { code, gas_limit: 1_000, ..test_message() };
        for (pc, superinstructions) in [(0, true), (1, false)] {
            let mut tiered = host(SpecId::OSAKA, ALWAYS);
            let mut interp = Interpreter::<TestTypes>::new(&message);
            interp.set_pc(pc);
            let stop = interp.run(&mut tiered).unwrap();
            assert_eq!(interp.has_superinstructions(), superinstructions, "pc {pc}");
            let mut plain = host(SpecId::OSAKA, NEVER);
            let mut reference = Interpreter::<TestTypes>::new(&message);
            reference.set_pc(pc);
            assert_eq!(reference.run(&mut plain).unwrap(), stop, "pc {pc}");
            assert_eq!(reference.stack(), interp.stack(), "pc {pc}");
        }
    }

    #[test]
    fn superinstructions_start_on_the_second_entry() {
        let code = legacy_bytecode([op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::STOP]);
        let mut host =
            host(SpecId::OSAKA, TierConfig { superinstructions_per_byte: 0, ..TierConfig::reth() });
        let (first, superinstructions) = run(&code, &mut host, 1_000);
        assert!(!superinstructions);
        let spent = 1_000 - first.gas_remaining;
        assert_eq!(hotness(&code) as u64, 1_000 + spent);
        let (second, superinstructions) = run(&code, &mut host, 1_000);
        assert!(superinstructions);
        assert_eq!(first, second);
        assert_eq!(hotness(&code) as u64, 2 * (1_000 + spent));

        // A copy of the bytes is another bytecode that starts cold.
        let fresh = legacy_bytecode(code.original_bytes());
        assert_eq!(hotness(&fresh), 0);
        assert!(!run(&fresh, &mut host, 1_000).1);
        // A clone shares the hotness and the copy.
        assert!(run(&code.clone(), &mut host, 1_000).1);
    }

    #[test]
    fn superinstructions_threshold_is_inclusive() {
        let code = legacy_bytecode([op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::STOP]);
        let (outcome, _) = run(&code, &mut host(SpecId::OSAKA, NEVER), 1_000);
        let charge = 1_000 + (1_000 - outcome.gas_remaining) as u32;
        let tier = TierConfig {
            superinstructions_threshold: 2 * charge,
            superinstructions_per_byte: 0,
            ..TierConfig::reth()
        };
        let mut host = host(SpecId::OSAKA, tier);
        let code = legacy_bytecode(code.original_bytes());
        // Hotness 0, `charge`, then `2 * charge`, which is the threshold.
        assert!(!run(&code, &mut host, 1_000).1);
        assert!(!run(&code, &mut host, 1_000).1);
        assert_eq!(hotness(&code), 2 * charge);
        assert!(run(&code, &mut host, 1_000).1);

        // Superinstructions are off when the config turns them off, whatever the hotness.
        let code = legacy_bytecode(code.original_bytes());
        let mut host = crate::tier::tests::host(SpecId::OSAKA, NEVER);
        for _ in 0..100 {
            assert!(!run(&code, &mut host, 1_000).1);
        }
        assert_eq!(hotness(&code), u32::MAX);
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
        assert_eq!(hotness(&code), 1_000 + 10);

        // Hotness stops at the compile threshold, which grows with the length.
        let cap = tier.compile_threshold_for(code.len());
        assert_eq!(cap, 10_240 + 32 * code.len() as u32);
        for _ in 0..cap {
            run(&code, &mut host, 100);
        }
        // The hotness saturates at the highest threshold, which a derived cap makes `u32::MAX`.
        assert_eq!(hotness(&code), u32::MAX);

        // An explicit cap is where the hotness stops.
        let explicit = TierConfig { max_hotness: 5_000, ..tier };
        let mut capped = crate::tier::tests::host(SpecId::OSAKA, explicit);
        let code = legacy_bytecode(code.original_bytes());
        for _ in 0..20 {
            run(&code, &mut capped, 100);
        }
        assert_eq!(hotness(&code), 5_000);

        // The copy stays reachable if its threshold is the higher one.
        let tier = TierConfig {
            superinstructions_threshold: 1_000_000,
            superinstructions_per_byte: 0,
            ..TierConfig::reth()
        };
        assert_eq!(tier.hotness_cap(0), 1_000_000);
        assert_eq!(TierConfig { compile_threshold: u32::MAX, ..tier }.hotness_cap(1), u32::MAX - 1);
    }

    #[test]
    fn hotness_cap_follows_the_tiers_that_apply() {
        let tier = TierConfig::reth();
        assert_eq!(tier.hotness_cap(100), 10_240 + 3_200);
        // Compiling does not apply to code over the limit, nor when it is off.
        let limited = TierConfig { compile_max_bytecode_len: 99, ..tier };
        assert_eq!(limited.hotness_cap(100), 1_000 + 16 * 100);
        assert_eq!(limited.hotness_cap(99), 10_240 + 99 * 32);
        let off = TierConfig { compile: false, ..tier };
        assert_eq!(off.hotness_cap(100), 1_000 + 16 * 100);
        // Nothing counts when no tier applies.
        assert_eq!(TierConfig { superinstructions: false, ..off }.hotness_cap(100), 0);
        // An explicit cap wins.
        assert_eq!(TierConfig { max_hotness: 7, ..tier }.hotness_cap(100), 7);
        // Empty code never compiles.
        assert!(!tier.compile_applies(0));
        assert!(tier.compile_applies(1));
    }

    #[test]
    fn superinstructions_threshold_grows_with_the_length() {
        let tier = TierConfig::reth();
        assert_eq!(tier.superinstructions_threshold_for(0), 1_000);
        assert_eq!(tier.superinstructions_threshold_for(20_000), 1_000 + 16 * 20_000);
        assert_eq!(
            TierConfig { superinstructions_per_byte: u32::MAX, ..tier }
                .superinstructions_threshold_for(2),
            u32::MAX
        );

        // A frame promotes the code once its hotness reaches the threshold for its length.
        let code = legacy_bytecode([op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::STOP]);
        let (outcome, _) = run(&code, &mut host(SpecId::OSAKA, NEVER), 1_000);
        let charge = 1_000 + (1_000 - outcome.gas_remaining) as u32;
        let tier = TierConfig {
            superinstructions_threshold: charge,
            superinstructions_per_byte: charge,
            ..TierConfig::reth()
        };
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
        assert_eq!(
            (reth.entry_cost, reth.compile_threshold, reth.compile_per_byte),
            (1_000, 10_240, 32)
        );
        assert_eq!(
            (tempo.entry_cost, tempo.compile_threshold, tempo.compile_per_byte),
            (2_600, 2_000_000, 200)
        );
        assert_eq!(reth.superinstructions_threshold, reth.entry_cost);
        assert_eq!(tempo.superinstructions_threshold, tempo.entry_cost);
        // The ZonePortal of tempo is under its length limit and reaches about 7.7 million gas.
        assert!(tempo.compile_applies(28_284));
        assert!(!tempo.compile_applies(32 * 1024 + 1));
        assert_eq!(tempo.compile_threshold_for(28_284), 2_000_000 + 200 * 28_284);
    }

    #[test]
    fn compile_state_moves_once_from_idle_to_requested() {
        let code = legacy_bytecode([op::STOP, op::STOP]);
        let tier = code.tier().unwrap();
        assert_eq!(tier.compile_state(), CompileState::Idle);
        assert!(tier.request_compile());
        assert!(!tier.request_compile());
        assert_eq!(tier.compile_state(), CompileState::Requested);
        tier.set_compile_state(CompileState::Failed);
        assert_eq!(tier.compile_state(), CompileState::Failed);
        assert!(!tier.request_compile());
        // A clone shares the state, and a copy of the bytes starts over.
        assert_eq!(code.clone().tier().unwrap().compile_state(), CompileState::Failed);
        assert_eq!(hotness(&legacy_bytecode(code.original_bytes())), 0);
        assert_eq!(
            legacy_bytecode(code.original_bytes()).tier().unwrap().compile_state(),
            CompileState::Idle
        );
    }

    #[test]
    fn empty_and_delegated_code_never_tier_up() {
        let mut host = host(SpecId::OSAKA, ALWAYS);
        let empty = Bytecode::new();
        assert!(!run(&empty, &mut host, 1_000).1);
        assert!(empty.tier().is_none());

        let delegated = Bytecode::new_eip7702(Default::default());
        assert!(!run(&delegated, &mut host, 1_000).1);
        assert!(delegated.tier().is_none());
    }

    #[test]
    fn inspected_frames_run_the_interpreter_and_count_nothing() {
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
            assert!(!interp.has_superinstructions());
        }
        assert_eq!(hotness(&code), 0);
        assert!(run(&code, &mut host, 1_000).1);
    }

    /// A run on another spec or config than the copy was built for falls back to the interpreter.
    #[test]
    fn a_copy_runs_only_under_a_compatible_config() {
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::POP, op::POP, op::STOP];
        let bytecode = legacy_bytecode(code);
        assert!(run(&bytecode, &mut host(SpecId::OSAKA, ALWAYS), 1_000).1);
        // Another spec with the same conventions reuses it.
        assert!(run(&bytecode, &mut host(SpecId::CANCUN, ALWAYS), 1_000).1);
        // One that follows the immediates of `DUPN` does not, and runs the interpreter with the
        // same result.
        let (outcome, superinstructions) =
            run(&bytecode, &mut host(SpecId::AMSTERDAM, ALWAYS), 1_000);
        assert!(!superinstructions);
        assert_eq!(
            outcome,
            run(&legacy_bytecode(code), &mut host(SpecId::AMSTERDAM, NEVER), 1_000).0
        );

        // A config without the patterns of the copy runs the interpreter as well.
        let mut custom = host(SpecId::OSAKA, ALWAYS);
        custom.execution_config = ExecutionConfig::for_config::<OverridesPop>().with_tier(ALWAYS);
        let (outcome, superinstructions) = run(&bytecode, &mut custom, 1_000);
        assert!(!superinstructions);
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
            FIRST_SUPERINSTRUCTION + 8,
            op::STOP,
        ];
        let (outcome, superinstructions) =
            run(&legacy_bytecode(code), &mut host(SpecId::AMSTERDAM, ALWAYS), 1_000);
        assert!(!superinstructions);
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
            config.set_instruction::<push_seven>(FIRST_SUPERINSTRUCTION + 3, 1);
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
    /// interpreter unless the integrator asserts that it has none.
    #[test]
    fn a_config_that_adds_opcodes_runs_superinstructions_only_when_allowed() {
        let allowed = TierConfig { superinstructions_added_opcodes: true, ..ALWAYS };
        let adds = ExecutionConfig::<TestTypes>::for_config::<AddsOpcode>();
        assert_eq!(adds.clone().with_tier(ALWAYS).tier.mask, 0);
        assert_ne!(adds.clone().with_tier(allowed).tier.mask, 0);
        // An override adds no opcode.
        let overrides = ExecutionConfig::<TestTypes>::for_config::<OverridesPop>();
        assert_ne!(overrides.with_tier(ALWAYS).tier.mask, 0);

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
        let tier = TierConfig { superinstructions_added_opcodes: true, ..ALWAYS };
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, 0x0c, op::PC, op::STOP];
        let mut host = host(SpecId::OSAKA, tier);
        host.execution_config = ExecutionConfig::for_config::<ReadsCode>().with_tier(tier);
        let (outcome, superinstructions) = run(&legacy_bytecode(code), &mut host, 1_000);
        assert!(superinstructions);
        assert_eq!(outcome.stack, [Word::from(op::PUSH1), Word::from(5)]);
        host.execution_config = ExecutionConfig::for_config::<ReadsCode>().with_tier(NEVER);
        assert_eq!(run(&legacy_bytecode(code), &mut host, 1_000).0, outcome);
    }

    #[test]
    fn a_custom_config_turns_off_the_patterns_it_changes() {
        let base =
            ExecutionConfig::<TestTypes>::for_config::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
        assert_eq!(base.tier.mask & !DUPN_BIT, 0x1ff);

        // `POP POP` is the only pattern with `POP`.
        let pop = ExecutionConfig::<TestTypes>::for_config::<OverridesPop>();
        assert_eq!(pop.tier.mask, base.tier.mask & !(1 << 8));
        // The instruction that the config set runs where the site was.
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, op::POP, op::POP, op::PUSH1, 1, op::STOP];
        let mut custom = host(SpecId::OSAKA, ALWAYS);
        custom.execution_config = pop.with_tier(ALWAYS);
        let (outcome, superinstructions) = run(&legacy_bytecode(code), &mut custom, 1_000);
        assert!(superinstructions);
        assert_eq!(outcome.stop, InstrStop::Stop);
        assert_eq!(outcome.stack, [Word::from(1)]);
        assert_eq!(1_000 - outcome.gas_remaining, 3 + 8 + 1 + 2 + 2 + 3);

        // A config that defines a superinstruction opcode runs it, and runs no copy.
        let defined = ExecutionConfig::<TestTypes>::for_config::<DefinesSuperOpcode>();
        assert_eq!(defined.tier.mask, 0);
        custom.execution_config = defined.with_tier(ALWAYS);
        let code = [op::PUSH1, 3, op::JUMP, op::JUMPDEST, FIRST_SUPERINSTRUCTION + 3, op::STOP];
        let (outcome, superinstructions) = run(&legacy_bytecode(code), &mut custom, 1_000);
        assert!(!superinstructions);
        assert_eq!((outcome.stop, outcome.stack), (InstrStop::Stop, vec![Word::from(7)]));
    }

    /// The handler of a superinstruction charges the static gas of its own config, and not that of
    /// the table it was inherited from.
    #[test]
    fn sites_charge_the_static_gas_of_their_config() {
        let program =
            [op::PUSH1, 1, op::PUSH2, 0, 7, op::JUMPI, op::INVALID, op::JUMPDEST, op::STOP];
        let mut base = host(SpecId::OSAKA, ALWAYS);
        let (fused, superinstructions) = run(&legacy_bytecode(program), &mut base, 1_000);
        assert!(superinstructions);
        let mut dear = host(SpecId::OSAKA, ALWAYS);
        dear.execution_config = ExecutionConfig::for_config::<DearJumpi>().with_tier(ALWAYS);
        let (fused_dear, superinstructions) = run(&legacy_bytecode(program), &mut dear, 1_000);
        assert!(superinstructions);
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
        assert_eq!(copy.bytes[3], FIRST_SUPERINSTRUCTION + 3);
    }
}
