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
    interpreter::{
        Gas,
        sx::{self, Matcher},
    },
    once_lock::OnceLock,
};
use alloc::{boxed::Box, sync::Arc};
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
    /// What each byte of bytecode adds to the superinstructions threshold, in gas, since
    /// translating the code costs time in proportion to the bytecode.
    ///
    /// The `evm` bench measured the first run of its 31 transactions, on bytecode that no tier has
    /// counted, against the interpreter alone, as a geometric mean over the cases (the worst case
    /// in brackets). Zero, the second entry whatever the length, took 1.22 (5.7) on the tco
    /// backend and 1.21 (5.8) on the match backend. 4 took 1.08 (2.3) and 1.08 (2.4), 16 took 1.01
    /// (1.04) and 1.00 (1.05), and 64 took 1.02 (1.13) and 1.00 (1.04). The repeated runs of the
    /// same bytecode took 0.89 to 0.90 of the time of the interpreter at every value on tco and
    /// 0.90 on match, so the knob only delays promotion.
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
    /// - `worker_count`: half the CPUs, between 1 and 4.
    /// - `worker_queue_capacity`, `eviction_sweep_interval`, `compile_timeout` and
    ///   `sync_compile_timeout`: the runtime's defaults.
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
    /// Whether frames run superinstructions: they are on, and the opcode config adds no opcodes,
    /// or the integrator asserts that those read no immediates.
    superinstructions: bool,
    /// Whether frames count their work: some way of running is on.
    counts: bool,
}

impl Policy {
    /// Returns the policy of `config` under `opcode_config`.
    pub(crate) const fn new<T: EvmTypesHost>(
        config: TierConfig,
        opcode_config: &OpcodeConfig<T>,
    ) -> Self {
        Self {
            config,
            superinstructions: config.superinstructions
                && (!opcode_config.adds_opcodes() || config.superinstructions_added_opcodes),
            counts: config.superinstructions || config.compile,
        }
    }

    /// Returns whether frames run superinstructions.
    #[inline(always)]
    pub(crate) const fn superinstructions(&self) -> bool {
        self.superinstructions
    }
}

/// Returns the translation of `code` with the superinstructions of `matcher` that a frame starts
/// on, or `None` if it runs the bytecode: the code is not hot, never tiers up, is too long to
/// translate, has no site, or was translated for a config whose superinstructions differ.
///
/// The translation is made when the first frame that needs it enters.
#[inline(always)]
pub(crate) fn enter<'a>(
    code: &'a Bytecode,
    policy: &Policy,
    matcher: &Matcher,
) -> Option<&'a [u8]> {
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
    // Analyzed code may come with less padding than translation reads past an instruction.
    if code.len() > sx::MAX_LEN || code.bytes_slice().len() < code.len() + sx::LOOKAHEAD {
        return None;
    }
    let translation = tier.superinstructions.get_or_init(|| {
        let jumps = code.jump_table().as_slice();
        let copy = sx::translate(code.bytes_slice(), code.len(), matcher, jumps);
        // A translation that changed nothing is the code itself.
        let changed = copy[..code.len()] != code.bytes_slice()[..code.len()];
        Translation { signature: matcher.signature(), copy: changed.then_some(copy) }
    });
    // The code was translated for other superinstructions if it ran under another config first.
    if translation.signature == matcher.signature() { translation.copy.as_deref() } else { None }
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
    tier.hotness.store(if saturated { u32::MAX } else { hotness }, Relaxed);
}

/// The translation of a bytecode to superinstructions.
#[derive(Debug)]
struct Translation {
    /// What the translation depends on, as [`Matcher::signature`] returns it.
    signature: (u128, u8),
    /// The translated code, or `None` if no superinstruction applies to the code.
    copy: Option<Box<[u8]>>,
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
    /// run in parallel may lose some of it, or overwrite what another one set.
    hotness: AtomicU32,
    /// The copy with superinstructions.
    superinstructions: OnceLock<Translation>,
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
    program: Arc<dyn Any + Send + Sync>,
}

impl CompiledCode {
    /// Creates the compiled code that `program` is, for frames of `spec`.
    ///
    /// `owner` identifies what compiled the code, such as the address of a backend.
    #[inline]
    pub fn new(owner: usize, spec: SpecId, program: Arc<dyn Any + Send + Sync>) -> Self {
        Self { owner, spec, program }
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
    pub fn program(&self) -> &(dyn Any + Send + Sync) {
        &*self.program
    }
}

impl fmt::Debug for CompiledCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledCode")
            .field("owner", &self.owner)
            .field("spec", &self.spec)
            .field("program_refs", &Arc::strong_count(&self.program))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BaseEvmConfig, BaseEvmConfigSelector, EvmConfig, ExecutionConfig, NoopInspector, SpecId,
        bytecode::Bytecode,
        interpreter::{InstrStop, Interpreter, Message, Word, op, sx::PATTERNS},
        test_utils::{TestHost, TestTypes, legacy_bytecode, test_message},
        utils::WordExt,
        version::OpcodeConfig,
    };
    use alloc::{vec, vec::Vec};
    use alloy_primitives::Bytes;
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

    #[test]
    fn pc_opcode_and_pc_instruction_read_the_original() {
        let code = [op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::PC, op::STOP];
        let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 1_000);
        assert_eq!(outcome.stack, [Word::from(5)]);

        // Out of gas at the first instruction of a site leaves the program counter on the opcode
        // of the superinstruction, which reads as the opcode it replaced.
        let outcome = assert_tiers_agree(&code, SpecId::OSAKA, 2);
        assert_eq!(outcome.stop, InstrStop::OutOfGas);
        assert_eq!((outcome.pc, outcome.opcode), (0, op::PUSH2));
    }

    #[test]
    fn set_pc_and_pc_follow_the_copy() {
        let code = legacy_bytecode([op::JUMPDEST, op::PUSH2, 0, 0, op::JUMP]);
        let message = Message::<TestTypes> { code, gas_limit: 100, ..test_message() };
        let mut interp = Interpreter::<TestTypes>::new(&message);
        interp.run(&mut host(SpecId::OSAKA, ALWAYS)).unwrap();
        assert!(interp.has_superinstructions());
        // Runs until it is out of gas, and shows the bytes of the bytecode.
        assert_eq!(interp.opcode(), interp.original_bytecode_slice()[interp.pc()]);
        interp.set_pc(1);
        assert_eq!((interp.pc(), interp.opcode()), (1, op::PUSH2));
    }

    /// A frame that starts away from the first byte may start in the data of a `PUSH`, where the
    /// instructions differ from those that the copy was translated along.
    #[test]
    fn a_frame_that_starts_after_the_first_byte_runs_the_interpreter() {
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
        let code = legacy_bytecode([op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::STOP]);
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
    fn analyzed_code_with_little_padding_runs_the_bytecode() {
        let padded = legacy_bytecode([op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::STOP]);
        // SAFETY: The padding is 4 bytes of zeros, which the interpreter needs.
        let code = unsafe {
            Bytecode::new_analyzed(
                Bytes::from_static(&[
                    op::PUSH2,
                    0,
                    4,
                    op::JUMP,
                    op::JUMPDEST,
                    op::STOP,
                    0,
                    0,
                    0,
                    0,
                ]),
                6,
                padded.legacy_jump_table().unwrap().clone(),
            )
        };
        let mut host = host(SpecId::OSAKA, TierConfig::eager());
        for _ in 0..3 {
            let (outcome, superinstructions) = run(&code, &mut host, 1_000);
            assert_eq!(outcome.stop, InstrStop::Stop);
            assert!(!superinstructions);
        }
    }

    #[test]
    fn superinstructions_threshold_is_inclusive() {
        let code = legacy_bytecode([op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::STOP]);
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
        let code = legacy_bytecode([op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::STOP]);
        let (outcome, _) = run(&code, &mut host(SpecId::OSAKA, NEVER), 1_000);
        let charge = 1_000 + (1_000 - outcome.gas_remaining) as u32;
        let tier = TierConfig {
            superinstructions_threshold: charge,
            superinstructions_per_byte: charge,
            ..TierConfig::reth()
        };
        let long = legacy_bytecode(code.original_bytes());
        let mut host = host(SpecId::OSAKA, tier);
        // The threshold is `charge * (1 + 6)`: the entry after seven charges.
        for entry in 0..7 {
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
        let code = legacy_bytecode([op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::STOP]);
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
    /// A run on another spec or config than the copy was translated for runs the interpreter.
    #[test]
    fn a_copy_runs_only_under_the_opcodes_it_was_translated_for() {
        let code = [op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::POP, op::POP, op::STOP];
        let bytecode = legacy_bytecode(code);
        assert!(run(&bytecode, &mut host(SpecId::CANCUN, ALWAYS), 1_000).1);
        // Another spec with the same opcodes reuses it.
        assert!(run(&bytecode, &mut host(SpecId::PRAGUE, ALWAYS), 1_000).1);
        // So does one that defines opcodes that no superinstruction uses.
        assert!(run(&bytecode, &mut host(SpecId::OSAKA, ALWAYS), 1_000).1);
        // One that gives `DUPN` an immediate runs no superinstructions, with the same result.
        let (outcome, superinstructions) =
            run(&bytecode, &mut host(SpecId::AMSTERDAM, ALWAYS), 1_000);
        assert!(!superinstructions);
        assert_eq!(
            outcome,
            run(&legacy_bytecode(code), &mut host(SpecId::AMSTERDAM, NEVER), 1_000).0
        );

        // A config with other superinstructions runs the interpreter on the copy of this one's.
        let mut custom = host(SpecId::OSAKA, ALWAYS);
        custom.execution_config = ExecutionConfig::for_config::<OverridesPop>().with_tier(ALWAYS);
        let (outcome, superinstructions) = run(&bytecode, &mut custom, 1_000);
        assert!(!superinstructions);
        assert_eq!(outcome.stop, InstrStop::Stop);
    }

    /// A pop that needs no stack. The superinstructions with `POP` are off where it replaces the
    /// pop.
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

    /// The slot of `[PUSH2, JUMPI]`.
    const SLOT: u8 = PATTERNS[0].slot;

    struct DefinesSlot;

    impl EvmConfig<TestTypes> for DefinesSlot {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_instruction::<push_seven>(SLOT, 1);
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

    /// Translation cannot tell where an added opcode has immediates, so a config that adds one
    /// runs the interpreter unless the integrator asserts that it has none.
    #[test]
    fn a_config_that_adds_opcodes_runs_superinstructions_only_when_allowed() {
        let allowed = TierConfig { superinstructions_added_opcodes: true, ..ALWAYS };
        let adds = ExecutionConfig::<TestTypes>::for_config::<AddsOpcode>();
        assert!(!adds.clone().with_tier(ALWAYS).tier.superinstructions());
        assert!(adds.clone().with_tier(allowed).tier.superinstructions());
        // An override adds no opcode.
        let overrides = ExecutionConfig::<TestTypes>::for_config::<OverridesPop>();
        assert!(overrides.with_tier(ALWAYS).tier.superinstructions());

        let code = legacy_bytecode([op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::STOP]);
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
        let code = [op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, 0x0c, op::PC, op::STOP];
        let mut host = host(SpecId::OSAKA, tier);
        host.execution_config = ExecutionConfig::for_config::<ReadsCode>().with_tier(tier);
        let (outcome, superinstructions) = run(&legacy_bytecode(code), &mut host, 1_000);
        assert!(superinstructions);
        assert_eq!(outcome.stack, [Word::from(op::PUSH2), Word::from(6)]);
        host.execution_config = ExecutionConfig::for_config::<ReadsCode>().with_tier(NEVER);
        assert_eq!(run(&legacy_bytecode(code), &mut host, 1_000).0, outcome);
    }

    #[test]
    fn a_custom_config_turns_off_the_superinstructions_it_changes() {
        let ops = |ops| sx::Matcher::new(ops);
        let base = sx::ops::<TestTypes, BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
        let pop = sx::ops::<TestTypes, OverridesPop>();
        let pop_pop = PATTERNS.iter().find(|p| p.ops == (op::POP as u64) << 8 | op::POP as u64);
        let pop_pop = *pop_pop.unwrap();
        assert!(base.is_active(pop_pop) && !pop.is_active(pop_pop));
        // The others stay on, and the instruction that the config set runs where the site was.
        assert!(pop.is_active(PATTERNS[0]) && ops(pop).is_active());
        let code =
            [op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, op::POP, op::POP, op::PUSH1, 1, op::STOP];
        let mut custom = host(SpecId::OSAKA, ALWAYS);
        custom.execution_config = ExecutionConfig::for_config::<OverridesPop>().with_tier(ALWAYS);
        let (outcome, superinstructions) = run(&legacy_bytecode(code), &mut custom, 1_000);
        assert!(superinstructions);
        assert_eq!(outcome.stop, InstrStop::Stop);
        assert_eq!(outcome.stack, [Word::from(1)]);
        assert_eq!(1_000 - outcome.gas_remaining, 3 + 8 + 1 + 2 + 2 + 3);

        // A config that defines the slot of a superinstruction runs that instruction there.
        let defined = sx::ops::<TestTypes, DefinesSlot>();
        assert!(!defined.is_active(PATTERNS[0]) && base.is_active(PATTERNS[0]));
        let allowed = TierConfig { superinstructions_added_opcodes: true, ..ALWAYS };
        custom.execution_config = ExecutionConfig::for_config::<DefinesSlot>().with_tier(allowed);
        let code = [op::PUSH2, 0, 4, op::JUMP, op::JUMPDEST, SLOT, op::STOP];
        let (outcome, superinstructions) = run(&legacy_bytecode(code), &mut custom, 1_000);
        assert!(superinstructions);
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
}
