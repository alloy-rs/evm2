//! Stack superinstructions.
//!
//! A superinstruction runs a fixed sequence of ordinary instructions with one dispatch. It works on
//! the operand stack like the sequence does, charges the sequence's static gas, and reads the
//! sequence's immediates where they are in the code, so the code keeps its layout: every program
//! counter, jump destination and `PC` value is unchanged.
//!
//! [`translate()`] makes a copy of the code in which the first byte of each match of [`PATTERNS`]
//! holds the pattern's [`Sx::slot`], an opcode the configuration leaves undefined. The interpreter
//! runs that copy on a table whose slot entries run the sequences; the original code, which
//! `CODECOPY` and inspectors see, is unchanged.
//!
//! Superinstructions are internal: translation writes a spare undefined opcode over every
//! instruction of the original code whose byte is a slot in use, so such code halts exactly as
//! before. A sequence is fused only when every opcode in it is defined and unhooked, so translated
//! code never runs an opcode the configuration does not have. Translation follows instruction
//! boundaries as jump destination analysis does, with PUSH as the only instruction with an
//! immediate, so a configuration that defines another one (EIP-8024's DUPN, SWAPN and EXCHANGE)
//! fuses nothing.
//!
//! A superinstruction runs each opcode through the [`SlotLogic`] of its configuration's
//! instruction, on words it keeps in registers, so custom instructions fuse too. PUSH, DUP, SWAP
//! and POP only rename words, and a final jump to a constant that translation checked skips the
//! run-time check. The dispatch checks the stack bounds once for the whole sequence, and charges
//! the static gas of the opcodes that cannot fail up front. When the stack or that gas does not
//! fit, the dispatch runs the first opcode of the sequence on its own, and the rest follow in the
//! code, so each opcode halts at its own check. Opcodes that may fail, such as memory accesses,
//! charge their own static gas as they run, so they halt with the gas the opcodes before them
//! left. A sequence that halts in the middle, by an error or by a custom opcode that stops the
//! frame successfully, leaves the program counter at its start and the stack as it was before it,
//! which only a halt that discards the frame allows.
//!
//! An opcode that a sequence runs gets a program counter at its own place in the code, and must
//! not move it. JUMP and JUMPI, which end a sequence, are the only ones that do.
//!
//! [`SlotLogic`]: super::SlotLogic

mod patterns;
mod translate;

mod arch {
    #[cfg(target_arch = "x86_64")]
    pub(super) mod x86;
}

use super::{
    InstrStop, InterpreterState, Pc, Result, StackMut, Word, op,
    opcode::OpCode,
    private::{Instruction, InstructionFlags, split_gas_state},
};
use crate::{
    EvmConfig, EvmTypesHost, OpcodeConfig, OpcodeSet, SpecId, constants::STACK_LIMIT,
    utils::WordExt,
};
use core::{hint::cold_path, marker::PhantomData};

pub(crate) use patterns::{PATTERNS, Sx};
pub(crate) use translate::{LOOKAHEAD, MAX_LEN, Matcher, Ops, translate};

macro_rules! for_each_pattern {
    ($m:ident) => {
        $m!(
            0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29
            30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59
            60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89
            90 91 92 93 94 95 96 97 98 99 100 101 102 103 104
        )
    };
}

macro_rules! count {
    ($($i:literal)*) => { 0 $(+ { let _ = $i; 1 })* };
}

// A pattern missing from the list would never get its instruction, and the matcher keeps the
// patterns that apply in a `u128`.
const _: () = assert!(for_each_pattern!(count) == PATTERNS.len() && PATTERNS.len() <= 128);

/// Configuration `C` with the superinstructions that apply to it.
pub(crate) struct SxConfig<C>(PhantomData<fn() -> C>);

impl<T: EvmTypesHost, C: EvmConfig<T>> EvmConfig<T> for SxConfig<C> {
    const BASE_SPEC_ID: SpecId = C::BASE_SPEC_ID;
    const OPCODE_CONFIG: &'static OpcodeConfig<T> = &opcode_config::<T, C>();
}

/// For each slot: its pattern's first opcode, the stack words the pattern reads, and the most the
/// stack grows while it runs.
const SLOTS: ([u8; 256], [u8; 256], [u8; 256]) = {
    let (mut first, mut input, mut growth) = ([0; 256], [0; 256], [0; 256]);
    let mut i = 0;
    while i < PATTERNS.len() {
        let sx = PATTERNS[i];
        let (inputs, grows) = sx.stack_bounds();
        first[sx.slot as usize] = sx.op(0);
        input[sx.slot as usize] = inputs as u8;
        growth[sx.slot as usize] = grows as u8;
        i += 1;
    }
    (first, input, growth)
};

/// Returns the first opcode of the superinstruction in slot `op`.
#[inline(always)]
pub(crate) const fn first_op(op: u8) -> u8 {
    SLOTS.0[op as usize]
}

/// Returns whether the superinstruction in slot `op` of `C` can run as one: the stack holds the
/// words it reads, has room for the words it pushes, and `gas` covers the static gas the dispatch
/// charges for it.
///
/// When it cannot, the instructions of the sequence may halt differently, each at its own check, so
/// the dispatch runs the first one on its own and the rest follow in the code.
#[inline(always)]
pub(crate) const fn admits<T: EvmTypesHost, C: EvmConfig<T>>(
    op: u8,
    stack_len: usize,
    gas: u64,
) -> bool {
    stack_len >= SLOTS.1[op as usize] as usize
        && stack_len + SLOTS.2[op as usize] as usize <= STACK_LIMIT
        && gas >= C::OPCODE_CONFIG.static_gas(op) as u64
}

/// The most static gas that an opcode has and still fuses, so that the static gas of the up to
/// eight opcodes of a superinstruction adds up within the `u16` that an instruction charges.
const MAX_STATIC_GAS: u16 = u16::MAX / 8;

/// Returns whether superinstructions run `op` themselves rather than through its logic.
const fn is_structural(op: u8) -> bool {
    matches!(
        op,
        op::POP
            | op::JUMP
            | op::JUMPI
            | op::JUMPDEST
            | op::PUSH0..=op::PUSH32
            | op::DUP1..=op::DUP16
            | op::SWAP1..=op::SWAP16
    )
}

/// Returns the opcodes of `C` as translation sees them. An opcode is fusable when it is defined and
/// unhooked, and either superinstructions run it themselves and `C` keeps its base instruction, or
/// its instruction has logic with the opcode's stack inputs and outputs and sets no program
/// counter. It may also start a superinstruction when `C` keeps its base instruction.
pub(crate) const fn ops<T: EvmTypesHost, C: EvmConfig<T>>() -> Ops {
    let config = C::OPCODE_CONFIG;
    let base = OpcodeConfig::<T>::base::<C>();
    let mut ops =
        Ops { fusable: OpcodeSet::EMPTY, first: OpcodeSet::EMPTY, free: OpcodeSet::EMPTY };
    // The overrides are told from the base table by counting installs, which a table that started
    // from another spec than `C`'s does not allow.
    if config.origin_spec() as u32 != base.origin_spec() as u32 {
        return ops;
    }
    // A jump runs the JUMPDEST it lands on itself, so it fuses only if the JUMPDEST is the base
    // one.
    let jumpdest = !config.is_unknown_opcode(op::JUMPDEST)
        && !config.instruction(op::JUMPDEST).flags.contains(InstructionFlags::HOOKED)
        && !config.is_overridden(&base, op::JUMPDEST);
    let mut i = 0;
    while i < 256 {
        let op = i as u8;
        i += 1;
        if config.is_unknown_opcode(op) {
            ops.free.insert(op);
            continue;
        }
        if config.instruction(op).flags.contains(InstructionFlags::HOOKED)
            || config.static_gas(op) > MAX_STATIC_GAS
        {
            continue;
        }
        let fusable = if is_structural(op) {
            !config.is_overridden(&base, op) && (jumpdest || !matches!(op, op::JUMP | op::JUMPI))
        } else if let Some(logic) = config.slot_logic(op) {
            let info = OpCode::new_or_unknown(op);
            logic.inputs == info.inputs()
                && logic.outputs == info.outputs()
                && !config.instruction(op).flags.contains(InstructionFlags::SETS_PC)
        } else {
            false
        };
        if fusable {
            ops.fusable.insert(op);
            if !config.is_overridden(&base, op) {
                ops.first.insert(op);
            }
        }
    }
    ops
}

/// How a superinstruction of `C` charges the static gas of its opcodes.
struct StaticGas<T, C>(PhantomData<fn() -> (T, C)>);

/// The static gas a superinstruction charges, and when.
#[derive(Clone, Copy)]
struct Charges {
    /// What the dispatch charges before the superinstruction runs: the opcodes before the first
    /// one that may fail.
    up_front: u16,
    /// What the superinstruction charges before running opcode `i`: the static gas of the opcodes
    /// since the last charge, and its own.
    before: [u16; 8],
    /// What it charges after the last opcode that may fail.
    after: u16,
}

impl<T: EvmTypesHost, C: EvmConfig<T>> StaticGas<T, C> {
    /// The opcodes that may fail other than by running out of static gas: those with dynamic gas,
    /// such as memory expansion, and custom ones.
    const FALLIBLE: OpcodeSet = {
        let config = C::OPCODE_CONFIG;
        let base = OpcodeConfig::<T>::base::<C>();
        let mut set = OpcodeSet::EMPTY;
        let mut i = 0;
        while i < 256 {
            let op = i as u8;
            i += 1;
            if !config.is_unknown_opcode(op)
                && !is_structural(op)
                && (config.instruction(op).flags.contains(InstructionFlags::DYNAMIC_GAS)
                    || config.is_overridden(&base, op))
            {
                set.insert(op);
            }
        }
        set
    };

    /// Returns the charges of `sx`.
    ///
    /// The interpreter charges each opcode's static gas just before it runs, so an opcode that
    /// may fail does so with the gas that the opcodes before it left, and halts as it does there.
    /// Opcodes that cannot fail are charged together with the next one that can, or at the
    /// start for those before the first, which the dispatch checks (see [`admits`]).
    const fn charges(sx: Sx) -> Charges {
        let mut charges = Charges { up_front: 0, before: [0; 8], after: 0 };
        let (mut fallible, mut pending) = (false, 0);
        let mut i = 0;
        while i < sx.len() {
            let gas = C::OPCODE_CONFIG.static_gas(sx.op(i));
            if Self::FALLIBLE.contains(sx.op(i)) {
                charges.before[i] = pending + gas;
                (fallible, pending) = (true, 0);
            } else if fallible {
                pending += gas;
            } else {
                charges.up_front += gas;
            }
            i += 1;
        }
        charges.after = pending;
        charges
    }
}

/// Returns `C`'s opcode config with an instruction for the slot of each superinstruction that
/// applies, charging the static gas that the dispatch charges for it.
const fn opcode_config<T: EvmTypesHost, C: EvmConfig<T>>() -> OpcodeConfig<T> {
    let ops = ops::<T, C>();
    let mut config = C::OPCODE_CONFIG.copied();
    macro_rules! set {
        ($($i:literal)*) => {$(
            let sx = PATTERNS[$i];
            if ops.is_active(sx) {
                config.set_instruction::<SxInstr<C, $i>>(sx.slot, StaticGas::<T, C>::charges(sx).up_front);
            }
        )*};
    }
    for_each_pattern!(set);
    config
}

/// Superinstruction `I` of [`PATTERNS`], running `C`'s instructions.
pub(crate) struct SxInstr<C, const I: usize>(PhantomData<fn() -> C>);

impl<T: EvmTypesHost, C: EvmConfig<T>, const I: usize> Instruction<T> for SxInstr<C, I> {
    const FLAGS: InstructionFlags = flags::<T, C>(PATTERNS[I]);

    #[inline(always)]
    fn execute(
        pc: &mut Pc,
        stack: StackMut<'_>,
        state: &mut InterpreterState<'_, '_, T>,
    ) -> Result {
        run::<T, C, I>(pc, stack, state)
    }
}

const fn flags<T: EvmTypesHost, C: EvmConfig<T>>(sx: Sx) -> InstructionFlags {
    let mut flags = InstructionFlags::SETS_PC.union(InstructionFlags::SUPERINSTRUCTION);
    // A jump charges the JUMPDEST it skips.
    if matches!(sx.op(sx.len() - 1), op::JUMP | op::JUMPI) {
        flags = flags.union(InstructionFlags::DYNAMIC_GAS);
    }
    // Opcodes that may fail charge their own gas, which the interpreter keeps current for them.
    let mut i = 0;
    while i < sx.len() {
        if StaticGas::<T, C>::FALLIBLE.contains(sx.op(i)) {
            flags = flags.union(InstructionFlags::DYNAMIC_GAS);
        }
        i += 1;
    }
    flags
}

/// No value.
const NONE: u8 = u8::MAX;

/// Values a plan may hold: the input words, then one per opcode that produces a word.
const VALS: usize = 16;

/// One opcode of a plan: the values it reads, the top first, the value it writes, and the code
/// offset of a PUSH immediate.
#[derive(Clone, Copy)]
struct Step {
    inputs: [u8; 2],
    output: u8,
    imm: u8,
}

/// A superinstruction compiled to straight-line code over numbered values.
///
/// The stack words it reads are values `0..input`, value `k` being the word `k + 1` deep. PUSH,
/// DUP, SWAP and POP only move value numbers; every other opcode makes a new value. When the
/// sequence ends, `out` holds the values of the stack slots from `input` deep up, and only slots
/// whose value changed are written.
#[derive(Clone, Copy)]
struct Plan {
    input: usize,
    steps: [Step; 8],
    out: [u8; VALS],
    out_len: usize,
    /// The final JUMP or JUMPI's target and condition.
    jump: [u8; 2],
}

const fn plan(sx: Sx) -> Plan {
    let (input, growth) = sx.stack_bounds();
    let offsets = sx.offsets();
    assert!(input + growth <= VALS);
    let mut stack = [NONE; VALS];
    let mut len = 0;
    while len < input {
        stack[len] = (input - 1 - len) as u8;
        len += 1;
    }
    let mut vals = input;
    let none = Step { inputs: [NONE; 2], output: NONE, imm: 0 };
    let mut p = Plan { input, steps: [none; 8], out: [NONE; VALS], out_len: 0, jump: [NONE; 2] };
    let mut i = 0;
    while i < sx.len() {
        let op = sx.op(i);
        let mut s = none;
        match op {
            op::JUMPDEST => {}
            op::POP => len -= 1,
            op::DUP1..=op::DUP16 => {
                stack[len] = stack[len - (op - op::DUP1) as usize - 1];
                len += 1;
            }
            op::SWAP1..=op::SWAP16 => {
                stack.swap(len - 1, len - (op - op::SWAP1) as usize - 2);
            }
            _ => {
                let info = OpCode::new_or_unknown(op);
                let (inputs, outputs) = (info.inputs() as usize, info.outputs() as usize);
                assert!(inputs <= 2 && outputs <= 1, "unsupported opcode in a pattern");
                let mut k = 0;
                while k < inputs {
                    s.inputs[k] = stack[len - 1 - k];
                    k += 1;
                }
                len -= inputs;
                if matches!(op, op::JUMP | op::JUMPI) {
                    p.jump = s.inputs;
                }
                if outputs == 1 {
                    s.output = vals as u8;
                    stack[len] = s.output;
                    len += 1;
                    vals += 1;
                }
                if op >= op::PUSH1 && op <= op::PUSH32 {
                    s.imm = offsets[i] as u8 + 1;
                }
            }
        }
        p.steps[i] = s;
        i += 1;
    }
    assert!(vals <= VALS);
    p.out = stack;
    p.out_len = len;
    p
}

/// Reads the `n`-byte big-endian immediate at `p`. Code is padded past its end, so reading up to
/// 32 bytes past an instruction stays in bounds.
///
/// # Safety
///
/// `p` must point into code that is padded by at least 32 bytes past the instruction, and `n`
/// must be at most 32.
#[inline(always)]
unsafe fn immediate(p: *const u8, n: usize) -> Word {
    if n == 0 {
        return Word::ZERO;
    }
    // SAFETY: The caller keeps 8 bytes from `p` in the padded code.
    let be = |p: *const u8| u64::from_be_bytes(unsafe { p.cast::<[u8; 8]>().read_unaligned() });
    if n <= 8 {
        return Word::from(be(p) >> (8 * (8 - n)));
    }
    let mut limbs = [0; 4];
    let mut rest = n;
    let mut i = 0;
    while rest >= 8 {
        // SAFETY: `rest - 8` is below `n`, so the 8 bytes from there end within the padding.
        limbs[i] = be(unsafe { p.add(rest - 8) });
        rest -= 8;
        i += 1;
    }
    if rest > 0 {
        limbs[i] = be(p) >> (8 * (8 - rest));
    }
    Word::from_limbs(limbs)
}

/// Spends `gas`, which the interpreter keeps current for the instructions that call this.
#[inline(always)]
fn spend<T: EvmTypesHost>(state: &mut InterpreterState<'_, '_, T>, gas: u16) -> Result {
    // SAFETY: `state` is valid for the call.
    let (tracker, _) = unsafe { split_gas_state(&raw mut *state) };
    tracker.spend(gas as u64)
}

/// What superinstruction `I` computes from its pattern alone. These are associated constants, so
/// the compiler evaluates each once for all configs and types instead of once per instantiation of
/// [`run`].
struct Pattern<const I: usize>;

impl<const I: usize> Pattern<I> {
    const PLAN: Plan = plan(PATTERNS[I]);
    const GROWTH: usize = PATTERNS[I].stack_bounds().1;
    const LEN: usize = PATTERNS[I].len();
    const OFFSETS: [usize; 9] = PATTERNS[I].offsets();
    const STATIC_JUMP: Option<usize> = PATTERNS[I].static_jump();
}

/// The static gas that superinstruction `I` charges under `C`.
struct Charged<T, C, const I: usize>(PhantomData<fn() -> (T, C)>);

impl<T: EvmTypesHost, C: EvmConfig<T>, const I: usize> Charged<T, C, I> {
    const CHARGES: Charges = StaticGas::<T, C>::charges(PATTERNS[I]);
}

/// Reads the input words of superinstruction `I` from `window`, the stack slots it reads, into the
/// values of its plan.
///
/// This and [`scatter`] depend on the pattern only, so that the compiler generates them once for
/// all configs and types.
///
/// # Safety
///
/// `window` must hold the `input` words of the pattern.
#[inline(always)]
unsafe fn gather<const I: usize>(window: *const Word) -> [Word; VALS] {
    let input = Pattern::<I>::PLAN.input;
    let mut v = [Word::ZERO; VALS];
    macro_rules! inputs {
        ($($k:literal)*) => {$(
            if const { $k < Pattern::<I>::PLAN.input } {
                // SAFETY: The value is within the stack's length.
                v[$k] = unsafe { window.add(input - 1 - $k).read() };
            }
        )*};
    }
    inputs!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
    v
}

/// Writes the output words of superinstruction `I` from the values `v` of its plan to `window`.
///
/// # Safety
///
/// `window` must have room for the `out_len` words of the pattern.
#[inline(always)]
unsafe fn scatter<const I: usize>(window: *mut Word, v: &[Word; VALS]) {
    macro_rules! outputs {
        ($($k:literal)*) => {$(
            if const { $k < Pattern::<I>::PLAN.out_len } {
                // A slot keeps its word when it holds the input that was there.
                if const {
                    let id = Pattern::<I>::PLAN.out[$k] as usize % VALS;
                    let input = Pattern::<I>::PLAN.input;
                    !(id < input && input - 1 - id == $k)
                } {
                    // SAFETY: The slot is below the checked limit.
                    unsafe { window.add($k).write(v[const { Pattern::<I>::PLAN.out[$k] as usize % VALS }]) };
                }
            }
        )*};
    }
    outputs!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
}

/// Runs superinstruction `I` with `C`'s instructions.
#[inline(always)]
fn run<T: EvmTypesHost, C: EvmConfig<T>, const I: usize>(
    pc: &mut Pc,
    stack: StackMut<'_>,
    state: &mut InterpreterState<'_, '_, T>,
) -> Result {
    let input = Pattern::<I>::PLAN.input;
    let growth = Pattern::<I>::GROWTH;
    let out_len = Pattern::<I>::PLAN.out_len;
    let span = Pattern::<I>::OFFSETS[Pattern::<I>::LEN];

    // SAFETY: Words below the length are initialized, and the dispatch checked the stack bounds
    // (see `admits`), which keep every access in bounds.
    let (base, stack_len) = unsafe { stack.into_raw_parts() };
    let height = *stack_len;
    debug_assert!(height >= input && height + growth <= STACK_LIMIT);
    // The stack slots the sequence reads and writes, from `input` deep.
    // SAFETY: The stack holds `input` words.
    let window = unsafe { base.add(height - input) };
    let code = pc.as_ptr();
    // SAFETY: The window holds the `input` words.
    let mut v = unsafe { gather::<I>(window) };

    macro_rules! steps {
        ($($i:literal)*) => {$(
            if const { $i < Pattern::<I>::LEN } {
                let op = const { PATTERNS[I].op($i) };
                let step = Pattern::<I>::PLAN.steps[$i];
                let (a, b, out) =
                    (step.inputs[0] as usize % VALS, step.inputs[1] as usize % VALS, step.output as usize % VALS);
                if const { matches!(PATTERNS[I].op($i), op::PUSH0..=op::PUSH32) } {
                    // SAFETY: The immediate is in the padded code.
                    v[out] = unsafe { immediate(code.add(step.imm as usize), (op - op::PUSH0) as usize) };
                } else if const { !is_structural(PATTERNS[I].op($i)) } {
                    let Some(logic) = (const { C::OPCODE_CONFIG.slot_logic(PATTERNS[I].op($i)) }) else {
                        unreachable!()
                    };
                    let before = Charged::<T, C, I>::CHARGES.before[$i];
                    if before != 0 {
                        spend(state, before)?;
                    }
                    // The opcode's stack slots, deepest first.
                    let mut slots = match logic.inputs {
                        2 => [v[b], v[a]],
                        1 => [v[a], Word::ZERO],
                        _ => [Word::ZERO; 2],
                    };
                    let used = logic.inputs.max(logic.outputs) as usize;
                    // The opcode sees its own place in the code.
                    // SAFETY: The opcode is in the code.
                    let mut here = Pc::new(unsafe { code.add(Pattern::<I>::OFFSETS[$i]) });
                    // SAFETY: `slots` holds the `used` words of the opcode.
                    unsafe { (logic.run)(&mut here, state, &mut slots[..used])? };
                    if logic.outputs == 1 {
                        v[out] = slots[0];
                    }
                }
            }
        )*};
    }
    steps!(0 1 2 3 4 5 6 7);
    let after = Charged::<T, C, I>::CHARGES.after;
    if after != 0 {
        spend(state, after)?;
    }

    // SAFETY: The window has room for the `out_len` words.
    unsafe { scatter::<I>(window, &v) };
    *stack_len = height - input + out_len;

    let [target, cond] = Pattern::<I>::PLAN.jump;
    let taken = target != NONE && (cond == NONE || !v[cond as usize % VALS].is_zero_limbs());
    if !taken {
        if target != NONE {
            cold_path();
        }
        // SAFETY: The sequence is in the code.
        unsafe { pc.advance_unchecked(span) };
        return Ok(());
    }
    match Pattern::<I>::STATIC_JUMP {
        // Translation fused this jump only because its constant target is a jump destination.
        Some(n) if n <= 8 => {
            let at = Pattern::<I>::OFFSETS[Pattern::<I>::LEN - 2] + 1;
            // SAFETY: The immediate is in the padded code.
            let target = (unsafe {
                u64::from_be_bytes(code.add(at).cast::<[u8; 8]>().read_unaligned()) >> (8 * (8 - n))
            }) as usize;
            // SAFETY: `target` is a jump destination.
            unsafe { pc.set_unchecked(state.bytecode(), target) };
        }
        _ => {
            // The condition holds; the target is checked as `JUMP` does.
            let target = v[target as usize % VALS].to_usize_saturated();
            if !state.bytecode().is_valid_jumpdest(target) {
                cold_path();
                return Err(InstrStop::InvalidJump);
            }
            // SAFETY: `target` is a jump destination.
            unsafe { pc.set_unchecked(state.bytecode(), target) };
        }
    }
    // Run the JUMPDEST the jump lands on, unless translation fused it with what follows, and
    // continue after it: the table backends then save a hard-to-predict dispatch.
    // SAFETY: `pc` is at a jump destination, in the code.
    let skip = (unsafe { *pc.as_ptr() } == op::JUMPDEST) as usize;
    // SAFETY: `state` is valid for the call.
    let (gas, _) = unsafe { split_gas_state(&raw mut *state) };
    gas.spend(skip as u64 * const { C::OPCODE_CONFIG.static_gas(op::JUMPDEST) as u64 })?;
    // SAFETY: Past a JUMPDEST is the next instruction.
    unsafe { pc.advance_unchecked(skip) };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BaseEvmConfig, BaseEvmConfigSelector, ExecutionConfig,
        interpreter::{InstrStop, Interpreter, Message},
        test_utils::{TestHost, TestTypes, legacy_bytecode, test_message},
        tier::TierConfig,
    };
    use alloc::vec::Vec;
    use evm2_macros::instruction;
    use op::*;
    use patterns::tests::sx;

    /// What a frame's caller can observe: the halt reason, and after a normal halt, the rest. An
    /// exceptional halt consumes all gas and discards the frame's state.
    #[derive(Debug, PartialEq, Eq)]
    enum Outcome {
        Halted {
            stop: InstrStop,
            gas: u64,
            refund: i64,
            stack: Vec<Word>,
            memory: Vec<u8>,
            output: Vec<u8>,
        },
        Exceptional(InstrStop),
    }

    fn run(code: &[u8], gas_limit: u64, config: ExecutionConfig<TestTypes>, sx: bool) -> Outcome {
        // Call data and a value, for CALLDATALOAD, CALLDATASIZE and CALLVALUE.
        let input: Vec<u8> = (0..68u8).map(|i| i.wrapping_mul(37) ^ 0xA5).collect();
        let message = Message::<TestTypes> {
            code: legacy_bytecode(code.to_vec()),
            gas_limit,
            input: alloy_primitives::Bytes::from(input).into(),
            value: Word::from(0x1234_5678u64),
            ..test_message()
        };
        let mut interpreter = Interpreter::<TestTypes>::new(&message);
        let mut host = TestHost { spec_id: config.base_spec_id(), ..TestHost::default() };
        host.execution_config =
            config.with_tier(TierConfig { superinstructions: sx, ..TierConfig::eager() });
        let stop = interpreter.run(&mut host).expect("no host errors");
        let output = interpreter.output().to_vec();
        let (stack, stack_len, gas, memory, _) = interpreter.into_parts();
        if !(stop.is_success() || stop.is_revert()) {
            return Outcome::Exceptional(stop);
        }
        // SAFETY: The first `stack_len` words are initialized.
        let stack =
            unsafe { core::slice::from_raw_parts(stack.0.as_ptr().cast::<Word>(), stack_len) };
        Outcome::Halted {
            stop,
            gas: gas.remaining(),
            refund: gas.refunded(),
            stack: stack.to_vec(),
            memory: memory.slice(0, memory.len()).to_vec(),
            output,
        }
    }

    fn spec_config(spec: SpecId) -> ExecutionConfig<TestTypes> {
        ExecutionConfig::for_base_spec::<BaseEvmConfigSelector>(spec)
    }

    /// Random code made mostly of pattern opcodes, with jumps to its own JUMPDESTs.
    fn random_code(next: &mut impl FnMut() -> u64) -> Vec<u8> {
        let alphabet: Vec<u8> =
            PATTERNS.iter().flat_map(|p| (0..p.len()).map(move |i| p.op(i))).collect();
        let n = 4 + (next() % 120) as usize;
        let mut code = Vec::new();
        let mut targets = Vec::new();
        for _ in 0..n {
            let r = next();
            let op = match r % 16 {
                0 => op::JUMPDEST,
                1 => (r >> 8) as u8,
                _ => alphabet[(r >> 8) as usize % alphabet.len()],
            };
            if op == op::JUMPDEST {
                targets.push(code.len());
            }
            code.push(op);
            if (op::PUSH1..=op::PUSH32).contains(&op) {
                let len = (op - op::PUSH1 + 1) as usize;
                let small = !(r >> 20).is_multiple_of(4);
                for i in 0..len {
                    let byte = if small && i + 2 < len { 0 } else { (next() >> 13) as u8 };
                    code.push(if small && i + 1 == len { byte & 0x7F } else { byte });
                }
            }
        }
        // Point some PUSH2 immediates at JUMPDESTs.
        let mut pc = 0;
        while pc < code.len() {
            let op = code[pc];
            if op == op::PUSH2
                && pc + 2 < code.len()
                && !targets.is_empty()
                && next().is_multiple_of(2)
            {
                let t = targets[(next() as usize) % targets.len()] as u16;
                code[pc + 1..pc + 3].copy_from_slice(&t.to_be_bytes());
            }
            pc += if (op::PUSH1..=op::PUSH32).contains(&op) {
                (op - op::PUSH1) as usize + 2
            } else {
                1
            };
        }
        code
    }

    fn osaka_matcher() -> super::Matcher {
        super::Matcher::new(super::ops::<TestTypes, BaseEvmConfig<{ SpecId::OSAKA as u32 }>>())
    }

    #[test]
    fn matches_regular_dispatch() {
        let mut s = 0x853C49E6748FEA9Bu64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let matcher = osaka_matcher();
        let mut fused = 0;
        for round in 0..30_000 {
            let spec = match round % 4 {
                0 | 1 => SpecId::OSAKA,
                2 => SpecId::BYZANTIUM,
                _ => SpecId::AMSTERDAM,
            };
            let mut code = random_code(&mut next);
            // A prefix of pushes, so sequences see a stack.
            let mut prefix = Vec::new();
            for _ in 0..(next() % 6) {
                prefix.extend([op::PUSH1, (next() >> 7) as u8 & 0x3F]);
            }
            prefix.append(&mut code);
            let code = prefix;
            let gas = match next() % 4 {
                0 => next() % 64,
                1 => next() % 400,
                _ => next() % 30_000,
            };
            let regular = run(&code, gas, spec_config(spec), false);
            let sx = run(&code, gas, spec_config(spec), true);
            assert_eq!(regular, sx, "round {round} spec {spec:?} gas {gas} code {code:02x?}");
            if spec == SpecId::OSAKA {
                let bytecode = legacy_bytecode(code.clone());
                let jumps = bytecode.jump_table().as_slice();
                let out = super::translate(bytecode.bytes_slice(), code.len(), &matcher, jumps);
                fused += (out[..code.len()] != code[..]) as usize;
            }
        }
        assert!(fused > 5_000, "only {fused} programs fused");
    }

    /// ADD, plus one, for 7 more gas.
    #[instruction(dynamic_gas)]
    fn add_plus_one(cx: _, [a, b]: [Word]) -> Result<out> {
        cx.gas.spend(7)?;
        *out = a.wrapping_add(*b).wrapping_add(Word::from(1));
    }

    struct PlusOne;

    impl EvmConfig<TestTypes> for PlusOne {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &plus_one();
    }

    const fn plus_one() -> OpcodeConfig<TestTypes> {
        let mut config =
            OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
        config.set_instruction::<add_plus_one<TestTypes>>(op::ADD, 3);
        config
    }

    /// ADD, plus the opcode at its own place in the code, which a fused ADD must still see.
    #[instruction(EvmTypes = TestTypes)]
    fn add_opcode(cx: _, [a, b]: [Word]) -> out {
        *out = a.wrapping_add(*b).wrapping_add(Word::from(cx.pc.op()));
    }

    struct AddsOpcode;

    impl EvmConfig<TestTypes> for AddsOpcode {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_instruction::<add_opcode>(op::ADD, 3);
            config
        };
    }

    /// A JUMPDEST that costs more, a PUSH1 whose static gas with that of the opcodes it fuses with
    /// overflows a `u16`, and a JUMPDEST that does something else.
    struct DearJumpdest;

    impl EvmConfig<TestTypes> for DearJumpdest {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_static_gas(op::JUMPDEST, 5);
            config.set_static_gas(op::PUSH1, u16::MAX);
            config
        };
    }

    /// A table of an older spec than its config names, with a custom PUSH0 that the older spec does
    /// not define.
    struct OldTable;

    impl EvmConfig<TestTypes> for OldTable {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::MERGE as u32 }>>();
            config.set_instruction::<pushing_jumpdest>(op::PUSH0, 2);
            config
        };
    }

    #[instruction(no_stack_preamble, EvmTypes = TestTypes)]
    fn pushing_jumpdest() -> Result {
        stack.push(Word::from(9))
    }

    struct OverridesJumpdest;

    impl EvmConfig<TestTypes> for OverridesJumpdest {
        const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config =
                OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
            config.set_instruction::<pushing_jumpdest>(op::JUMPDEST, 1);
            config
        };
    }

    /// Opcodes that a sequence runs see their own opcode and place in the code, and a jump runs the
    /// JUMPDEST it lands on with the gas and the instruction of its config.
    #[test]
    fn custom_opcodes_see_their_place() {
        // PUSH1 ADD, with a custom ADD that adds its own opcode.
        let code = [PUSH1, 7, PUSH1, 5, PUSH1, 1, ADD, STOP];
        let config = ExecutionConfig::<TestTypes>::for_config::<AddsOpcode>;
        assert!(super::ops::<TestTypes, AddsOpcode>().fusable.contains(ADD));
        let regular = run(&code, 100, config(), false);
        assert_eq!(regular, run(&code, 100, config(), true));
        let Outcome::Halted { stack, .. } = regular else { panic!("halted") };
        assert_eq!(stack, [Word::from(7), Word::from(6 + ADD as u64)]);

        // ADD MLOAD, with the custom ADD first: it may follow another opcode in a sequence but not
        // start one, since it would see the slot as its opcode.
        let code = [PUSH1, 0, PUSH1, 0, ADD, MLOAD, STOP];
        let ops = super::ops::<TestTypes, AddsOpcode>();
        assert!(ops.fusable.contains(ADD) && !ops.first.contains(ADD) && ops.first.contains(MLOAD));
        for gas in 0..40 {
            assert_eq!(run(&code, gas, config(), false), run(&code, gas, config(), true), "{gas}");
        }

        // PUSH2 JUMP to a JUMPDEST, with another JUMPDEST: no jump fuses.
        let code = [PUSH2, 0, 4, JUMP, JUMPDEST, STOP];
        for gas in 0..40 {
            let dear = ExecutionConfig::<TestTypes>::for_config::<DearJumpdest>;
            assert_eq!(run(&code, gas, dear(), false), run(&code, gas, dear(), true), "gas {gas}");
            let other = ExecutionConfig::<TestTypes>::for_config::<OverridesJumpdest>;
            assert_eq!(
                run(&code, gas, other(), false),
                run(&code, gas, other(), true),
                "gas {gas}"
            );
        }
        let ops = super::ops::<TestTypes, OverridesJumpdest>();
        assert!(!ops.fusable.contains(JUMP) && !ops.fusable.contains(JUMPI));
        // The dearer one has its gas charged in the jump, which still fuses.
        let outcome =
            run(&code, 100, ExecutionConfig::<TestTypes>::for_config::<DearJumpdest>(), true);
        let Outcome::Halted { gas, .. } = outcome else { panic!("halted") };
        assert_eq!(100 - gas, 3 + 8 + 5);
    }

    #[test]
    fn expensive_opcodes_do_not_fuse() {
        let ops = super::ops::<TestTypes, DearJumpdest>();
        assert!(!ops.fusable.contains(PUSH1) && ops.fusable.contains(PUSH2));
        // PUSH1 ADD is a pattern, and its sum of static gas would not fit.
        let code = [PUSH1, 1, PUSH1, 2, ADD, STOP];
        let config = ExecutionConfig::<TestTypes>::for_config::<DearJumpdest>;
        for gas in [0, 3, 65535, 65536, 131070, 131073, 200_000] {
            assert_eq!(run(&code, gas, config(), false), run(&code, gas, config(), true), "{gas}");
        }
    }

    #[test]
    fn nothing_fuses_on_a_table_of_another_spec() {
        // Overrides cannot be told from the base table of a spec that the table did not start from.
        assert_eq!(super::ops::<TestTypes, OldTable>(), super::Ops::default());
    }

    #[test]
    fn fuses_custom_instructions() {
        assert!(super::ops::<TestTypes, PlusOne>().fusable.contains(ADD));
        // PUSH1 7 PUSH1 5 | DUP2 ADD: the second superinstruction runs the custom ADD.
        let code = [PUSH1, 7, PUSH1, 5, DUP2, ADD, STOP];
        let config = ExecutionConfig::<TestTypes>::for_config::<PlusOne>;
        let regular = run(&code, 100, config(), false);
        let fused = run(&code, 100, config(), true);
        assert_eq!(regular, fused);
        let Outcome::Halted { stack, gas, .. } = fused else { panic!("halted") };
        assert_eq!((stack, gas), (alloc::vec![Word::from(7), Word::from(13)], 100 - 9 - 3 - 7));
        let matcher = super::Matcher::new(super::ops::<TestTypes, PlusOne>());
        let bytecode = legacy_bytecode(code.to_vec());
        let jumps = bytecode.jump_table().as_slice();
        let out = super::translate(bytecode.bytes_slice(), code.len(), &matcher, jumps);
        assert_eq!(out[4], sx(&[DUP2, ADD]).slot);
    }

    /// Every exceptional halt of a sequence, at every gas limit around the point where it halts.
    #[test]
    fn halts_like_regular_dispatch() {
        let full = alloc::vec![PUSH0; 1024];
        let programs: &[(&str, Vec<u8>)] = &[
            // Underflow at the first opcode, and at a later one.
            ("underflow", alloc::vec![DUP1, PUSH4, 1, 2, 3, 4, EQ, PUSH2, 0, 14, JUMPI, JUMPDEST]),
            ("underflow later", alloc::vec![PUSH1, 1, SWAP1, POP, STOP]),
            // Overflow at the last push of a sequence, and at the first.
            ("overflow", [&full[..1022], &[PUSH1, 1, PUSH1, 2, PUSH1, 3, STOP]].concat()),
            ("overflow first", [&full[..], &[PUSH2, 0, 0, JUMPI]].concat()),
            // A jump to what is no JUMPDEST, as a constant that translation leaves alone and as a
            // value that is computed.
            ("bad constant", alloc::vec![PUSH1, 1, PUSH2, 0, 9, JUMPI, STOP, STOP, STOP, STOP]),
            ("bad target", alloc::vec![PUSH1, 7, PUSH1, 1, SWAP1, JUMP, STOP, STOP]),
            // Memory expansion that a later opcode's static gas would starve, then a failing
            // one: the halts differ by where the gas runs out.
            ("starved", alloc::vec![PUSH1, 0x38, DUP1, MLOAD, PUSH1, 1, POP, STOP]),
            ("starved twice", alloc::vec![PUSH1, 0x38, DUP1, MLOAD, PUSH1, 0xFF, DUP1, MLOAD, POP]),
            // A slot byte that is a later fork's opcode halts as that, not as an unknown one.
            ("slot byte", alloc::vec![PUSH2, 0, 4, JUMP, JUMPDEST, EXCHANGE]),
        ];
        for (name, code) in programs {
            let mut halted = false;
            for gas in 0..200 {
                let regular = run(code, gas, spec_config(SpecId::OSAKA), false);
                let fused = run(code, gas, spec_config(SpecId::OSAKA), true);
                assert_eq!(regular, fused, "{name}, gas {gas}");
                halted |= matches!(regular, Outcome::Exceptional(_));
            }
            assert!(halted, "{name} never halts exceptionally");
        }
    }

    #[test]
    fn applies_per_spec() {
        let on = |spec| spec_config(spec).with_tier(TierConfig::eager()).sx_table().is_some();
        assert!(on(SpecId::FRONTIER));
        assert!(on(SpecId::OSAKA));
        // EIP-8024 gives DUPN, SWAPN and EXCHANGE immediates, which translation does not follow.
        assert!(!on(SpecId::AMSTERDAM));
    }
}
