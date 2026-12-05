use super::{InspectMode, run_state};
use crate::{
    BaseEvmConfigSelector, EvmConfig, EvmTypesHost,
    evm::config::SelectorOpcodeConfig,
    interpreter::{
        CachedTop, InstrStop, Interpreter, InterpreterState, Pc, RawStack, Result, Word,
        gas::RemainingGas,
        op,
        private::{InstructionFlags, InstructionImplFn},
    },
};
use core::{hint::cold_path, mem::MaybeUninit, ptr};

/// Half of the top stack word, which the handlers pass in a vector register while it is cached.
type Half = MaybeUninit<
    core::cfg_select! {
        all(target_arch = "x86_64", target_feature = "sse2") => core::arch::x86_64::__m128i,
        _ => u128,
    },
>;

const UNINIT: Half = MaybeUninit::uninit();

/// Tail instruction function pointer.
type TailInstrFn<T> = extern_table!(
    fn(
        pc: Pc,
        stack: RawStack<'_>,
        remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        instructions: *const (),
        top_lo: Half,
        top_hi: Half,
    )
);

/// Tail instruction dispatch table. The handlers in `memory` run with the whole stack in memory.
/// The handlers in `cached` run with the top word in their last two arguments, low half first, and
/// a stale top slot. Handlers receive a pointer to the table.
#[repr(C)]
pub(crate) struct TailInstrTable<T: EvmTypesHost> {
    memory: [TailInstrFn<T>; 256],
    cached: [TailInstrFn<T>; 256],
}

impl<T: EvmTypesHost> Clone for TailInstrTable<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: EvmTypesHost> Copy for TailInstrTable<T> {}

pub(super) type RawInstrTable<T> = TailInstrTable<T>;

#[inline(always)]
pub(in crate::interpreter) fn run<T: EvmTypesHost>(
    interpreter: &mut Interpreter<'_, '_, T>,
    instructions: &RawInstrTable<T>,
) -> InstrStop {
    let remaining_gas = RemainingGas::new(interpreter.gas.remaining());
    let (state, pc, stack) = run_state(interpreter);
    let instr = instructions.memory[pc.op() as usize];
    let instructions = ptr::from_ref(instructions).cast();
    instr(pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT);
    state.result().unwrap_err()
}

/// Returns the handler of the instruction at `pc` in the `memory` or `cached` section.
///
/// # Safety
///
/// `instructions` must point to a [`TailInstrTable`].
#[inline(always)]
unsafe fn next<T: EvmTypesHost>(instructions: *const (), pc: Pc, cached: bool) -> TailInstrFn<T> {
    let index = pc.op() as usize + if cached { 256 } else { 0 };
    unsafe { *instructions.cast::<TailInstrFn<T>>().add(index) }
}

extern_table! {
    // Without alignment, each handler's offset inside its 64-byte line depends on unrelated code
    // size. Aligned handlers run faster and vary less across layouts.
    #[cfg_attr(target_arch = "x86_64", rustc_align(64))]
    pub(super) fn dispatch<
        T: EvmTypesHost,
        C: EvmConfig<T>,
        M: InspectMode<T>,
        const OP: u8,
        const CACHED: bool,
    >(
        mut pc: Pc,
        mut stack: RawStack<'_>,
        mut remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        instructions: *const (),
        top_lo: Half,
        top_hi: Half,
    ) {
        let instruction = C::OPCODE_CONFIG.instruction(OP);
        let instr: InstructionImplFn<T> = instruction.instr;
        let cached_instr = instruction.cached;
        let dynamic_gas = instruction.flags.contains(InstructionFlags::DYNAMIC_GAS);
        let hooked = instruction.flags.contains(InstructionFlags::HOOKED);
        // A cheap instruction loads the top word on entry, so that it leaves its output there.
        if CACHED {
            // SAFETY: Handlers enter the `cached` section with the top word of a non-empty stack.
            unsafe { core::hint::assert_unchecked(stack.len() > 0) };
        }
        let fill = const { caches_top::<T, C, M>(OP) && OP != op::JUMPDEST };
        let cache = CACHED || (fill && stack.len() > 0);
        let mut top = CachedTop {
            word: if CACHED {
                // SAFETY: Handlers enter the `cached` section with the top word.
                unsafe { join(top_lo, top_hi) }
            } else if cache {
                // SAFETY: The stack is not empty, and memory holds the whole stack.
                unsafe { stack.top_ptr().read() }
            } else {
                Word::ZERO
            },
            in_memory: !cache,
        };
        if M::INSPECT {
            // Handlers that skip the hooks keep the gas in a register.
            state.gas_mut().set_remaining(remaining_gas.get());
            M::step(state, pc, stack.len());
            remaining_gas.set(state.gas_mut().remaining());
            if state.result().is_err() {
                cold_path();
                tail_return!(tail_call_restore(
                    pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT
                ));
            }
        }
        if let Err(e) = pre_step::<T, C>(&mut remaining_gas, OP) {
            cold_path();
            state.set_result(Err(e));
            if M::INSPECT {
                state.gas_mut().set_remaining(remaining_gas.get());
                M::step_end(state, pc, stack.len());
                remaining_gas.set(state.gas_mut().remaining());
            }
            write_back(stack, &top);
            tail_return!(tail_call_restore(
                pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT
            ));
        }
        if M::INSPECT || dynamic_gas {
            state.gas_mut().set_remaining(remaining_gas.get());
        }
        if hooked {
            state.set_pc_stack_len(pc.as_ptr(), stack.len());
        }
        let (r, stack_len) = {
            // SAFETY: This is the only stack borrow outside inspector callbacks.
            let mut stack_view = unsafe { stack.borrow() };
            let r = if cache {
                let Some(cached_instr) = cached_instr else { unreachable!() };
                cached_instr(&mut pc, stack_view.as_mut_cached(&mut top), state)
            } else {
                instr(&mut pc, stack_view.as_mut(), state)
            };
            (r, stack_view.len)
        };
        stack.set_len(stack_len);
        if dynamic_gas {
            remaining_gas.set(state.gas_mut().remaining());
        }
        if let Err(e) = r {
            cold_path();
            state.set_result(Err(e));
            if M::INSPECT {
                M::step_end(state, pc, stack.len());
                remaining_gas.set(state.gas_mut().remaining());
            }
            write_back(stack, &top);
            tail_return!(tail_call_restore(
                pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT
            ));
        }
        super::inc_pc(&mut pc, OP);
        if hooked {
            state.note_inspector_config_change();
            if !M::INSPECT && state.reload_requested() {
                // The frame continues after the instruction on the table for the new config.
                cold_path();
                state.set_result(Err(InstrStop::Reload));
                write_back(stack, &top);
                tail_return!(tail_call_restore(
                    pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT
                ));
            }
        }
        if M::INSPECT {
            M::step_end(state, pc, stack.len());
            remaining_gas.set(state.gas_mut().remaining());
            if state.result().is_err() {
                cold_path();
                tail_return!(tail_call_restore(
                    pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT
                ));
            }
        }
        if !top.in_memory {
            let [top_lo, top_hi] = split(top.word);
            // SAFETY: `instructions` points to a `TailInstrTable`.
            let instr = unsafe { next::<T>(instructions, pc, true) };
            tail_return!(instr(pc, stack, remaining_gas, state, instructions, top_lo, top_hi));
        }
        // SAFETY: `instructions` points to a `TailInstrTable`.
        let instr = unsafe { next::<T>(instructions, pc, false) };
        tail_return!(instr(pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT));
    }
}

extern_table! {
    /// The `cached` entry of an opcode that runs with the whole stack in memory: writes the top
    /// word back and runs the opcode's `memory` handler. Each opcode has its own copy, so that each
    /// indirect jump has one target.
    fn spill<T: EvmTypesHost, const OP: u8>(
        pc: Pc,
        stack: RawStack<'_>,
        remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        instructions: *const (),
        top_lo: Half,
        top_hi: Half,
    ) {
        // SAFETY: Handlers enter the `cached` section with the top word of a non-empty stack, and
        // `instructions` points to a `TailInstrTable`.
        let instr = unsafe {
            stack.top_ptr().write(join(top_lo, top_hi));
            *instructions.cast::<TailInstrFn<T>>().add(OP as usize)
        };
        tail_return!(instr(pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT));
    }
}

extern_table! {
    /// The `cached` entry of an undefined opcode: writes the top word back and runs the `memory`
    /// handler of the opcode at `pc`.
    fn spill_any<T: EvmTypesHost>(
        pc: Pc,
        stack: RawStack<'_>,
        remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        instructions: *const (),
        top_lo: Half,
        top_hi: Half,
    ) {
        // SAFETY: As in `spill`.
        let instr = unsafe {
            stack.top_ptr().write(join(top_lo, top_hi));
            next::<T>(instructions, pc, false)
        };
        tail_return!(instr(pc, stack, remaining_gas, state, instructions, UNINIT, UNINIT));
    }
}

extern_table! {
    #[inline(never)]
    #[cold]
    fn tail_call_restore<T: EvmTypesHost>(
        pc: Pc,
        stack: RawStack<'_>,
        remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        _instructions: *const (),
        _top_lo: Half,
        _top_hi: Half,
    ) {
        state.gas_mut().set_remaining(remaining_gas.get());
        state.set_pc_stack_len(pc.as_ptr(), stack.len());
        debug_assert!(state.result().is_err());
        // Exits by returning normally.
    }
}

/// Joins the halves of a cached top word.
///
/// # Safety
///
/// Both halves must be initialized.
#[inline(always)]
const unsafe fn join(lo: Half, hi: Half) -> Word {
    unsafe { core::mem::transmute([lo.assume_init(), hi.assume_init()]) }
}

/// Splits a cached top word into the halves that the handlers pass.
#[inline(always)]
const fn split(word: Word) -> [Half; 2] {
    // SAFETY: Any bytes are valid `MaybeUninit`s.
    unsafe { core::mem::transmute(word) }
}

/// Writes a cached top word back to its slot before the frame exits.
#[inline(always)]
const fn write_back(stack: RawStack<'_>, top: &CachedTop) {
    if !top.in_memory {
        // SAFETY: A cached top word means the stack is not empty.
        unsafe { stack.top_ptr().write(top.word) };
    }
}

#[inline(always)]
const fn pre_step<T: EvmTypesHost, C: EvmConfig<T>>(
    remaining_gas: &mut RemainingGas,
    opcode: u8,
) -> Result {
    remaining_gas.spend(C::OPCODE_CONFIG.static_gas(opcode) as _)
}

/// Whether `op` runs with the top word cached: a cheap instruction whose base implementation `C`
/// keeps, on a table that nothing inspects.
const fn caches_top<T: EvmTypesHost, C: EvmConfig<T>, M: InspectMode<T>>(op: u8) -> bool {
    let config = C::OPCODE_CONFIG;
    let base = SelectorOpcodeConfig::<T, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG
        [config.origin_spec() as usize];
    !M::INSPECT && !config.is_overridden(base, op) && caches_op(op)
}

/// Whether the instruction at `op` can run with the top word cached: a cheap one, on a target that
/// passes the word in vector registers.
pub(crate) const fn caches_op(op: u8) -> bool {
    cfg!(all(target_arch = "x86_64", target_feature = "sse2"))
        && matches!(
            op,
            op::ADD
                | op::MUL
                | op::SUB
                | op::DIV
                | op::SDIV
                | op::MOD
                | op::SMOD
                | op::ADDMOD
                | op::MULMOD
                | op::SIGNEXTEND
                | op::LT
                | op::GT
                | op::SLT
                | op::SGT
                | op::EQ
                | op::ISZERO
                | op::AND
                | op::OR
                | op::XOR
                | op::NOT
                | op::BYTE
                | op::SHL
                | op::SHR
                | op::SAR
                | op::CALLVALUE
                | op::CALLDATALOAD
                | op::CALLDATASIZE
                | op::POP
                | op::MLOAD
                | op::MSTORE
                | op::MSTORE8
                | op::JUMP
                | op::JUMPI
                | op::PC
                | op::MSIZE
                | op::GAS
                | op::JUMPDEST
                | op::PUSH0..=op::PUSH32
                | op::DUP1..=op::DUP16
                | op::SWAP1..=op::SWAP16
        )
}

/// Returns a table that runs every opcode as `INVALID`.
pub(super) const fn new_table<T: EvmTypesHost, C: EvmConfig<T>, M: InspectMode<T>>()
-> TailInstrTable<T> {
    TailInstrTable {
        memory: [dispatch::<T, C, M, { op::INVALID }, false>; 256],
        cached: [spill_any::<T>; 256],
    }
}

/// Sets the entries of `OP` to its instruction in `C`.
pub(super) const fn set_entry<T: EvmTypesHost, C: EvmConfig<T>, M: InspectMode<T>, const OP: u8>(
    table: &mut TailInstrTable<T>,
) {
    table.memory[OP as usize] = dispatch::<T, C, M, OP, false>;
    table.cached[OP as usize] =
        if caches_top::<T, C, M>(OP) { dispatch::<T, C, M, OP, true> } else { spill::<T, OP> };
}

/// Copies the entries of `op` from `src` to `dst`.
pub(in crate::interpreter) const fn copy_entry<T: EvmTypesHost>(
    dst: &mut TailInstrTable<T>,
    src: &TailInstrTable<T>,
    op: u8,
) {
    let op = op as usize;
    dst.memory[op] = src.memory[op];
    dst.cached[op] = src.cached[op];
}
