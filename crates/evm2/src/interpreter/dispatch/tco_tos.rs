//! Tail-call dispatch that keeps the top stack word in registers.
//!
//! Each handler gets the top word as four limb arguments, `t0` to `t3`, next to the program
//! counter, the stack and the gas. While the stack holds words, the top one is only in those
//! arguments: its slot in the stack memory is stale. Instructions then pass their operands and
//! results through registers instead of through memory, where every word would wait on the store
//! of the instruction before it.
//!
//! PUSH, DUP and SWAP, every instruction with [`InstructionLogic`], and superinstructions run on
//! the held word. Any other instruction, and every instruction of an inspected frame, runs as on
//! the plain tail-call dispatch: the handler stores the top word into its slot, runs it on the
//! stack memory, and loads the new top word after. The stack memory is whole whenever a frame stops
//! running, and its words move through general-purpose registers only, 8 bytes at a time.
//!
//! [`InstructionLogic`]: crate::interpreter::private::InstructionLogic

use super::{InspectMode, run_state};
use crate::{
    EvmConfig, EvmTypesHost, OpcodeConfig,
    constants::STACK_LIMIT,
    interpreter::{
        InstrStop, Interpreter, InterpreterState, Pc, RawStack, Result, Word,
        gas::RemainingGas,
        op,
        private::{InstructionFlags, InstructionImplFn},
        sx,
    },
    utils::{load_word_limbs, store_word_limbs},
};
use core::{hint::cold_path, marker::PhantomData};

/// Tail instruction function pointer.
type TailInstrFn<T> = extern_table!(
    fn(
        pc: Pc,
        stack: RawStack<'_>,
        remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        instructions: *const (),
        t0: u64,
        t1: u64,
        t2: u64,
        t3: u64,
    )
);

/// Tail instruction dispatch table.
type TailInstrTable<T> = [TailInstrFn<T>; 256];

pub(super) type RawInstrFn<T> = TailInstrFn<T>;

pub(super) type RawInstrTable<T> = TailInstrTable<T>;

/// Returns the top word of the stack memory, or zero for an empty stack.
#[inline(always)]
fn fill(stack: RawStack<'_>) -> Word {
    let len = stack.len();
    if len == 0 {
        return Word::ZERO;
    }
    // SAFETY: The word below the length is initialized.
    unsafe { load_word_limbs(stack.word_ptr().add(len - 1)) }
}

/// Stores `top` into the top slot of a non-empty stack.
#[inline(always)]
fn spill(stack: RawStack<'_>, top: Word) {
    let len = stack.len();
    if len != 0 {
        // SAFETY: The slot is below the length.
        unsafe { store_word_limbs(stack.word_ptr().add(len - 1), top) };
    }
}

#[inline(always)]
pub(in crate::interpreter) fn run<T: EvmTypesHost>(
    interpreter: &mut Interpreter<'_, '_, T>,
    instructions: &RawInstrTable<T>,
) -> InstrStop {
    let remaining_gas = RemainingGas::new(interpreter.gas.remaining());
    let (state, pc, stack) = run_state(interpreter);
    let [t0, t1, t2, t3] = fill(stack).into_limbs();
    let instr = instructions[pc.op() as usize];
    let table = (instructions as *const RawInstrTable<T>).cast();
    instr(pc, stack, remaining_gas, state, table, t0, t1, t2, t3);
    state.result().unwrap_err()
}

/// How a handler runs its instruction.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// On the stack memory, with the top word stored first.
    Plain,
    /// PUSH of this many bytes.
    Push(u8),
    /// DUP of this depth.
    Dup(u8),
    /// SWAP of this depth.
    Swap(u8),
    /// Through its [`InstructionLogic`](crate::interpreter::private::InstructionLogic).
    Logic,
    /// Through its run with the top word held apart.
    Tos,
}

/// The [`Kind`] of each opcode of `C`.
struct Kinds<T, C>(PhantomData<fn() -> (T, C)>);

impl<T: EvmTypesHost, C: EvmConfig<T>> Kinds<T, C> {
    const KINDS: [Kind; 256] = kinds::<T, C>();
}

const fn kinds<T: EvmTypesHost, C: EvmConfig<T>>() -> [Kind; 256] {
    let config = C::OPCODE_CONFIG;
    let base = OpcodeConfig::<T>::base::<C>();
    let mut kinds = [Kind::Plain; 256];
    let mut i = 0;
    while i < 256 {
        let op = i as u8;
        i += 1;
        if config.is_unknown_opcode(op)
            || config.instruction(op).flags.contains(InstructionFlags::HOOKED)
        {
            continue;
        }
        if config.instruction_tos(op).is_some() {
            kinds[op as usize] = Kind::Tos;
            continue;
        }
        if !config.is_overridden(&base, op) {
            let kind = match op {
                op::PUSH0..=op::PUSH32 => Some(Kind::Push(op - op::PUSH0)),
                op::DUP1..=op::DUP16 => Some(Kind::Dup(op - op::DUP1 + 1)),
                op::SWAP1..=op::SWAP16 => Some(Kind::Swap(op - op::SWAP1 + 1)),
                _ => None,
            };
            if let Some(kind) = kind {
                kinds[op as usize] = kind;
                continue;
            }
        }
        if let Some(logic) = config.instruction_logic(op)
            && logic.inputs as usize <= MAX_INPUTS
            && logic.outputs <= 1
        {
            kinds[op as usize] = Kind::Logic;
        }
    }
    kinds
}

/// Stack inputs an instruction run through its logic takes at most.
const MAX_INPUTS: usize = 8;

extern_table! {
    // Without alignment, each handler's offset inside its 64-byte line depends on unrelated code
    // size. Aligned handlers run faster and vary less across layouts.
    #[cfg_attr(target_arch = "x86_64", rustc_align(64))]
    pub(super) fn dispatch<
        T: EvmTypesHost,
        C: EvmConfig<T>,
        M: InspectMode<T>,
        const OP: u8,
    >(
        mut pc: Pc,
        mut stack: RawStack<'_>,
        mut remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        instructions: *const (),
        t0: u64,
        t1: u64,
        t2: u64,
        t3: u64,
    ) {
        let mut top = Word::from_limbs([t0, t1, t2, t3]);
        let kind = const { Kinds::<T, C>::KINDS[OP as usize] };
        let flags = const { C::OPCODE_CONFIG.instruction(OP).flags };
        let dynamic_gas = flags.contains(InstructionFlags::DYNAMIC_GAS);

        if M::INSPECT || kind == Kind::Plain {
            spill(stack, top);
            if !plain::<T, C, M, OP>(&mut pc, &mut stack, &mut remaining_gas, state) {
                cold_path();
                let [t0, t1, t2, t3] = fill(stack).into_limbs();
                tail_return!(tail_call_restore(
                    pc, stack, remaining_gas, state, instructions, t0, t1, t2, t3
                ));
            }
            top = fill(stack);
        } else {
            if let Err(e) = remaining_gas.spend(C::OPCODE_CONFIG.static_gas(OP) as _) {
                cold_path();
                state.set_result(Err(e));
                let [t0, t1, t2, t3] = top.into_limbs();
                tail_return!(tail_call_restore(
                    pc, stack, remaining_gas, state, instructions, t0, t1, t2, t3
                ));
            }
            let len = stack.len();
            let base = stack.word_ptr();
            let r: Result = match kind {
                Kind::Push(n) => {
                    if len == STACK_LIMIT {
                        cold_path();
                        Err(InstrStop::StackOverflow)
                    } else {
                        spill(stack, top);
                        // SAFETY: The immediate is in the padded code.
                        top = unsafe { sx::immediate(pc.as_ptr().add(1), n as usize) };
                        stack.set_len(len + 1);
                        Ok(())
                    }
                }
                Kind::Dup(n) => {
                    let n = n as usize;
                    if (len < n) | (len == STACK_LIMIT) {
                        cold_path();
                        Err(if len == STACK_LIMIT {
                            InstrStop::StackOverflow
                        } else {
                            InstrStop::StackUnderflow
                        })
                    } else {
                        spill(stack, top);
                        if n > 1 {
                            // SAFETY: The word is below the length.
                            top = unsafe { load_word_limbs(base.add(len - n)) };
                        }
                        stack.set_len(len + 1);
                        Ok(())
                    }
                }
                Kind::Swap(n) => {
                    let n = n as usize;
                    if n >= len {
                        cold_path();
                        Err(InstrStop::StackUnderflow)
                    } else {
                        // SAFETY: The word is below the length.
                        unsafe {
                            let slot = base.add(len - 1 - n);
                            let word = load_word_limbs(slot);
                            store_word_limbs(slot, top);
                            top = word;
                        }
                        Ok(())
                    }
                }
                Kind::Logic => {
                    let Some(logic) = (const { C::OPCODE_CONFIG.instruction_logic(OP) }) else {
                        unreachable!()
                    };
                    let n = const {
                        match C::OPCODE_CONFIG.instruction_logic(OP) {
                            Some(logic) => logic.inputs as usize,
                            None => 0,
                        }
                    };
                    let m = const {
                        match C::OPCODE_CONFIG.instruction_logic(OP) {
                            Some(logic) => logic.outputs as usize,
                            None => 0,
                        }
                    };
                    if len < n {
                        cold_path();
                        Err(InstrStop::StackUnderflow)
                    } else if m > n && len - n == STACK_LIMIT {
                        cold_path();
                        Err(InstrStop::StackOverflow)
                    } else {
                        let mut slots = [Word::ZERO; MAX_INPUTS];
                        let mut i = 0;
                        while i + 1 < n {
                            // SAFETY: The word is below the length.
                            slots[i] = unsafe { load_word_limbs(base.add(len - n + i)) };
                            i += 1;
                        }
                        if n > 0 {
                            slots[n - 1] = top;
                        } else if m > 0 {
                            spill(stack, top);
                        }
                        if dynamic_gas {
                            state.gas_mut().set_remaining(remaining_gas.get());
                        }
                        let used = if n > m { n } else { m };
                        let r = (logic.run)(&mut pc, state, &mut slots[..used]);
                        if dynamic_gas {
                            remaining_gas.set(state.gas_mut().remaining());
                        }
                        stack.set_len(len - n + m);
                        if m > 0 {
                            top = slots[0];
                        } else if n > 0 {
                            top = fill(stack);
                        }
                        r
                    }
                }
                Kind::Tos => {
                    let Some(run) = (const { C::OPCODE_CONFIG.instruction_tos(OP) }) else {
                        unreachable!()
                    };
                    if dynamic_gas {
                        state.gas_mut().set_remaining(remaining_gas.get());
                    }
                    let mut new_len = len;
                    let r = run(&mut pc, base, &mut new_len, &mut top, state);
                    if dynamic_gas {
                        remaining_gas.set(state.gas_mut().remaining());
                    }
                    stack.set_len(new_len);
                    r
                }
                Kind::Plain => unreachable!(),
            };
            if let Err(e) = r {
                cold_path();
                state.set_result(Err(e));
                let [t0, t1, t2, t3] = top.into_limbs();
                tail_return!(tail_call_restore(
                    pc, stack, remaining_gas, state, instructions, t0, t1, t2, t3
                ));
            }
            if !flags.contains(InstructionFlags::SETS_PC) {
                super::inc_pc(&mut pc, OP);
            }
        }

        // SAFETY: `instructions` is a pointer to a `TailInstrTable`.
        let instructions_t = unsafe { &*instructions.cast::<TailInstrTable<T>>() };
        let instr = instructions_t[pc.op() as usize];
        let [t0, t1, t2, t3] = top.into_limbs();
        tail_return!(instr(pc, stack, remaining_gas, state, instructions, t0, t1, t2, t3));
    }
}

/// Runs the instruction on the stack memory, as the plain tail-call dispatch does. Returns
/// whether the frame continues; otherwise the state holds the result.
#[inline(always)]
fn plain<T: EvmTypesHost, C: EvmConfig<T>, M: InspectMode<T>, const OP: u8>(
    pc: &mut Pc,
    stack: &mut RawStack<'_>,
    remaining_gas: &mut RemainingGas,
    state: &mut InterpreterState<'_, '_, T>,
) -> bool {
    let instruction = C::OPCODE_CONFIG.instruction(OP);
    let instr: InstructionImplFn<T> = instruction.instr;
    let dynamic_gas = instruction.flags.contains(InstructionFlags::DYNAMIC_GAS);
    let hooked = instruction.flags.contains(InstructionFlags::HOOKED);
    if M::INSPECT {
        // Handlers that skip the hooks keep the gas in a register.
        state.gas_mut().set_remaining(remaining_gas.get());
        M::step(state, *pc, stack.len());
        remaining_gas.set(state.gas_mut().remaining());
        if state.result().is_err() {
            cold_path();
            return false;
        }
    }
    if let Err(e) = remaining_gas.spend(C::OPCODE_CONFIG.static_gas(OP) as _) {
        cold_path();
        state.set_result(Err(e));
        if M::INSPECT {
            state.gas_mut().set_remaining(remaining_gas.get());
            M::step_end(state, *pc, stack.len());
            remaining_gas.set(state.gas_mut().remaining());
        }
        return false;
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
        let r = instr(pc, stack_view.as_mut(), state);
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
            M::step_end(state, *pc, stack.len());
            remaining_gas.set(state.gas_mut().remaining());
        }
        return false;
    }
    if !instruction.flags.contains(InstructionFlags::SETS_PC) {
        super::inc_pc(pc, OP);
    }
    if hooked {
        state.note_inspector_config_change();
        if !M::INSPECT && state.reload_requested() {
            // The frame continues after the instruction on the table for the new config.
            cold_path();
            state.set_result(Err(InstrStop::Reload));
            return false;
        }
    }
    if M::INSPECT {
        M::step_end(state, *pc, stack.len());
        remaining_gas.set(state.gas_mut().remaining());
        if state.result().is_err() {
            cold_path();
            return false;
        }
    }
    true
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
        t0: u64,
        t1: u64,
        t2: u64,
        t3: u64,
    ) {
        spill(stack, Word::from_limbs([t0, t1, t2, t3]));
        state.gas_mut().set_remaining(remaining_gas.get());
        state.set_pc_stack_len(pc.as_ptr(), stack.len());
        debug_assert!(state.result().is_err());
        // Exits by returning normally.
    }
}
