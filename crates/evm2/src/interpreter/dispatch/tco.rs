use super::{InspectMode, run_state};
use crate::{
    EvmConfig, EvmTypesHost,
    interpreter::{
        InstrStop, Interpreter, InterpreterState, Pc, RawStack, Result,
        gas::RemainingGas,
        op,
        private::{InstructionFlags, InstructionImplFn},
    },
    tier,
};
use core::hint::cold_path;

/// Tail instruction function pointer.
type TailInstrFn<T> = extern_table!(
    fn(
        pc: Pc,
        stack: RawStack<'_>,
        remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        instructions: *const (),
    )
);

/// Tail instruction dispatch table.
type TailInstrTable<T> = [TailInstrFn<T>; 256];

pub(super) type RawInstrFn<T> = TailInstrFn<T>;

pub(super) type RawInstrTable<T> = TailInstrTable<T>;

#[inline(always)]
pub(in crate::interpreter) fn run<T: EvmTypesHost>(
    interpreter: &mut Interpreter<'_, '_, T>,
    instructions: &RawInstrTable<T>,
) -> InstrStop {
    let remaining_gas = RemainingGas::new(interpreter.gas.remaining());
    let (state, pc, stack) = run_state(interpreter);
    let op = pc.op();
    let instr = instructions[op as usize];
    instr(pc, stack, remaining_gas, state, (instructions as *const RawInstrTable<T>).cast());
    state.result().unwrap_err()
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
    >(
        mut pc: Pc,
        mut stack: RawStack<'_>,
        mut remaining_gas: RemainingGas,
        state: &mut InterpreterState<'_, '_, T>,
        instructions: *const (),
    ) {
        let ok = if super::is_superinstruction_slot::<T, C>(OP) {
            step_superinstruction::<T, C, M, OP>(&mut pc, &mut stack, &mut remaining_gas, state)
        } else {
            step::<T, C, M, OP>(&mut pc, &mut stack, &mut remaining_gas, state)
        };
        if !ok {
            tail_return!(tail_call_restore(pc, stack, remaining_gas, state, instructions));
        }
        // SAFETY: `instructions` is a pointer to a `TailInstrTable`.
        let instructions_t = unsafe { &*instructions.cast::<TailInstrTable<T>>() };
        let instr = instructions_t[pc.op() as usize];
        tail_return!(instr(pc, stack, remaining_gas, state, instructions));
    }
}

/// Runs the instruction `OP` at `pc`, and returns whether the frame goes on. If not, it has
/// recorded the result that stopped it.
#[inline(always)]
fn step<T: EvmTypesHost, C: EvmConfig<T>, M: InspectMode<T>, const OP: u8>(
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
    if let Err(e) = pre_step::<T, C>(remaining_gas, OP) {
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

/// Runs the instructions of the site that the superinstruction `OP` at `pc` starts, or halts if the
/// frame runs no superinstructions, and returns whether the frame goes on.
#[inline(always)]
fn step_superinstruction<T: EvmTypesHost, C: EvmConfig<T>, M: InspectMode<T>, const OP: u8>(
    pc: &mut Pc,
    stack: &mut RawStack<'_>,
    remaining_gas: &mut RemainingGas,
    state: &mut InterpreterState<'_, '_, T>,
) -> bool {
    // The byte is undefined in the original code, so it halts like any other undefined opcode.
    if M::INSPECT || !state.superinstructions() {
        return step::<T, C, M, { op::INVALID }>(pc, stack, remaining_gas, state);
    }
    macro_rules! superinstruction_arms {
        ($($idx:literal => [$($sop:ident),+],)*) => {
            match OP - tier::FIRST_SUPERINSTRUCTION {
                $(
                    $idx => {
                        $(
                            if !step::<T, C, M, { op::$sop }>(pc, stack, remaining_gas, state) {
                                return false;
                            }
                        )+
                        true
                    }
                )*
                // SAFETY: `is_superinstruction_slot` checked that `OP` is a superinstruction opcode.
                _ => unsafe { core::hint::unreachable_unchecked() },
            }
        };
    }
    tier::for_each_superinstruction!(superinstruction_arms)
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
    ) {
        state.gas_mut().set_remaining(remaining_gas.get());
        state.set_pc_stack_len(pc.as_ptr(), stack.len());
        debug_assert!(state.result().is_err());
        // Exits by returning normally.
    }
}

#[inline(always)]
const fn pre_step<T: EvmTypesHost, C: EvmConfig<T>>(
    remaining_gas: &mut RemainingGas,
    opcode: u8,
) -> Result {
    remaining_gas.spend(C::OPCODE_CONFIG.static_gas(opcode) as _)
}
