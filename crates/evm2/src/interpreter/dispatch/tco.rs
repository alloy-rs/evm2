use super::{InspectMode, run_state};
#[cfg(tco_asm)]
use crate::{BaseEvmConfigSelector, evm::config::SelectorOpcodeConfig, interpreter::op};
use crate::{
    EvmConfig, EvmTypesHost,
    interpreter::{
        InstrStop, Interpreter, InterpreterState, Pc, RawStack, Result,
        gas::RemainingGas,
        private::{InstructionFlags, InstructionImplFn},
    },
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

#[cfg(tco_asm)]
mod x86_64;

/// Tail instruction dispatch table: the Rust handlers, then the entries of the two states of the
/// hand-written handlers described in [`x86_64`]. Handlers receive a pointer to `s0`.
#[cfg(tco_asm)]
#[repr(C)]
pub(crate) struct TailInstrTable<T: EvmTypesHost> {
    rust: [TailInstrFn<T>; 256],
    s0: [TailInstrFn<T>; 256],
    s1: [TailInstrFn<T>; 256],
}

#[cfg(tco_asm)]
impl<T: EvmTypesHost> Clone for TailInstrTable<T> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(tco_asm)]
impl<T: EvmTypesHost> Copy for TailInstrTable<T> {}

/// Tail instruction dispatch table.
#[cfg(not(tco_asm))]
type TailInstrTable<T> = [TailInstrFn<T>; 256];

#[cfg(not(tco_asm))]
pub(super) type RawInstrFn<T> = TailInstrFn<T>;

pub(super) type RawInstrTable<T> = TailInstrTable<T>;

#[inline(always)]
pub(in crate::interpreter) fn run<T: EvmTypesHost>(
    interpreter: &mut Interpreter<'_, '_, T>,
    instructions: &RawInstrTable<T>,
) -> InstrStop {
    let remaining_gas = RemainingGas::new(interpreter.gas.remaining());
    let (state, pc, stack) = run_state(interpreter);
    #[cfg(tco_asm)]
    let instructions = &instructions.s0;
    let instr = instructions[pc.op() as usize];
    instr(pc, stack, remaining_gas, state, (instructions as *const [TailInstrFn<T>; 256]).cast());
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
        let instruction = C::OPCODE_CONFIG.instruction(OP);
        let instr: InstructionImplFn<T> = instruction.instr;
        let dynamic_gas = instruction.flags.contains(InstructionFlags::DYNAMIC_GAS);
        let hooked = instruction.flags.contains(InstructionFlags::HOOKED);
        if M::INSPECT {
            // Handlers that skip the hooks keep the gas in a register.
            state.gas_mut().set_remaining(remaining_gas.get());
            M::step(state, pc, stack.len());
            remaining_gas.set(state.gas_mut().remaining());
            if state.result().is_err() {
                cold_path();
                tail_return!(tail_call_restore(pc, stack, remaining_gas, state, instructions));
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
            tail_return!(tail_call_restore(pc, stack, remaining_gas, state, instructions));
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
            let r = instr(&mut pc, stack_view.as_mut(), state);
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
            tail_return!(tail_call_restore(pc, stack, remaining_gas, state, instructions));
        }
        super::inc_pc(&mut pc, OP);
        if hooked {
            state.note_inspector_config_change();
            if !M::INSPECT && state.reload_requested() {
                // The frame continues after the instruction on the table for the new config.
                cold_path();
                state.set_result(Err(InstrStop::Reload));
                tail_return!(tail_call_restore(pc, stack, remaining_gas, state, instructions));
            }
        }
        if M::INSPECT {
            M::step_end(state, pc, stack.len());
            remaining_gas.set(state.gas_mut().remaining());
            if state.result().is_err() {
                cold_path();
                tail_return!(tail_call_restore(pc, stack, remaining_gas, state, instructions));
            }
        }
        // SAFETY: `instructions` points to the entries of a `TailInstrTable`.
        let instructions_t = unsafe { &*instructions.cast::<[TailInstrFn<T>; 256]>() };
        let instr = instructions_t[pc.op() as usize];
        tail_return!(instr(pc, stack, remaining_gas, state, instructions));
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

/// Returns a table that runs every opcode as `INVALID`.
#[cfg(tco_asm)]
pub(super) const fn new_table<T: EvmTypesHost, C: EvmConfig<T>, M: InspectMode<T>>()
-> TailInstrTable<T> {
    let invalid = dispatch::<T, C, M, { op::INVALID }> as TailInstrFn<T>;
    TailInstrTable {
        rust: [invalid; 256],
        s0: [invalid; 256],
        s1: [x86_64::spill::<T, { op::INVALID }>; 256],
    }
}

/// Sets the entries of `OP` to its instruction in `C`. The hand-written handlers run it when `C`
/// has the base instruction and static gas for it, and nothing inspects it.
#[cfg(tco_asm)]
pub(super) const fn set_entry<T: EvmTypesHost, C: EvmConfig<T>, M: InspectMode<T>, const OP: u8>(
    table: &mut TailInstrTable<T>,
) {
    let config = C::OPCODE_CONFIG;
    let base = SelectorOpcodeConfig::<T, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG
        [config.origin_spec() as usize];
    let rust = dispatch::<T, C, M, OP> as TailInstrFn<T>;
    let (s0, s1) = match x86_64::handlers::<T>(OP) {
        Some((s0, s1, gas))
            if !M::INSPECT && !config.is_overridden(base, OP) && config.static_gas(OP) == gas =>
        {
            (s0, s1)
        }
        _ => (rust, x86_64::spill::<T, OP> as TailInstrFn<T>),
    };
    table.rust[OP as usize] = rust;
    table.s0[OP as usize] = s0;
    table.s1[OP as usize] = s1;
}

/// Copies the entries of `op` from `src` to `dst`.
#[cfg(tco_asm)]
pub(crate) const fn copy_entry<T: EvmTypesHost>(
    dst: &mut TailInstrTable<T>,
    src: &TailInstrTable<T>,
    op: u8,
) {
    let op = op as usize;
    dst.rust[op] = src.rust[op];
    dst.s0[op] = src.s0[op];
    dst.s1[op] = src.s1[op];
}
