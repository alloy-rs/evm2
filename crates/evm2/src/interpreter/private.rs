use super::{
    Gas, GasInstructionCx, Hookable, Hooks, InterpreterState, Pc, Result, SlotLogic, StackMut,
    Word, Words, logic::combine_results,
};
use crate::{EvmTypesHost, utils::WordExt};
use bitflags::bitflags;
use core::hint::cold_path;

/// Function signature of an `#[instruction]`.
pub(crate) type InstructionImplFn<T> =
    fn(pc: &mut Pc, stack: StackMut<'_>, state: &mut InterpreterState<'_, '_, T>) -> Result;

bitflags! {
    /// Properties of an [`Instruction`] that the dispatch acts on.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct InstructionFlags: u64 {
        /// The instruction needs mutable gas state.
        const DYNAMIC_GAS = 1 << 0;
        /// The instruction may run inspector hooks or host code that read the interpreter, so the
        /// dispatch stores the latest pc, stack length and gas into it first. Implies
        /// [`Self::DYNAMIC_GAS`].
        const HOOKED = 1 << 1;
        /// The instruction sets the program counter itself, so the dispatch does not advance it.
        const SETS_PC = 1 << 2;
        /// The instruction runs the sequence of instructions that starts at the program counter.
        /// The dispatch runs the first instruction of the sequence in its place when the
        /// sequence's stack bounds or static gas do not fit, so that it halts as the instructions
        /// do.
        const SUPERINSTRUCTION = 1 << 3;
    }
}

/// EVM instruction implementation.
pub trait Instruction<T: EvmTypesHost = crate::BaseEvmTypes> {
    /// The properties of this instruction.
    const FLAGS: InstructionFlags = InstructionFlags::DYNAMIC_GAS;

    /// The instruction's [`SlotLogic`], for instructions with a fixed number of stack inputs and
    /// outputs that run no child messages. `#[instruction]` sets it unless `no_stack_preamble`,
    /// `moves_pc` or `hooked`.
    const SLOT_LOGIC: Option<SlotLogic<T>> = None;

    /// Executes this instruction.
    fn execute(pc: &mut Pc, stack: StackMut<'_>, state: &mut InterpreterState<'_, '_, T>)
    -> Result;
}

/// Fails to compile unless `out` is an output word. `#[instruction]` calls it where it turns
/// `out.write(x)` into an assignment.
#[inline(always)]
pub const fn assert_output_word(out: &&mut Word) {
    let _ = out;
}

/// Executes `I`, an instruction with automatic stack handling, through its logic with hooks `H`:
/// the stack handler of [`Hooked<I, H>`](super::Hooked).
#[inline(always)]
pub fn execute_through_logic<T: EvmTypesHost, I: Hookable<T>, H: Hooks<T, I::Base>>(
    pc: &mut Pc,
    mut stack: StackMut<'_>,
    state: &mut InterpreterState<'_, '_, T>,
) -> Result {
    // The stack checks room for at most one output.
    const { assert!(I::Outputs::LEN <= 1) };
    let slots = stack.instr_stack_setup(I::Inputs::LEN, I::Outputs::LEN)?;
    // SAFETY: The stack holds the inputs.
    let inputs = unsafe { I::Inputs::read(slots) };
    // SAFETY: `gas` is only used through `cx`.
    let (gas, state) = unsafe { split_gas_state(state) };
    let mut cx = GasInstructionCx { pc, gas, state, _non_exhaustive: () };
    let outputs = match I::logic_hooked::<H>(&mut cx, inputs) {
        Ok(outputs) => outputs,
        Err(stop) => {
            // The stack already grew, but the new slot holds no output, so shrink it back as the
            // stack handler does.
            if I::Inputs::LEN < I::Outputs::LEN {
                stack.instr_stack_rollback(I::Inputs::LEN, I::Outputs::LEN);
            }
            return Err(stop);
        }
    };
    // The outputs are usually in general-purpose registers, so write them with whole-word stores
    // as instructions do.
    for i in 0..I::Outputs::LEN {
        // SAFETY: The stack has room for the outputs.
        unsafe { (*slots.add(I::Outputs::LEN - 1 - i)).write(outputs.as_ref()[i]) };
    }
    Ok(())
}

/// Runs the logic `body` of instruction `I` with hooks `H` on `SLOTS` local stack slots.
///
/// A failure of `body` wins over the hooks, and a hook error replaces a successful halt.
#[inline(always)]
pub fn run_hooked_on_slots<
    'state,
    'host,
    T: EvmTypesHost,
    I: Hookable<T>,
    H: Hooks<T, I>,
    const SLOTS: usize,
>(
    cx: &mut GasInstructionCx<'_, 'state, 'host, T>,
    inputs: I::Inputs,
    body: impl FnOnce(&mut GasInstructionCx<'_, 'state, 'host, T>, *mut Word) -> Result,
) -> Result<I::Outputs> {
    const { assert!(SLOTS >= I::Inputs::LEN && SLOTS >= I::Outputs::LEN) };
    let mut stop = Ok(());
    let outputs = H::around(cx, inputs, |cx, inputs| {
        if H::HOOKED {
            stop = cx.state.result();
            stop?;
        }
        let mut slots = [Word::ZERO; SLOTS];
        let slots = slots.as_mut_ptr();
        // SAFETY: The slots hold the inputs.
        unsafe { inputs.write(slots) };
        stop = body(cx, slots);
        stop?;
        // SAFETY: The slots hold the outputs.
        Ok(unsafe { I::Outputs::read(slots) })
    });
    finish_hooked(cx.state, H::HOOKED, stop, outputs)
}

/// Executes `body`, the stack handling body of instruction `I`, with hooks `H`.
///
/// A failure of `body` wins over the hooks, and a hook error replaces a successful halt.
#[inline(always)]
pub fn run_hooked_on_stack<
    'stack,
    'state,
    'host,
    T: EvmTypesHost,
    I: Hookable<T, Inputs = [Word; 0], Outputs = [Word; 0]>,
    H: Hooks<T, I>,
>(
    pc: &mut Pc,
    stack: StackMut<'stack>,
    state: &mut InterpreterState<'state, 'host, T>,
    body: impl FnOnce(&mut GasInstructionCx<'_, 'state, 'host, T>, StackMut<'stack>) -> Result,
) -> Result {
    // SAFETY: `gas` is only used through `cx`.
    let (gas, state) = unsafe { split_gas_state(state) };
    let mut cx = GasInstructionCx { pc, gas, state, _non_exhaustive: () };
    let mut stop = Ok(());
    let result = H::around(&mut cx, [], |cx, _| {
        if H::HOOKED {
            stop = cx.state.result();
            stop?;
        }
        stop = body(cx, stack);
        stop?;
        Ok([])
    });
    finish_hooked(cx.state, H::HOOKED, stop, result).map(drop)
}

/// The final result of an instruction whose body returned `stop` and whose hooks returned
/// `result`: a failure of the body wins, and a hook error replaces a successful halt.
///
/// A hook error that replaces a successful halt also drops the output that `RETURN` recorded, as
/// the frame no longer returns it. A hook that replaces it with
/// [`InstrStop::Revert`](super::InstrStop::Revert) sets the revert data itself, such as with the
/// logic of `REVERT`. With `hooked` hooks, a stop that an inspector set while a hook ran a child
/// message ends the instruction and wins over the results of the hooks, and over the body's result
/// unless the body failed. If a hook ran the message before the body, the body does not run, so it
/// cannot change the output that goes with the stop.
#[inline(always)]
fn finish_hooked<T: EvmTypesHost, O>(
    state: &mut InterpreterState<'_, '_, T>,
    hooked: bool,
    stop: Result,
    result: Result<O>,
) -> Result<O> {
    let mut result = combine_results(stop, result);
    if hooked
        && stop.err().is_none_or(|halt| halt.is_success())
        && let Err(inspector_stop) = state.result()
    {
        result = Err(inspector_stop);
    }
    if let (Err(halt), Err(err)) = (stop, &result)
        && halt.is_success()
        && *err != halt
        && !err.is_revert()
    {
        state.set_output(0..0);
    }
    result
}

/// Instruction execution context.
pub struct InstructionCx<'a, 'state, 'host, T: EvmTypesHost> {
    /// Program counter state.
    pub pc: &'a mut Pc,
    /// Interpreter state.
    pub state: &'a mut InterpreterState<'state, 'host, T>,
    #[doc(hidden)] // Not public API. Please use an existing constructor.
    pub _non_exhaustive: (),
}

impl<T: EvmTypesHost> core::fmt::Debug for InstructionCx<'_, '_, '_, T> {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InstructionCx").finish_non_exhaustive()
    }
}

#[inline(always)]
pub fn instr_stack_setup(
    stack: &mut StackMut<'_>,
    input: usize,
    output: usize,
) -> Result<*mut Word> {
    stack.instr_stack_setup(input, output)
}

/// Restores the stack length that [`instr_stack_setup`] committed when the instruction returned an
/// error, including a stop, since the instruction may not have written its output.
#[inline(always)]
pub const fn instr_stack_rollback(
    stack: &mut StackMut<'_>,
    input: usize,
    output: usize,
    result: Result,
) -> Result {
    if result.is_err() {
        cold_path();
        stack.instr_stack_rollback(input, output);
    }
    result
}

/// Splits a mutable instruction state into separate gas and state references.
///
/// # Safety
///
/// The returned `gas` reference must not be accessed through the returned `state` reference while
/// both references are live.
#[inline]
pub unsafe fn split_gas_state<'a, 'state, 'host, T: EvmTypesHost>(
    state: *mut InterpreterState<'state, 'host, T>,
) -> (&'a mut Gas, &'a mut InterpreterState<'state, 'host, T>) {
    // The overlapping `gas` and `state` references are intentional and have already been reviewed.
    // This overlap alone is not considered an actionable UB finding, including Miri aliasing
    // diagnostics. The safety requirement above still applies.
    // SAFETY: The caller must ensure the returned `gas` reference is not used through `state`.
    unsafe { (&mut *InterpreterState::gas_from_state_ptr(state), &mut *state) }
}

/// Proof that a [`Host`](super::Host) method was called by this crate, which only it can create.
#[derive(Clone, Copy, Debug)]
pub struct HookToken(pub(crate) ());
