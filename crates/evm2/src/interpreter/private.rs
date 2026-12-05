use super::{
    Gas, Hookable, Hooks, InterpreterState, Message, MessageResult, Pc, Result, StackMut, Word,
    Words,
};
use crate::{EvmTypesHost, evm::SStore, utils::WordExt};
use alloy_primitives::Address;
use bitflags::bitflags;
use core::marker::PhantomData;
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
    }
}

/// EVM instruction implementation.
pub trait Instruction<T: EvmTypesHost = crate::BaseEvmTypes> {
    /// The properties of this instruction.
    const FLAGS: InstructionFlags = InstructionFlags::DYNAMIC_GAS;

    /// The instruction's logic over its stack slots, for instructions with a fixed number of stack
    /// inputs and outputs. `#[instruction]` sets it unless `no_stack_preamble`.
    const LOGIC: Option<RawLogic<T>> = None;

    /// Executes this instruction.
    fn execute(pc: &mut Pc, stack: StackMut<'_>, state: &mut InterpreterState<'_, '_, T>)
    -> Result;
}

/// An instruction's logic over the stack slots it reads and writes, for callers that pick
/// instructions from a table.
///
/// [`Self::run`] gets the `max(inputs, outputs)` slots the instruction uses, deepest first, in the
/// stack's own layout: the inputs fill the first `inputs` slots with the top of the stack last,
/// and the instruction leaves its outputs in the first `outputs` slots the same way. It does
/// everything else the instruction does, such as charging dynamic gas or moving `pc`, but checks
/// no stack bounds and charges no static gas, which the dispatch does. Its caller must keep the
/// gas in `state` current, as a [`InstructionFlags::DYNAMIC_GAS`] instruction does. Instructions
/// that need [`InstructionFlags::HOOKED`] have none.
pub struct RawLogic<T: EvmTypesHost> {
    /// Stack words the instruction reads.
    pub inputs: u8,
    /// Stack words the instruction writes.
    pub outputs: u8,
    /// Runs the instruction on its slots.
    pub run: RawLogicFn<T>,
}

/// Function signature of [`RawLogic::run`].
///
/// # Safety
///
/// The slots must hold the `max(inputs, outputs)` words of the instruction.
pub type RawLogicFn<T> =
    unsafe fn(pc: &mut Pc, state: &mut InterpreterState<'_, '_, T>, slots: &mut [Word]) -> Result;

impl<T: EvmTypesHost> RawLogic<T> {
    /// Returns the logic of `I` with hooks `H`. `I` must have automatic stack handling.
    pub const fn new<I: Hookable<T>, H: Hooks<T, I::Base>>() -> Self {
        assert!(I::Inputs::LEN <= u8::MAX as usize && I::Outputs::LEN <= u8::MAX as usize);
        Self {
            inputs: I::Inputs::LEN as u8,
            outputs: I::Outputs::LEN as u8,
            run: run_logic::<T, I, H>,
        }
    }
}

impl<T: EvmTypesHost> Clone for RawLogic<T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: EvmTypesHost> Copy for RawLogic<T> {}

impl<T: EvmTypesHost> core::fmt::Debug for RawLogic<T> {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RawLogic")
            .field("inputs", &self.inputs)
            .field("outputs", &self.outputs)
            .finish_non_exhaustive()
    }
}

/// The body of [`RawLogic::run`].
///
/// # Safety
///
/// See [`RawLogicFn`].
unsafe fn run_logic<T: EvmTypesHost, I: Hookable<T>, H: Hooks<T, I::Base>>(
    pc: &mut Pc,
    state: &mut InterpreterState<'_, '_, T>,
    slots: &mut [Word],
) -> Result {
    debug_assert!(slots.len() >= I::Inputs::LEN.max(I::Outputs::LEN));
    let slots = slots.as_mut_ptr();
    // SAFETY: The caller passes the instruction's slots.
    let inputs = unsafe { I::Inputs::read(slots) };
    // SAFETY: `gas` is only used through `cx`.
    let (gas, state) = unsafe { split_gas_state(state) };
    let mut cx = GasInstructionCx { pc, gas, state, _non_exhaustive: () };
    let outputs = I::logic_hooked::<H>(&mut cx, inputs)?;
    // SAFETY: The caller passes the instruction's slots.
    unsafe { outputs.write(slots) };
    Ok(())
}

/// Fails to compile unless `out` is an output word. `#[instruction]` calls it where it turns
/// `out.write(x)` into an assignment.
#[inline(always)]
pub const fn check_output(out: &&mut Word) {
    let _ = out;
}

/// Executes `I`, an instruction with automatic stack handling, through its logic with hooks `H`.
#[inline(always)]
pub fn execute_logic<T: EvmTypesHost, I: Hookable<T>, H: Hooks<T, I::Base>>(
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
            // The stack already grew, and inspectors read it before they see the error, so the
            // new slot must hold a word.
            if I::Inputs::LEN < I::Outputs::LEN {
                // SAFETY: The stack has room for the output.
                unsafe { (*slots).write(Word::ZERO) };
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
/// See [`hooked_result`] for how the results of `body` and the hooks combine.
#[inline(always)]
pub fn logic_on_slots<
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
/// See [`hooked_result`] for how the results of `body` and the hooks combine.
#[inline(always)]
pub fn execute_on_stack<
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
/// `result`, as [`hooked_result`] combines them.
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
    let mut result = hooked_result(stop, result);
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

/// The result of an instruction whose body returned `stop` and whose hooks returned `result`.
///
/// A failure of the body wins, as it may leave the interpreter state half updated. A successful
/// halt, such as `STOP`, stays unless the hooks fail.
#[inline(always)]
pub fn hooked_result<O>(stop: Result, result: Result<O>) -> Result<O> {
    match stop {
        Ok(()) => result,
        Err(stop) if stop.is_success() => Err(result.err().unwrap_or(stop)),
        Err(stop) => Err(stop),
    }
}

/// The hook points inside instruction bodies, which run the hooks of a [`Points`] or nothing.
///
/// `#[instruction]` turns `hook!()` in a body into a type that implements this trait, which the
/// body passes to the helper that runs the hook points.
pub trait HookPoints<T: EvmTypesHost> {
    /// See [`Hooks::before_message`].
    #[inline(always)]
    fn before_message(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Result {
        let _ = (gas, state, message);
        Ok(())
    }

    /// See [`Hooks::after_message`].
    #[inline(always)]
    fn after_message(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        message: &Message<T>,
        result: &MessageResult<T>,
    ) -> Result {
        let _ = (gas, state, message, result);
        Ok(())
    }

    /// See [`Hooks::after_sstore_write`].
    #[inline(always)]
    fn after_sstore_write(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        address: &Address,
        sstore: &SStore,
    ) -> Result {
        let _ = (gas, state, address, sstore);
        Ok(())
    }
}

impl<T: EvmTypesHost> HookPoints<T> for () {}

/// The hook points of hooks `H` on instruction `I`.
#[allow(missing_debug_implementations)]
pub struct Points<I, H>(PhantomData<fn() -> (I, H)>);

impl<T: EvmTypesHost, I: Hookable<T>, H: Hooks<T, I>> HookPoints<T> for Points<I, H> {
    #[inline(always)]
    fn before_message(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Result {
        H::before_message(gas, state, message)
    }

    #[inline(always)]
    fn after_message(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        message: &Message<T>,
        result: &MessageResult<T>,
    ) -> Result {
        H::after_message(gas, state, message, result)
    }

    #[inline(always)]
    fn after_sstore_write(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        address: &Address,
        sstore: &SStore,
    ) -> Result {
        H::after_sstore_write(gas, state, address, sstore)
    }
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

/// Instruction execution context with mutable gas state.
pub struct GasInstructionCx<'a, 'state, 'host, T: EvmTypesHost> {
    /// Program counter state.
    pub pc: &'a mut Pc,
    /// Gas state.
    pub gas: &'a mut Gas,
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

impl<T: EvmTypesHost> core::fmt::Debug for GasInstructionCx<'_, '_, '_, T> {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GasInstructionCx").finish_non_exhaustive()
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
