//! Reusing and extending instructions.
//!
//! [`#[instruction]`](evm2_macros::instruction) generates three things for each instruction:
//! the stack handler that the interpreter dispatches to, the instruction's logic over plain words,
//! and a version of both that runs hooks. A custom EVM uses them to build instructions from
//! existing ones and to wrap existing ones, without copying their bodies.
//!
//! # Reusing an instruction's logic
//!
//! Every instruction with automatic stack handling (one without `no_stack_preamble`) implements
//! [`InstructionLogic`]. Its [`logic`](InstructionLogic::logic) takes the words the instruction
//! pops, top of the stack first, and returns the words it pushes. It charges the dynamic gas and
//! does everything else the opcode does, except checking the stack bounds and charging the static
//! gas, which the caller's own dispatch does. It needs a [`GasInstructionCx`], so the caller is a
//! `dynamic_gas` instruction:
//!
//! ```
//! use evm2::interpreter::{
//!     InstructionLogic, Word,
//!     instructions::{add, iszero},
//! };
//! use evm2_macros::instruction;
//!
//! /// `ADD` followed by `ISZERO`, as one opcode.
//! #[instruction(dynamic_gas)]
//! fn add_iszero(cx: _, [&a, &b]: [Word]) -> Result<out> {
//!     let [sum] = add::logic(&mut cx, [a, b])?;
//!     [*out] = iszero::logic(&mut cx, [sum])?;
//! }
//! ```
//!
//! Install it with [`OpcodeConfig::set_instruction`](crate::OpcodeConfig::set_instruction) and the
//! static gas of both opcodes.
//!
//! # Wrapping an instruction with hooks
//!
//! [`Hooked<I, H>`](Hooked) is instruction `I` with the [`Hooks`] `H` around it: [`Hooks::before`]
//! sees and may change the inputs, [`Hooks::after`] the outputs, and [`Hooks::around`] runs the
//! instruction itself, so it can skip it or run code after a failure. All of them
//! get the program counter, the gas and the interpreter state, and through the state the host. A
//! hook that returns an error halts the instruction with it. An instruction that fails halts with
//! its error even when `around` returns success, as it may have left the state half updated; an
//! error from a hook replaces only a successful halt such as `STOP`. Hooks that run a child message
//! through the host set [`Hooks::HOOKED`], as instructions that do so are `hooked`.
//!
//! Some instructions also call hooks in the middle of their work, where they hold values that
//! are not on the stack: [`Hooks::before_message`] and [`Hooks::after_message`] around the child
//! message of `CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`, `CREATE` and `CREATE2`, and
//! [`Hooks::after_sstore_write`] between the storage write of `SSTORE` and its gas. An instruction
//! of your own runs them where it wants by passing `hook!()` to a helper generic over
//! [`HookPoints`].
//!
//! This charges 100 more gas for each `SLOAD` that reads an empty slot:
//!
//! ```
//! use evm2::{
//!     EvmTypesHost,
//!     interpreter::{GasInstructionCx, Hooked, Hooks, Result, Word, instructions::sload},
//! };
//!
//! struct EmptySlotFee;
//!
//! impl<T: EvmTypesHost> Hooks<T, sload<T>> for EmptySlotFee {
//!     fn after(
//!         cx: &mut GasInstructionCx<'_, '_, '_, T>,
//!         _key: &[Word; 1],
//!         [value]: &mut [Word; 1],
//!     ) -> Result {
//!         if value.is_zero() { cx.gas.spend(100) } else { Ok(()) }
//!     }
//! }
//!
//! type FeeSload<T> = Hooked<sload<T>, EmptySlotFee>;
//! ```
//!
//! [`Hooked`] is an instruction itself: install it at the opcode with the opcode's static gas.
//! Hooks compose by nesting: in `Hooked<Hooked<I, A>, B>`, `B` runs outside `A`, and each is
//! written against `I`. `B` runs its `before` hooks first and its `after` hooks last, and sees
//! the edits of `A`. Opcodes that a config does not wrap keep their stack handlers. A wrapped
//! opcode syncs gas with the state around it, as `dynamic_gas` instructions do, and moves its
//! words through arrays.
//!
//! Hooks see the stack words of instructions with automatic stack handling only; hooks on `CALL`
//! and `CREATE` see the child message through [`Hooks::before_message`] and
//! [`Hooks::after_message`]. `JUMP` and `JUMPI` move the program counter themselves, so they have
//! no logic and cannot be wrapped.
//!
//! The interpreter runs inspector step hooks around a wrapped opcode. Compiled code runs a
//! wrapped opcode by calling its instruction, or leaves the frame to the interpreter.
//!
//! # Picking logic at runtime
//!
//! [`SlotLogic`] is the logic of an instruction as a function pointer over its stack slots, for a
//! dispatch that picks instructions from a table at runtime, such as one that fuses opcodes into
//! one handler. [`SlotLogic::new`] builds it for any instruction with logic, wrapped or not, that
//! runs no child messages.

use super::{
    Gas, InterpreterState, Message, MessageResult, Pc, Result, StackMut, Word,
    private::{Instruction, InstructionFlags, split_gas_state},
};
use crate::{EvmTypesHost, evm::SStore};
use alloy_primitives::Address;
use core::marker::PhantomData;

/// The words an instruction reads or writes, top of the stack first. Implemented for
/// `[Word; N]`.
pub trait Words: Copy + AsRef<[Word]> + AsMut<[Word]> {
    /// The number of words.
    const LEN: usize;

    /// Reads the words from `LEN` stack slots, deepest first.
    ///
    /// # Safety
    ///
    /// `slots` must be valid for `LEN` reads.
    #[doc(hidden)]
    unsafe fn read(slots: *const Word) -> Self;

    /// Writes the words to `LEN` stack slots, deepest first.
    ///
    /// # Safety
    ///
    /// `slots` must be valid for `LEN` writes.
    #[doc(hidden)]
    unsafe fn write(self, slots: *mut Word);
}

impl<const N: usize> Words for [Word; N] {
    const LEN: usize = N;

    #[inline(always)]
    unsafe fn read(slots: *const Word) -> Self {
        // SAFETY: The caller guarantees `N` readable slots.
        core::array::from_fn(|i| unsafe { *slots.add(N - 1 - i) })
    }

    #[inline(always)]
    unsafe fn write(self, slots: *mut Word) {
        for (i, word) in self.into_iter().enumerate() {
            // SAFETY: The caller guarantees `N` writable slots.
            unsafe { *slots.add(N - 1 - i) = word };
        }
    }
}

/// What an instruction body, its logic and its hooks run with: the program counter, the gas and the
/// interpreter state, and through the state the host.
///
/// `#[instruction]` gives one to `dynamic_gas` and `hooked` bodies as `cx`, and [`Hooks`] get it
/// too. A body that reuses another instruction passes it on to that instruction's
/// [`InstructionLogic::logic`].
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

impl<T: EvmTypesHost> core::fmt::Debug for GasInstructionCx<'_, '_, '_, T> {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GasInstructionCx").finish_non_exhaustive()
    }
}

/// An instruction that [`Hooked`] can wrap.
///
/// Implemented by [`#[instruction]`](evm2_macros::instruction) for every instruction, and by
/// [`Hooked`].
pub trait Hookable<T: EvmTypesHost>: Instruction<T> + Sized {
    /// The words the instruction pops, top of the stack first. Empty for instructions that
    /// handle the stack themselves (`no_stack_preamble`).
    type Inputs: Words;
    /// The words the instruction pushes, top of the stack first. Empty for instructions that
    /// handle the stack themselves.
    type Outputs: Words;
    /// The instruction that hooks on this one are written against: the instruction itself, or
    /// the instruction a [`Hooked`] wraps.
    type Base: Hookable<T, Inputs = Self::Inputs, Outputs = Self::Outputs>;

    /// Executes the instruction with hooks `H`.
    #[doc(hidden)]
    fn execute_hooked<H: Hooks<T, Self::Base>>(
        pc: &mut Pc,
        stack: StackMut<'_>,
        state: &mut InterpreterState<'_, '_, T>,
    ) -> Result;

    /// Runs the logic of an instruction with automatic stack handling with hooks `H`.
    #[doc(hidden)]
    fn logic_hooked<H: Hooks<T, Self::Base>>(
        cx: &mut GasInstructionCx<'_, '_, '_, T>,
        inputs: Self::Inputs,
    ) -> Result<Self::Outputs>;
}

/// An instruction whose logic runs on plain words.
///
/// Implemented by [`#[instruction]`](evm2_macros::instruction) for every instruction with
/// automatic stack handling, and by [`Hooked`] around one. See the [module docs](self).
pub trait InstructionLogic<T: EvmTypesHost>: Hookable<T> {
    /// Runs the instruction on `inputs`, the words it pops, top of the stack first, and returns
    /// the words it pushes.
    ///
    /// This does everything the opcode does, dynamic gas included, except checking the stack
    /// bounds and charging the static gas. `cx.pc` is the program counter of the running opcode,
    /// whose immediates an instruction such as `PUSH1` reads. `JUMP` and `JUMPI` move it
    /// themselves, so they have no logic. When the logic runs a child message, as a [`Hooked`]
    /// with [`Hooks::HOOKED`] may, the caller must be `hooked` too.
    #[inline(always)]
    fn logic(
        cx: &mut GasInstructionCx<'_, '_, '_, T>,
        inputs: Self::Inputs,
    ) -> Result<Self::Outputs> {
        Self::logic_hooked::<()>(cx, inputs)
    }
}

/// Hooks around and inside instruction `I`. Every method defaults to doing nothing.
///
/// Run with [`Hooked`]. See the [module docs](self).
pub trait Hooks<T: EvmTypesHost, I: Hookable<T>> {
    /// Whether a hook runs a child message through the host. This syncs the program counter and
    /// the stack before the instruction and reloads the inspector config after it, as for
    /// instructions that run child messages themselves.
    const HOOKED: bool = false;

    /// Runs before the instruction, after the dispatch charged the static gas and, for
    /// instructions with automatic stack handling, checked the stack. It may change the inputs.
    #[inline(always)]
    fn before(cx: &mut GasInstructionCx<'_, '_, '_, T>, inputs: &mut I::Inputs) -> Result {
        let _ = (cx, inputs);
        Ok(())
    }

    /// Runs after the instruction succeeded, with the inputs it ran on. It may change the
    /// outputs. Instructions that end the frame, such as `STOP`, `RETURN` and `SELFDESTRUCT`,
    /// return their [`InstrStop`](super::InstrStop) as an error, so this does not run for them;
    /// [`Self::around`] sees their result.
    #[inline(always)]
    fn after(
        cx: &mut GasInstructionCx<'_, '_, '_, T>,
        inputs: &I::Inputs,
        outputs: &mut I::Outputs,
    ) -> Result {
        let _ = (cx, inputs, outputs);
        Ok(())
    }

    /// Runs the instruction through `run`. The default runs [`Self::before`], the instruction and
    /// [`Self::after`]. When `run` fails, the instruction halts with its error whatever this
    /// returns, and so does an error from hooks that this one wraps. An error from this hook
    /// replaces a successful halt such as `STOP`.
    #[inline(always)]
    fn around<'state, 'host>(
        cx: &mut GasInstructionCx<'_, 'state, 'host, T>,
        mut inputs: I::Inputs,
        run: impl FnOnce(&mut GasInstructionCx<'_, 'state, 'host, T>, I::Inputs) -> Result<I::Outputs>,
    ) -> Result<I::Outputs> {
        Self::before(cx, &mut inputs)?;
        let mut outputs = run(cx, inputs)?;
        Self::after(cx, &inputs, &mut outputs)?;
        Ok(outputs)
    }

    /// Runs in `CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`, `CREATE` and `CREATE2` right
    /// before the child message executes, after every charge the opcode makes and after the
    /// forwarded gas is taken from `gas`. It may charge or credit `gas` or edit the message, such
    /// as its `gas_limit`, `reservoir` or `ext`.
    ///
    /// It does not run when a creation fails its EIP-8037 balance, nonce or depth checks before
    /// forwarding gas. It runs in the caller, so an error fails the caller; to fail only the child
    /// message, use [`EvmTypesHost::message_start`] and [`EvmTypesHost::message_end`], which run in
    /// the message itself, top-level ones included.
    #[inline(always)]
    fn before_message(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Result {
        let _ = (gas, state, message);
        Ok(())
    }

    /// Runs in the same opcodes as [`Self::before_message`] once the child's gas is merged into
    /// `gas` and the upfront state gas of a failed child is refunded, before the return data is
    /// copied and the result word is pushed. A fatal child result returns before it runs.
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

    /// Runs in `SSTORE` right after the host writes the slot of `address`, before any dynamic
    /// gas, state gas or refund is charged. An error skips those charges.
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

/// No hooks.
impl<T: EvmTypesHost, I: Hookable<T>> Hooks<T, I> for () {}

/// Instruction `I` with hooks `H`.
///
/// See the [module docs](self).
pub struct Hooked<I, H>(PhantomData<fn() -> (I, H)>);

impl<I, H> core::fmt::Debug for Hooked<I, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hooked").finish_non_exhaustive()
    }
}

impl<T: EvmTypesHost, I: Hookable<T>, H: Hooks<T, I::Base>> Instruction<T> for Hooked<I, H> {
    const FLAGS: InstructionFlags = I::FLAGS
        .union(InstructionFlags::DYNAMIC_GAS)
        .union(if H::HOOKED { InstructionFlags::HOOKED } else { InstructionFlags::empty() });

    // Slot logic carries no flags, so hooks that run child messages get none.
    const SLOT_LOGIC: Option<SlotLogic<T>> = if I::SLOT_LOGIC.is_some() && !H::HOOKED {
        Some(SlotLogic::new_unchecked::<I, H>())
    } else {
        None
    };

    #[inline(always)]
    fn execute(
        pc: &mut Pc,
        stack: StackMut<'_>,
        state: &mut InterpreterState<'_, '_, T>,
    ) -> Result {
        I::execute_hooked::<H>(pc, stack, state)
    }
}

impl<T: EvmTypesHost, I: Hookable<T>, H: Hooks<T, I::Base>> Hookable<T> for Hooked<I, H> {
    type Inputs = I::Inputs;
    type Outputs = I::Outputs;
    type Base = I::Base;

    #[inline(always)]
    fn execute_hooked<O: Hooks<T, Self::Base>>(
        pc: &mut Pc,
        stack: StackMut<'_>,
        state: &mut InterpreterState<'_, '_, T>,
    ) -> Result {
        I::execute_hooked::<Nested<O, H>>(pc, stack, state)
    }

    #[inline(always)]
    fn logic_hooked<O: Hooks<T, Self::Base>>(
        cx: &mut GasInstructionCx<'_, '_, '_, T>,
        inputs: Self::Inputs,
    ) -> Result<Self::Outputs> {
        I::logic_hooked::<Nested<O, H>>(cx, inputs)
    }
}

impl<T: EvmTypesHost, I: InstructionLogic<T>, H: Hooks<T, I::Base>> InstructionLogic<T>
    for Hooked<I, H>
{
}

/// Hooks `Outer` around hooks `Inner`.
struct Nested<Outer, Inner>(PhantomData<fn() -> (Outer, Inner)>);

impl<T: EvmTypesHost, I: Hookable<T>, Outer: Hooks<T, I>, Inner: Hooks<T, I>> Hooks<T, I>
    for Nested<Outer, Inner>
{
    const HOOKED: bool = Outer::HOOKED || Inner::HOOKED;

    #[inline(always)]
    fn around<'state, 'host>(
        cx: &mut GasInstructionCx<'_, 'state, 'host, T>,
        inputs: I::Inputs,
        run: impl FnOnce(&mut GasInstructionCx<'_, 'state, 'host, T>, I::Inputs) -> Result<I::Outputs>,
    ) -> Result<I::Outputs> {
        // The outer hooks see the result of the instruction and the inner hooks as the dispatch
        // would, even when the inner hooks hide a failure.
        let mut stop = Ok(());
        let outputs = Outer::around(cx, inputs, |cx, inputs| {
            let outputs = Inner::around(cx, inputs, |cx, inputs| {
                let outputs = run(cx, inputs);
                stop = outputs.map(drop);
                outputs
            });
            let outputs = combine_results(stop, outputs);
            stop = outputs.map(drop);
            outputs
        });
        combine_results(stop, outputs)
    }

    #[inline(always)]
    fn before_message(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Result {
        Outer::before_message(gas, state, message)?;
        Inner::before_message(gas, state, message)
    }

    #[inline(always)]
    fn after_message(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        message: &Message<T>,
        result: &MessageResult<T>,
    ) -> Result {
        Inner::after_message(gas, state, message, result)?;
        Outer::after_message(gas, state, message, result)
    }

    #[inline(always)]
    fn after_sstore_write(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, T>,
        address: &Address,
        sstore: &SStore,
    ) -> Result {
        Inner::after_sstore_write(gas, state, address, sstore)?;
        Outer::after_sstore_write(gas, state, address, sstore)
    }
}

/// An instruction's logic over the stack slots it reads and writes, as a function pointer, for
/// callers that pick instructions from a table at runtime, such as a dispatch that fuses opcodes.
/// [`InstructionLogic::logic`] is the same logic for callers that know the instruction when they
/// compile.
///
/// [`Self::run`] gets the `max(inputs, outputs)` slots the instruction uses, deepest first, in the
/// stack's own layout: the inputs fill the first `inputs` slots with the top of the stack last,
/// and the instruction leaves its outputs in the first `outputs` slots the same way. It does
/// everything else the instruction does, such as charging dynamic gas or moving `pc`, but checks
/// no stack bounds and charges no static gas, which the dispatch does. Its caller must keep the
/// gas in `state` current, as a `dynamic_gas` instruction does. It carries no instruction
/// flags, so it cannot ask the dispatch to store the interpreter first, as instructions that run
/// child messages need: [`Self::new`] rejects them.
pub struct SlotLogic<T: EvmTypesHost> {
    /// Stack words the instruction reads.
    pub inputs: u8,
    /// Stack words the instruction writes.
    pub outputs: u8,
    /// Runs the instruction on its slots.
    pub run: SlotLogicFn<T>,
}

/// Function signature of [`SlotLogic::run`].
///
/// # Safety
///
/// The slots must hold the `max(inputs, outputs)` words of the instruction.
pub type SlotLogicFn<T> =
    unsafe fn(pc: &mut Pc, state: &mut InterpreterState<'_, '_, T>, slots: &mut [Word]) -> Result;

impl<T: EvmTypesHost> SlotLogic<T> {
    /// Returns the logic of `I` with hooks `H`.
    ///
    /// Fails to compile if `I` or `H` run child messages (`hooked` or [`Hooks::HOOKED`]):
    ///
    /// ```compile_fail
    /// use evm2::{
    ///     BaseEvmTypes, EvmTypesHost,
    ///     interpreter::{Hooks, SlotLogic, instructions::sload},
    /// };
    ///
    /// struct RunsMessages;
    ///
    /// impl<T: EvmTypesHost> Hooks<T, sload<T>> for RunsMessages {
    ///     const HOOKED: bool = true;
    /// }
    ///
    /// const LOGIC: SlotLogic<BaseEvmTypes> = SlotLogic::new::<sload<BaseEvmTypes>, RunsMessages>();
    /// ```
    pub const fn new<I: InstructionLogic<T>, H: Hooks<T, I::Base>>() -> Self {
        assert!(
            !I::FLAGS.contains(InstructionFlags::HOOKED) && !H::HOOKED,
            "instructions that run child messages have no slot logic"
        );
        Self::new_unchecked::<I, H>()
    }

    /// [`Self::new`] for any instruction with automatic stack handling. The caller checks that it
    /// runs no child messages.
    pub(crate) const fn new_unchecked<I: Hookable<T>, H: Hooks<T, I::Base>>() -> Self {
        assert!(I::Inputs::LEN <= u8::MAX as usize && I::Outputs::LEN <= u8::MAX as usize);
        Self {
            inputs: I::Inputs::LEN as u8,
            outputs: I::Outputs::LEN as u8,
            run: run_slot_logic::<T, I, H>,
        }
    }
}

impl<T: EvmTypesHost> Clone for SlotLogic<T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: EvmTypesHost> Copy for SlotLogic<T> {}

impl<T: EvmTypesHost> core::fmt::Debug for SlotLogic<T> {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SlotLogic")
            .field("inputs", &self.inputs)
            .field("outputs", &self.outputs)
            .finish_non_exhaustive()
    }
}

/// The body of [`SlotLogic::run`].
///
/// # Safety
///
/// See [`SlotLogicFn`].
unsafe fn run_slot_logic<T: EvmTypesHost, I: Hookable<T>, H: Hooks<T, I::Base>>(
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

/// The result of an instruction whose body returned `stop` and whose hooks returned `result`.
///
/// A failure of the body wins, as it may leave the interpreter state half updated. A successful
/// halt, such as `STOP`, stays unless the hooks fail.
#[inline(always)]
pub(crate) fn combine_results<O>(stop: Result, result: Result<O>) -> Result<O> {
    match stop {
        Ok(()) => result,
        Err(stop) if stop.is_success() => Err(result.err().unwrap_or(stop)),
        Err(stop) => Err(stop),
    }
}

/// The hook points inside an instruction body: the [`Hooks`] that run in the middle of its work,
/// where it holds values that are not on the stack.
///
/// A body passes `hook!()` to a helper generic over `P: HookPoints<T>`, as `SSTORE` does with
/// `sstore_inner::<_, hook!()>(..)`. In the stack handler `hook!()` is `()`, which runs nothing,
/// and in the hooked copy of the body it is [`HookPointsOf<Self, H>`](HookPointsOf), which runs
/// the hooks `H`:
///
/// ```
/// use evm2::{
///     BaseEvmTypes, EvmTypesHost,
///     interpreter::{Gas, HookPoints, InterpreterState, Message, Result},
/// };
/// use evm2_macros::instruction;
///
/// fn send<T: EvmTypesHost, P: HookPoints<T>>(
///     gas: &mut Gas,
///     state: &mut InterpreterState<'_, '_, T>,
///     message: &mut Message<T>,
/// ) -> Result {
///     P::before_message(gas, state, message)?;
///     // Run the message through the host, then `P::after_message`.
///     Ok(())
/// }
///
/// #[instruction(hooked, EvmTypes = BaseEvmTypes)]
/// fn custom_call(cx: _) -> Result {
///     let mut message = Message::<BaseEvmTypes>::default();
///     send::<_, hook!()>(cx.gas, cx.state, &mut message)
/// }
/// ```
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

/// No hook points: what `hook!()` is in the stack handler.
impl<T: EvmTypesHost> HookPoints<T> for () {}

/// The hook points of hooks `H` on instruction `I`, which run `H`'s [`Hooks::before_message`],
/// [`Hooks::after_message`] and [`Hooks::after_sstore_write`].
pub struct HookPointsOf<I, H>(PhantomData<fn() -> (I, H)>);

impl<I, H> core::fmt::Debug for HookPointsOf<I, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookPointsOf").finish_non_exhaustive()
    }
}

impl<T: EvmTypesHost, I: Hookable<T>, H: Hooks<T, I>> HookPoints<T> for HookPointsOf<I, H> {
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
