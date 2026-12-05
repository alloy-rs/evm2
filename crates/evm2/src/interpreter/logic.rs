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
//! its error even when `around` returns success, as it may have left the state half updated. Hooks
//! that run a child message through the host set [`Hooks::HOOKED`], as instructions that do so are
//! `hooked`.
//!
//! Some instructions also call hooks in the middle of their work, where they hold values that
//! are not on the stack: [`Hooks::before_message`] and [`Hooks::after_message`] around the child
//! message of `CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`, `CREATE` and `CREATE2`, and
//! [`Hooks::after_sstore_write`] between the storage write of `SSTORE` and its gas.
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

use super::{
    Gas, InterpreterState, Message, MessageResult, Pc, Result, StackMut, Word,
    private::{GasInstructionCx, Instruction, InstructionFlags, RawLogic},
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
    /// returns, and so does an error from hooks that this one wraps.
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
    /// forwarding gas.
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

    // Raw logic carries no flags, so hooks that run child messages get none.
    const LOGIC: Option<RawLogic<T>> =
        if I::LOGIC.is_some() && !H::HOOKED { Some(RawLogic::new::<I, H>()) } else { None };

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
        // An error from the instruction or the inner hooks halts the instruction, and the outer
        // hooks see it even when the inner hooks return success.
        let mut stop = Ok(());
        let outputs = Outer::around(cx, inputs, |cx, inputs| {
            let outputs = Inner::around(cx, inputs, |cx, inputs| {
                let outputs = run(cx, inputs);
                if let Err(err) = outputs {
                    stop = Err(err);
                }
                outputs
            });
            // The instruction's own error comes first.
            if let Err(err) = outputs
                && stop.is_ok()
            {
                stop = Err(err);
            }
            stop?;
            outputs
        });
        stop?;
        outputs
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
