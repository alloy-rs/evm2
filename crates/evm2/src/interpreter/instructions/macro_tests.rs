use crate::{
    BaseEvmConfig, EvmConfig, ExecutionConfig, SpecId,
    env::BlockEnvExt,
    evm::SStore,
    interpreter::{
        Gas, GasInstructionCx, Hookable, Hooked, Hooks, Host, InstrStop, InstructionLogic,
        Interpreter, InterpreterState, Message, Pc, Result, StackMut, Word, instructions as instr,
        op,
        private::{Instruction, instr_stack_setup},
    },
    test_utils::{
        RunConfig, TestHost, TestInterpreter, TestTypes, legacy_bytecode, push, test_host,
    },
    version::OpcodeConfig,
};
use alloc::{vec, vec::Vec};
use alloy_primitives::Address;
use evm2_macros::instruction;

const ADD_OPCODE: u8 = 0x0c;
const DYNAMIC_GAS_OPCODE: u8 = 0x0d;
const NO_STACK_PREAMBLE_OPCODE: u8 = 0x0e;
const CONCRETE_EQ_OPCODE: u8 = 0x0f;
const TYPE_BOUND_OPCODE: u8 = 0x1d;
const ASSOC_BOUND_OPCODE: u8 = 0x1e;
const STACK_NAMED_OUTPUT_OPCODE: u8 = 0x1f;
const ADD_ISZERO_OPCODE: u8 = 0x21;
const EXP_LOGIC_OPCODE: u8 = 0x22;
const SLOT_LOGIC_OPCODE: u8 = 0x23;
const HOOKED_SUB_OPCODE: u8 = 0x24;
const NESTED_SUB_OPCODE: u8 = 0x25;
const GATED_DIV_OPCODE: u8 = 0x26;
const HOOKED_TIMESTAMP_OPCODE: u8 = 0x27;
const HOOKED_SSTORE_OPCODE: u8 = 0x28;
const SWALLOWED_MLOAD_OPCODE: u8 = 0x29;
const SWALLOWED_CHARGED_MLOAD_OPCODE: u8 = 0x2a;
const CHARGED_TIMESTAMP_OPCODE: u8 = 0x2b;
const TRAILING_COMMA_OPCODE: u8 = 0x2c;
const SWALLOWED_THEN_AFTER_MLOAD_OPCODE: u8 = 0x2d;
const REMAPPED_MLOAD_OPCODE: u8 = 0x2e;
const CHARGED_STOP_OPCODE: u8 = 0x2f;
const CHARGED_RETURN_OPCODE: u8 = 0x30;
const REVERTED_RETURN_OPCODE: u8 = 0x31;
const HOOK_GAS: u64 = 100;
const SSTORE_SURCHARGE: u64 = 1_000;

#[instruction]
fn macro_add([a, b]: [Word]) -> out {
    *out = *a + *b;
}

#[instruction(dynamic_gas)]
fn macro_dynamic_gas(cx: _) -> Result<out> {
    cx.gas.spend(3)?;
    *out = Word::from(0xda_u64);
}

#[instruction(no_stack_preamble)]
fn macro_no_stack_preamble() -> Result {
    stack.push(Word::from(0xbeef_u64))
}

#[instruction(EvmTypes = TestTypes)]
fn macro_concrete_eq(cx: _) -> out {
    *out = cx.state.host().block_env().number;
}

trait MacroTypesExt {}

impl MacroTypesExt for TestTypes {}

#[instruction(EvmTypes: MacroTypesExt)]
fn macro_type_bound(cx: _) {}

trait MacroHostExt {
    fn macro_bound_value(&self) -> Word;
}

impl MacroHostExt for TestHost {
    fn macro_bound_value(&self) -> Word {
        self.block.number
    }
}

#[instruction(EvmTypes = TestTypes)]
fn macro_assoc_bound(cx: _) -> out {
    *out = cx.state.host().macro_bound_value();
}

/// Writes its output with trailing commas in the arguments.
#[rustfmt::skip]
#[instruction]
fn macro_write_trailing_comma() -> out {
    out.write(Word::from(1),);
    out.write_u64(2,);
}

/// `ADD` followed by `ISZERO`, built from their logic.
#[instruction(dynamic_gas)]
fn macro_add_iszero(cx: _, [&a, &b]: [Word]) -> Result<out> {
    let [sum] = instr::add::logic(&mut cx, [a, b])?;
    [*out] = instr::iszero::logic(&mut cx, [sum])?;
}

/// `EXP` through its logic, which charges the dynamic gas.
#[instruction(dynamic_gas)]
fn macro_exp_logic(cx: _, [&base, &exponent]: [Word]) -> Result<out> {
    [*out] = instr::exp::logic(&mut cx, [base, exponent])?;
}

/// Runs the slot logic of `ADD` and then of [`HookedSub`] on the stack slots, as one instruction.
struct AddThenHookedSub;

impl Instruction<TestTypes> for AddThenHookedSub {
    fn execute(
        pc: &mut Pc,
        mut stack: StackMut<'_>,
        state: &mut InterpreterState<'_, '_, TestTypes>,
    ) -> Result {
        let add = const { instr::add::<TestTypes>::SLOT_LOGIC.unwrap() };
        let sub = const { HookedSub::SLOT_LOGIC.unwrap() };
        assert_eq!([add.inputs, add.outputs, sub.inputs, sub.outputs], [2, 1, 2, 1]);
        let ptr = instr_stack_setup(&mut stack, 3, 1)?;
        // SAFETY: The stack holds the three inputs.
        let slots = unsafe { core::slice::from_raw_parts_mut(ptr, 3) };
        // SAFETY: The slots hold the words that the instructions use.
        unsafe {
            (add.run)(pc, state, &mut slots[1..])?;
            (sub.run)(pc, state, &mut slots[..2])
        }
    }
}

/// Runs `SUB` on its inputs swapped, and adds one to the result.
struct SwapAndIncrement;

impl Hooks<TestTypes, instr::sub<TestTypes>> for SwapAndIncrement {
    fn before(_: &mut GasInstructionCx<'_, '_, '_, TestTypes>, inputs: &mut [Word; 2]) -> Result {
        inputs.swap(0, 1);
        Ok(())
    }

    fn after(
        _: &mut GasInstructionCx<'_, '_, '_, TestTypes>,
        _: &[Word; 2],
        [out]: &mut [Word; 1],
    ) -> Result {
        *out += Word::from(1);
        Ok(())
    }
}

/// Doubles the output of any instruction with one.
struct Double;

impl<I: Hookable<TestTypes, Outputs = [Word; 1]>> Hooks<TestTypes, I> for Double {
    fn after(
        _: &mut GasInstructionCx<'_, '_, '_, TestTypes>,
        _: &I::Inputs,
        [out]: &mut [Word; 1],
    ) -> Result {
        *out *= Word::from(2);
        Ok(())
    }
}

type HookedSub = Hooked<instr::sub<TestTypes>, SwapAndIncrement>;

/// Halts on a zero divisor instead of running `DIV`.
struct RevertOnZero;

impl Hooks<TestTypes, instr::div<TestTypes>> for RevertOnZero {
    fn around<'state, 'host>(
        cx: &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
        inputs: [Word; 2],
        run: impl FnOnce(
            &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
            [Word; 2],
        ) -> Result<[Word; 1]>,
    ) -> Result<[Word; 1]> {
        if inputs[1].is_zero() {
            return Err(InstrStop::Revert);
        }
        run(cx, inputs)
    }
}

/// Turns a failed `MLOAD` into a zero word.
struct SwallowErrors;

impl Hooks<TestTypes, instr::mload<TestTypes>> for SwallowErrors {
    fn around<'state, 'host>(
        cx: &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
        inputs: [Word; 1],
        run: impl FnOnce(
            &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
            [Word; 1],
        ) -> Result<[Word; 1]>,
    ) -> Result<[Word; 1]> {
        Ok(run(cx, inputs).unwrap_or([Word::ZERO]))
    }
}

/// Turns any error of `MLOAD` into a revert.
struct RevertOnError;

impl Hooks<TestTypes, instr::mload<TestTypes>> for RevertOnError {
    fn around<'state, 'host>(
        cx: &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
        inputs: [Word; 1],
        run: impl FnOnce(
            &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
            [Word; 1],
        ) -> Result<[Word; 1]>,
    ) -> Result<[Word; 1]> {
        run(cx, inputs).map_err(|_| InstrStop::Revert)
    }
}

/// Panics when `MLOAD` fails with anything but its own error.
struct ExpectOwnError;

impl Hooks<TestTypes, instr::mload<TestTypes>> for ExpectOwnError {
    fn around<'state, 'host>(
        cx: &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
        inputs: [Word; 1],
        run: impl FnOnce(
            &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
            [Word; 1],
        ) -> Result<[Word; 1]>,
    ) -> Result<[Word; 1]> {
        let outputs = run(cx, inputs);
        assert_ne!(outputs, Err(InstrStop::Revert), "an inner hook replaced the error");
        outputs
    }
}

/// Charges more gas than any frame has when the instruction halts successfully.
struct ChargeOnHalt;

impl<I: Hookable<TestTypes>> Hooks<TestTypes, I> for ChargeOnHalt {
    fn around<'state, 'host>(
        cx: &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
        inputs: I::Inputs,
        run: impl FnOnce(
            &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
            I::Inputs,
        ) -> Result<I::Outputs>,
    ) -> Result<I::Outputs> {
        let outputs = run(cx, inputs);
        if let Err(stop) = outputs
            && stop.is_success()
        {
            cx.gas.spend(u64::MAX)?;
        }
        outputs
    }
}

/// Reverts with one byte of data after `RETURN` succeeds.
struct RevertAfterReturn;

impl Hooks<TestTypes, instr::r#return<TestTypes>> for RevertAfterReturn {
    fn around<'state, 'host>(
        cx: &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
        inputs: [Word; 2],
        run: impl FnOnce(
            &mut GasInstructionCx<'_, 'state, 'host, TestTypes>,
            [Word; 2],
        ) -> Result<[Word; 0]>,
    ) -> Result<[Word; 0]> {
        let outputs = run(cx, inputs);
        if outputs == Err(InstrStop::Return) {
            instr::revert::logic(cx, [Word::ZERO, Word::from(1)])?;
        }
        outputs
    }
}

/// Panics in `after`, for instructions whose `after` must not run.
struct PanicAfter;

impl<I: Hookable<TestTypes>> Hooks<TestTypes, I> for PanicAfter {
    fn after(
        _: &mut GasInstructionCx<'_, '_, '_, TestTypes>,
        _: &I::Inputs,
        _: &mut I::Outputs,
    ) -> Result {
        panic!("`after` ran for a failed instruction")
    }
}

/// Charges more gas than any frame has after the instruction.
struct ChargeAll;

impl<I: Hookable<TestTypes>> Hooks<TestTypes, I> for ChargeAll {
    fn after(
        cx: &mut GasInstructionCx<'_, '_, '_, TestTypes>,
        _: &I::Inputs,
        _: &mut I::Outputs,
    ) -> Result {
        cx.gas.spend(u64::MAX)
    }
}

/// Writes transient storage before `TIMESTAMP`, then adds the block number to its output and
/// charges [`HOOK_GAS`].
struct TimestampHooks;

impl Hooks<TestTypes, instr::timestamp<TestTypes>> for TimestampHooks {
    fn before(cx: &mut GasInstructionCx<'_, '_, '_, TestTypes>, _: &mut [Word; 0]) -> Result {
        let destination = cx.state.message().destination;
        cx.state.host().tstore(&destination, &Word::from(1), &Word::from(0xaa));
        Ok(())
    }

    fn after(
        cx: &mut GasInstructionCx<'_, '_, '_, TestTypes>,
        _: &[Word; 0],
        [out]: &mut [Word; 1],
    ) -> Result {
        *out += cx.state.host().block_env().number;
        cx.gas.spend(HOOK_GAS)
    }
}

/// Charges [`SSTORE_SURCHARGE`] for every write that changes the slot.
struct SstoreSurcharge;

impl Hooks<TestTypes, instr::sstore<TestTypes>> for SstoreSurcharge {
    fn after_sstore_write(
        gas: &mut Gas,
        _: &mut InterpreterState<'_, '_, TestTypes>,
        _: &Address,
        sstore: &SStore,
    ) -> Result {
        if sstore.is_noop() { Ok(()) } else { gas.spend(SSTORE_SURCHARGE) }
    }
}

/// Records the gas left after the storage write, and the written value, in transient storage.
struct RecordSstore;

impl<I: Hookable<TestTypes>> Hooks<TestTypes, I> for RecordSstore {
    fn after_sstore_write(
        gas: &mut Gas,
        state: &mut InterpreterState<'_, '_, TestTypes>,
        address: &Address,
        sstore: &SStore,
    ) -> Result {
        state.host().tstore(address, &Word::ZERO, &Word::from(gas.remaining()));
        state.host().tstore(address, &Word::from(1), &sstore.new_value);
        Ok(())
    }
}

#[instruction]
fn macro_stack_named_output() -> Result<stack> {
    *stack = Word::from(0x57ac_u64);
}

struct MacroConfig;

impl EvmConfig<TestTypes> for MacroConfig {
    const BASE_SPEC_ID: SpecId = SpecId::OSAKA;
    const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &macro_opcode_config();
}

const fn macro_opcode_config() -> OpcodeConfig<TestTypes> {
    let mut config = OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>();
    config.set_instruction::<macro_add<TestTypes>>(ADD_OPCODE, 0);
    config.set_instruction::<macro_dynamic_gas<TestTypes>>(DYNAMIC_GAS_OPCODE, 2);
    config.set_instruction::<macro_no_stack_preamble<TestTypes>>(NO_STACK_PREAMBLE_OPCODE, 0);
    config.set_instruction::<macro_concrete_eq>(CONCRETE_EQ_OPCODE, 0);
    config.set_instruction::<macro_type_bound<TestTypes>>(TYPE_BOUND_OPCODE, 0);
    config.set_instruction::<macro_assoc_bound>(ASSOC_BOUND_OPCODE, 0);
    config.set_instruction::<macro_add_iszero<TestTypes>>(ADD_ISZERO_OPCODE, 6);
    config.set_instruction::<Hooked<macro_write_trailing_comma<TestTypes>, ()>>(
        TRAILING_COMMA_OPCODE,
        0,
    );
    config.set_instruction::<macro_exp_logic<TestTypes>>(EXP_LOGIC_OPCODE, 10);
    config.set_instruction::<AddThenHookedSub>(SLOT_LOGIC_OPCODE, 0);
    config.set_instruction::<HookedSub>(HOOKED_SUB_OPCODE, 0);
    config.set_instruction::<Hooked<HookedSub, Double>>(NESTED_SUB_OPCODE, 0);
    config.set_instruction::<Hooked<instr::div<TestTypes>, RevertOnZero>>(GATED_DIV_OPCODE, 0);
    config.set_instruction::<Hooked<instr::mload<TestTypes>, SwallowErrors>>(
        SWALLOWED_MLOAD_OPCODE,
        3,
    );
    config.set_instruction::<Hooked<Hooked<instr::mload<TestTypes>, ChargeAll>, SwallowErrors>>(
        SWALLOWED_CHARGED_MLOAD_OPCODE,
        3,
    );
    config.set_instruction::<Hooked<Hooked<instr::mload<TestTypes>, SwallowErrors>, PanicAfter>>(
        SWALLOWED_THEN_AFTER_MLOAD_OPCODE,
        3,
    );
    config
        .set_instruction::<Hooked<Hooked<instr::mload<TestTypes>, RevertOnError>, ExpectOwnError>>(
            REMAPPED_MLOAD_OPCODE,
            3,
        );
    config.set_instruction::<Hooked<instr::stop<TestTypes>, ChargeOnHalt>>(CHARGED_STOP_OPCODE, 0);
    config.set_instruction::<Hooked<instr::r#return<TestTypes>, ChargeOnHalt>>(
        CHARGED_RETURN_OPCODE,
        0,
    );
    config.set_instruction::<Hooked<instr::r#return<TestTypes>, RevertAfterReturn>>(
        REVERTED_RETURN_OPCODE,
        0,
    );
    config.set_instruction::<Hooked<instr::timestamp<TestTypes>, ChargeAll>>(
        CHARGED_TIMESTAMP_OPCODE,
        2,
    );
    config.set_instruction::<Hooked<instr::timestamp<TestTypes>, TimestampHooks>>(
        HOOKED_TIMESTAMP_OPCODE,
        2,
    );
    config
        .set_instruction::<Hooked<Hooked<instr::sstore<TestTypes>, SstoreSurcharge>, RecordSstore>>(
            HOOKED_SSTORE_OPCODE,
            0,
        );
    config.set_instruction::<macro_stack_named_output<TestTypes>>(STACK_NAMED_OUTPUT_OPCODE, 0);
    config
}

fn run(config: RunConfig<'_>) -> TestInterpreter {
    let execution_config = ExecutionConfig::<TestTypes>::for_config::<MacroConfig>();
    let RunConfig { code, host, spec_id, tx_env, message, gas_limit, return_data } = config;
    let message = Message::<TestTypes> { code: legacy_bytecode(code), gas_limit, ..message };
    let mut inner = Interpreter::<TestTypes>::new(&message);
    *inner.return_data_mut() = return_data;
    let mut default_host = TestHost::default();
    let host = host.unwrap_or(&mut default_host);
    host.tx_env = tx_env;
    host.spec_id = spec_id;
    host.execution_config = execution_config;
    let err = inner.run(host).unwrap();
    let (stack, stack_len, gas, memory, output) = inner.into_parts();
    TestInterpreter { stack, stack_len, gas, memory, output, err, execution_error: None }
}

#[test]
fn instruction_macro_stack_inputs_and_output() {
    let mut code = Vec::new();
    push(&mut code, 2);
    push(&mut code, 3);
    code.extend([ADD_OPCODE, op::STOP]);

    let interp = run(RunConfig::new(code));

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::from(5)]);
}

#[test]
fn instruction_macro_dynamic_gas_attribute() {
    let interp = run(RunConfig::new([DYNAMIC_GAS_OPCODE, op::STOP]));

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::from(0xda_u64)]);
    assert_eq!(interp.gas_remaining(), 9_995);
}

#[test]
fn instruction_macro_no_stack_preamble_attribute() {
    let interp = run(RunConfig::new([NO_STACK_PREAMBLE_OPCODE, op::STOP]));

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::from(0xbeef_u64)]);
}

#[test]
fn instruction_macro_concrete_evm_types_equals_attribute() {
    let mut host = test_host(BlockEnvExt { number: Word::from(42), ..BlockEnvExt::default() });
    let interp = run(RunConfig::new([CONCRETE_EQ_OPCODE, op::STOP]).host(&mut host));

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::from(42)]);
}

#[test]
fn instruction_macro_evm_types_colon_bound_attribute() {
    let mut host = test_host(BlockEnvExt { number: Word::from(31337), ..BlockEnvExt::default() });
    let interp = run(RunConfig::new([TYPE_BOUND_OPCODE, op::STOP]).host(&mut host));

    assert_eq!(interp.err, InstrStop::Stop);
    assert!(interp.stack().is_empty());
}

#[test]
fn instruction_macro_evm_types_assoc_colon_bound_attribute() {
    let mut host = test_host(BlockEnvExt { number: Word::from(31337), ..BlockEnvExt::default() });
    let interp = run(RunConfig::new([ASSOC_BOUND_OPCODE, op::STOP]).host(&mut host));

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::from(31337)]);
}

/// Runs `code` after pushing `words`, the last on top.
fn run_with(words: &[u64], ops: &[u8]) -> TestInterpreter {
    let mut code = Vec::new();
    for &word in words {
        push(&mut code, word);
    }
    code.extend(ops);
    run(RunConfig::new(code))
}

#[test]
fn output_writes_take_trailing_commas() {
    let interp = run_with(&[], &[TRAILING_COMMA_OPCODE, op::STOP]);
    assert_eq!(interp.stack(), [Word::from(2)]);
}

#[test]
fn instruction_from_other_instructions_logic() {
    for (a, b, expected) in [(2, 3, 0), (0, 0, 1)] {
        let interp = run_with(&[b, a], &[ADD_ISZERO_OPCODE, op::STOP]);
        assert_eq!(interp.err, InstrStop::Stop);
        assert_eq!(interp.stack(), [Word::from(expected)]);
    }
}

#[test]
fn instruction_logic_charges_dynamic_gas() {
    // A two-byte exponent, so `EXP` charges dynamic gas, and an asymmetric pair of operands.
    let base = run_with(&[0x100, 3], &[op::EXP, op::STOP]);
    let logic = run_with(&[0x100, 3], &[EXP_LOGIC_OPCODE, op::STOP]);

    assert_eq!(logic.err, InstrStop::Stop);
    assert_eq!(logic.stack(), base.stack());
    assert_eq!(logic.gas_remaining(), base.gas_remaining());
    assert_ne!(logic.stack(), [Word::from(3).pow(Word::from(2))]);
}

#[test]
fn slot_logic_runs_without_the_stack() {
    assert!(macro_no_stack_preamble::<TestTypes>::SLOT_LOGIC.is_none());
    assert!(Hooked::<macro_no_stack_preamble<TestTypes>, ()>::SLOT_LOGIC.is_none());

    // `ADD` then the hooked `SUB`: `SUB` would compute (10 + 4) - 3, the hooks 3 - (10 + 4) + 1.
    let interp = run_with(&[3, 4, 10], &[SLOT_LOGIC_OPCODE, op::STOP]);

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::ZERO - Word::from(10)]);
}

#[test]
fn hooks_change_inputs_and_outputs() {
    // `SUB` computes the top word minus the next: 10 - 3.
    let plain = run_with(&[3, 10], &[op::SUB, op::STOP]);
    assert_eq!(plain.stack(), [Word::from(7)]);

    let interp = run_with(&[3, 10], &[HOOKED_SUB_OPCODE, op::STOP]);

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::ZERO - Word::from(7) + Word::from(1)]);
}

#[test]
fn nested_hooks_run_outside_in() {
    let interp = run_with(&[3, 10], &[NESTED_SUB_OPCODE, op::STOP]);

    assert_eq!(interp.err, InstrStop::Stop);
    // `Double` wraps `SwapAndIncrement`: (3 - 10 + 1) * 2, not (3 - 10) * 2 + 1.
    assert_eq!(interp.stack(), [(Word::ZERO - Word::from(6)) * Word::from(2)]);
}

#[test]
fn around_hook_can_skip_the_instruction() {
    let interp = run_with(&[2, 10], &[GATED_DIV_OPCODE, op::STOP]);
    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::from(5)]);

    let interp = run_with(&[0, 10], &[GATED_DIV_OPCODE, op::STOP]);
    assert_eq!(interp.err, InstrStop::Revert);
}

#[test]
fn around_hook_cannot_hide_a_failure() {
    let interp = run_with(&[32], &[SWALLOWED_MLOAD_OPCODE, op::STOP]);
    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::ZERO]);

    let interp = run_with(&[u64::MAX], &[SWALLOWED_MLOAD_OPCODE, op::STOP]);
    assert_ne!(interp.err, InstrStop::Stop);

    let interp = run_with(&[32], &[SWALLOWED_CHARGED_MLOAD_OPCODE, op::STOP]);
    assert_ne!(interp.err, InstrStop::Stop, "an inner hook's error halts the instruction");

    let interp = run_with(&[u64::MAX], &[SWALLOWED_THEN_AFTER_MLOAD_OPCODE, op::STOP]);
    assert_ne!(interp.err, InstrStop::Stop, "outer hooks see the failure an inner hook hid");

    let interp = run_with(&[u64::MAX], &[REMAPPED_MLOAD_OPCODE, op::STOP]);
    assert!(!matches!(interp.err, InstrStop::Stop | InstrStop::Revert), "{:?}", interp.err);

    // A hook's error replaces a successful halt.
    let interp = run_with(&[], &[CHARGED_STOP_OPCODE]);
    assert_eq!(interp.err, InstrStop::OutOfGas);
    let interp = run_with(&[32, 0], &[CHARGED_RETURN_OPCODE]);
    assert_eq!(interp.err, InstrStop::OutOfGas);
    assert!(interp.output().is_empty(), "the failed frame returns no data");
    let interp = run_with(&[32, 0], &[REVERTED_RETURN_OPCODE]);
    assert_eq!(interp.err, InstrStop::Revert);
    assert_eq!(interp.output(), [0], "the hook's revert data stays");

    // The failed push leaves a zero in the slot that the popped word used.
    let interp = run_with(&[0x55], &[op::POP, CHARGED_TIMESTAMP_OPCODE, op::STOP]);
    assert_eq!(interp.err, InstrStop::OutOfGas);
    assert_eq!(interp.stack(), [Word::ZERO]);
}

#[test]
fn hooks_read_and_write_host_state_and_charge_gas() {
    let mut host = test_host(BlockEnvExt {
        number: Word::from(7),
        timestamp: Word::from(1_000),
        ..BlockEnvExt::default()
    });
    let mut code = vec![HOOKED_TIMESTAMP_OPCODE];
    push(&mut code, 1);
    code.extend([op::TLOAD, op::STOP]);
    let interp = run(RunConfig::new(code).host(&mut host));

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::from(1_007), Word::from(0xaa)]);
    // `TIMESTAMP`'s static gas, the hook's gas, `PUSH1` and `TLOAD`.
    assert_eq!(interp.gas_remaining(), 10_000 - 2 - HOOK_GAS - 3 - 100);
}

#[test]
fn hook_points_inside_sstore_compose() {
    let mut host = TestHost::default();
    let mut code = Vec::new();
    push(&mut code, 0x42);
    push(&mut code, 1);
    code.extend([HOOKED_SSTORE_OPCODE, op::GAS]);
    push(&mut code, 0);
    code.push(op::TLOAD);
    push(&mut code, 1);
    code.extend([op::TLOAD, op::STOP]);
    let interp = run(RunConfig::new(code).host(&mut host).gas_limit(100_000));

    assert_eq!(interp.err, InstrStop::Stop);
    let [gas_after, recorded_gas, recorded_value] = interp.stack() else { panic!() };
    assert_eq!(*recorded_value, Word::from(0x42));
    // The inner surcharge ran before the outer hook read the gas: from there, `SSTORE`'s set cost
    // and the `GAS` opcode remain.
    assert_eq!(*recorded_gas - *gas_after, Word::from(20_000 - 100 + 2));
    let plain = {
        let mut code = Vec::new();
        push(&mut code, 0x42);
        push(&mut code, 1);
        code.extend([op::SSTORE, op::GAS, op::STOP]);
        run(RunConfig::new(code).gas_limit(100_000))
    };
    assert_eq!(*gas_after + Word::from(SSTORE_SURCHARGE), plain.stack()[0]);
}

#[test]
fn instruction_macro_output_named_stack() {
    let interp = run(RunConfig::new([STACK_NAMED_OUTPUT_OPCODE, op::STOP]));

    assert_eq!(interp.err, InstrStop::Stop);
    assert_eq!(interp.stack(), [Word::from(0x57ac_u64)]);
}
