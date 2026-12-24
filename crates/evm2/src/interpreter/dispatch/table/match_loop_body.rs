use super::super::super::{
    Cursor as _, DynInspector, MATCH_LOOP_STEPS, dispatch_inner, finish_run, imp,
    run_stepped_out_of_line,
};
use crate::{
    EvmConfig, EvmTypesHost,
    interpreter::{InstrStop, Interpreter, Pc, Stack, dispatch::run_state, op},
};
use core::hint::cold_path;

/// Runs a frame that steps at most [`MATCH_LOOP_STEPS`] to its stop or config reload.
///
/// # Safety
///
/// The interpreter must be prepared for a run, with its host and bytecode set, and `C` must be
/// the config of its message.
pub(in crate::interpreter) unsafe fn run<T: EvmTypesHost, C: EvmConfig<T>>(
    interpreter: &mut Interpreter<'_, '_, T>,
) -> InstrStop {
    // SAFETY: The caller prepared the interpreter. Only the static table escapes.
    let instructions = unsafe { interpreter.execution_config_detached().instructions };
    let (state, mut pc, mut raw_stack) = run_state(interpreter);
    let mut len = raw_stack.len();
    let mut gas = imp::loop_state(state.gas_mut());

    macro_rules! arms {
        ($($op:literal),* $(,)?) => {
            loop {
                match pc.op() {
                    $(
                        $op => {
                            if MATCH_LOOP_STEPS.contains($op) && state.steps().contains($op) {
                                cold_path();
                                let instr = instructions[$op as usize];
                                match run_stepped_out_of_line::<T, DynInspector>(
                                    state,
                                    imp::Cursor::new(pc, len),
                                    raw_stack,
                                    instr,
                                    gas,
                                ) {
                                    Ok((cursor, next_gas)) => {
                                        pc = cursor.pc();
                                        len = cursor.stack_len();
                                        gas = next_gas;
                                        continue;
                                    }
                                    Err(stop) => return stop,
                                }
                            }
                            // The table maps the unknown opcodes of a spec to `INVALID`.
                            let opcode = if C::OPCODE_CONFIG.is_unknown_opcode($op) {
                                op::INVALID
                            } else {
                                $op
                            };
                            // SAFETY: This is the only stack borrow outside inspector callbacks.
                            let backing = unsafe { raw_stack.borrow() };
                            let mut stack = Stack::new(backing.stack, len);
                            let (next_pc, next_gas) = dispatch_inner::<T, C, _>(
                                pc,
                                stack.as_mut(),
                                gas,
                                state,
                                opcode,
                            );
                            len = stack.len;
                            gas = next_gas;
                            if next_pc.as_ptr().is_null() {
                                break;
                            }
                            pc = next_pc;
                        }
                    )*
                }
            }
        };
    }
    for_each_opcode_value!(arms);

    finish_run(state, imp::Cursor::new(Pc::new(core::ptr::null()), len), gas)
}
