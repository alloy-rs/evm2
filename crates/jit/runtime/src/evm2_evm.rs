//! evm2 JIT interpreter dispatch helpers.

use crate::runtime::{CompileStatus, CompiledProgram, JitBackend, RuntimeCacheKey};
use evm2::{
    EvmTypesHost, ExecutionConfig, InterpreterRunner, SpecId,
    bytecode::Bytecode,
    interpreter::{Host, InstrStop, Interpreter},
    tier::{BytecodeTier, CompileState, CompiledCode, TierConfig},
};
use evm2_jit_context::can_run_compiled;
use std::{
    any::Any,
    sync::{Arc, atomic::Ordering},
};

/// External interpreter runner backed by [`JitBackend`], which runs compiled code.
///
/// A frame of bytecode that holds compiled code of this backend calls it. Other frames return to
/// the interpreter without hashing the code or reading the resident map, unless compiled code
/// applies to them: the [`TierConfig`] of the host enables it, the code fits its
/// length limit, and its hotness reached the compile threshold. Then the first frame of each
/// bytecode instance reads the backend by code hash, and a bytecode that has no compiled code
/// asks the backend to compile it.
///
/// Bytecode keeps the compiled code it received until it drops, even after the backend evicts it.
#[derive(Clone, Debug)]
pub struct JitInterpreterRunner {
    backend: JitBackend,
}

impl JitInterpreterRunner {
    /// Creates a runner from a JIT backend.
    #[inline]
    pub(crate) const fn new(backend: JitBackend) -> Self {
        Self { backend }
    }
}

impl<T: EvmTypesHost> InterpreterRunner<T> for JitInterpreterRunner {
    #[inline]
    fn run<'frame, 'host>(
        &self,
        interpreter: &mut Interpreter<'frame, 'host, T>,
        host: &mut T::Host<'host>,
    ) -> Option<InstrStop> {
        // The field layout the compiled code reads depends on the host type, so this check keeps
        // direct calls memory safe. Direct callers must check `supports` for the gas schedule and
        // opcode table.
        if !self.backend.supports_host_type::<T>() {
            return None;
        }
        run_supported(&self.backend, interpreter, host)
    }

    #[inline]
    fn supports(&self, config: &ExecutionConfig<T>) -> bool {
        self.backend.supports_host::<T>(config)
    }

    #[inline]
    fn tier_config(&self) -> Option<TierConfig> {
        Some(*self.backend.tier_config())
    }
}

/// Attempts to execute `interpreter` through a compiled evm2-compatible program.
///
/// Returns `None` when no compiled program is available, leaving the caller to
/// run the same frame through the evm2 interpreter.
///
/// Checks on every call that the backend supports the host's gas schedule and opcode table, and
/// counts a rejected host as a fallback each time without logging it.
/// [`InterpreterRunner::supports`] does that check once per runner or config change instead.
#[cfg(test)]
#[inline]
pub(crate) fn run_interpreter<'frame, 'host, T: EvmTypesHost>(
    backend: &JitBackend,
    interpreter: &mut Interpreter<'frame, 'host, T>,
    host: &mut T::Host<'host>,
) -> Option<InstrStop> {
    if !backend.enabled() {
        return None;
    }
    if backend.host_mismatch::<T>(host.execution_config()).is_some() {
        backend.count_interpreter_fallback();
        return None;
    }
    run_supported(backend, interpreter, host)
}

/// Like `run_interpreter`, for a host whose execution config the backend already supports.
#[inline]
fn run_supported<'frame, 'host, T: EvmTypesHost>(
    backend: &JitBackend,
    interpreter: &mut Interpreter<'frame, 'host, T>,
    host: &mut T::Host<'host>,
) -> Option<InstrStop> {
    // A disabled backend neither runs code nor hashes any.
    if !backend.enabled() {
        return None;
    }
    let bytecode = interpreter.active_bytecode();
    // Empty bytecode and delegation designators never tier up.
    let tier = bytecode.tier()?;
    let spec_id = host.execution_config().base_spec_id();
    if let Some(code) = tier.compiled()
        && code.owner() == backend.owner()
        && code.spec() == spec_id
        && let Some(program) = code.program().downcast_ref::<CompiledProgram>()
    {
        return run_program(backend, program, interpreter, host);
    }
    let program =
        request_program(backend, host.execution_config(), bytecode, tier, spec_id, interpreter)?;
    // A bytecode that holds the code of another backend or spec keeps it, and the frame runs
    // `program` without storing it.
    if tier.compiled().is_none() {
        fill_slot(backend, tier, &program, spec_id);
    }
    run_program(backend, &program, interpreter, host)
}

/// Returns the compiled program for a frame that has none in its bytecode, asking for it if the
/// bytecode is hot, or `None` to run the frame in the interpreter.
#[cold]
#[inline(never)]
fn request_program<T: EvmTypesHost>(
    backend: &JitBackend,
    config: &ExecutionConfig<T>,
    bytecode: &Bytecode,
    tier: &BytecodeTier,
    spec_id: SpecId,
    interpreter: &Interpreter<'_, '_, T>,
) -> Option<Arc<CompiledProgram>> {
    let tier_config = config.tier_config();
    let len = bytecode.len();
    if !tier_config.compile_applies(len) || tier.hotness() < tier_config.compile_threshold_for(len)
    {
        return None;
    }
    let program = ask(backend, bytecode, tier, spec_id, interpreter);
    if program.is_none() {
        backend.count_interpreter_fallback();
    }
    program
}

/// Returns the program of a hot bytecode if the backend has it, and otherwise asks the backend for
/// it, or waits for it in blocking mode.
fn ask<T: EvmTypesHost>(
    backend: &JitBackend,
    bytecode: &Bytecode,
    tier: &BytecodeTier,
    spec_id: SpecId,
    interpreter: &Interpreter<'_, '_, T>,
) -> Option<Arc<CompiledProgram>> {
    if tier.compile_state() == CompileState::Failed {
        return None;
    }
    // Compiled code cannot run this frame, such as one with more gas than a compiled program holds,
    // so the bytecode is not compiled for it.
    if !can_run_compiled(interpreter) {
        return None;
    }
    let key = RuntimeCacheKey { code_hash: interpreter.original_bytecode_hash(), spec_id };
    let mut status = backend.status(&key);
    // A frame that waits joins the compilation that is under way. If it ends without a program that
    // failed, the bytecode does not ask again. One that timed out or was dropped for a full queue
    // left nothing to run for this frame only, and the next one asks again.
    if backend.blocking() && matches!(status, CompileStatus::Pending | CompileStatus::Absent) {
        if let Err(error) = backend.compile_jit_sync(key, bytecode.original_bytes()) {
            warn!(code_hash = %key.code_hash, %error, "blocking compilation did not complete");
        }
        status = backend.status(&key);
        if matches!(status, CompileStatus::Pending | CompileStatus::Absent) {
            tier.set_compile_state(CompileState::Idle);
            return None;
        }
    }
    match status {
        CompileStatus::Ready(program) => {
            tier.set_compile_state(CompileState::Idle);
            Some(program)
        }
        CompileStatus::Failed => {
            tier.set_compile_state(CompileState::Failed);
            None
        }
        CompileStatus::Pending => {
            tier.set_compile_state(CompileState::Requested);
            None
        }
        // The backend forgot the request this bytecode awaits: ask again at the next frame.
        CompileStatus::Absent if tier.compile_state() == CompileState::Requested => {
            tier.set_compile_state(CompileState::Idle);
            None
        }
        CompileStatus::Absent => {
            if tier.request_compile() && !backend.compile_jit(key, bytecode.original_bytes()) {
                // The request did not reach the backend: the next frame asks again.
                tier.set_compile_state(CompileState::Idle);
            }
            None
        }
    }
}

/// Stores `program` as the compiled code of the bytecode that `tier` belongs to.
#[inline(never)]
fn fill_slot(
    backend: &JitBackend,
    tier: &BytecodeTier,
    program: &Arc<CompiledProgram>,
    spec_id: SpecId,
) {
    tier.set_compiled(CompiledCode::new(
        backend.owner(),
        spec_id,
        Arc::clone(program) as Arc<dyn Any + Send + Sync>,
    ));
}

/// Runs `program` on the frame, or returns `None` if compiled code cannot run it.
#[inline(always)]
fn run_program<'frame, 'host, T: EvmTypesHost>(
    backend: &JitBackend,
    program: &CompiledProgram,
    interpreter: &mut Interpreter<'frame, 'host, T>,
    host: &mut T::Host<'host>,
) -> Option<InstrStop> {
    if !can_run_compiled(interpreter) {
        backend.count_interpreter_fallback();
        return None;
    }
    // A program that runs keeps its epoch current, at one write per program per sweep.
    let epoch = backend.epoch();
    if program.last_used.load(Ordering::Relaxed) != epoch {
        program.last_used.store(epoch, Ordering::Relaxed);
    }
    backend.count_compiled_run();
    interpreter.prepare_run(host);
    // SAFETY: The program is alive for the call, `can_run_compiled` holds, and the caller checked
    // the host type.
    Some(unsafe { program.func.call_with_interpreter(interpreter) })
}

/// Gives `host` the tier config `tier`, as an execution config with it does.
#[cfg(test)]
fn set_tier<T: evm2::EvmTypes>(host: &mut evm2::Evm<'_, T>, tier: TierConfig) {
    let config = host.execution_config().clone().with_tier(tier);
    host.set_block_and_execution_config_within_spec(*host.block(), config);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "llvm")]
    use crate::runtime::{CompileMode, Limits};
    use alloy_primitives::Bytes;
    use evm2::{
        BaseEvmTypes, Evm, Precompiles, SpecId,
        bytecode::Bytecode,
        env::BlockEnvExt,
        ethereum::ethereum_tx_registry,
        evm::EmptyDB,
        interpreter::{MessageExt, op},
        tier::TierConfig,
    };

    use crate::runtime::BackendConfig;
    #[cfg(feature = "llvm")]
    use crate::runtime::RuntimeConfig;
    #[cfg(feature = "llvm")]
    use alloy_primitives::{Address, hex};
    #[cfg(feature = "llvm")]
    use evm2::{
        EvmFeatures, ExecutionConfig, Version,
        constants::CALL_DEPTH_LIMIT,
        env::BlockEnv,
        evm::{AccountInfo, InMemoryDB, JournalEntry},
        interpreter::{Host, MessageKind, Word},
        utils::address_to_word,
        version::GasId,
    };

    #[cfg(feature = "llvm")]
    const BYTECODE_RET42: &[u8] =
        &[op::PUSH1, 0x42, op::PUSH0, op::MSTORE, op::PUSH1, 0x20, op::PUSH0, op::RETURN];

    /// A backend config that compiles every bytecode at its first frame and waits for it.
    #[cfg(feature = "llvm")]
    pub(super) fn eager() -> BackendConfig {
        BackendConfig {
            tier: TierConfig::eager(),
            limits: Limits { compile_mode: CompileMode::Blocking, ..Limits::default() },
            ..BackendConfig::default()
        }
    }

    #[cfg(feature = "llvm")]
    pub(super) fn blocking_backend() -> JitBackend {
        JitBackend::from_config(BackendConfig { ..eager() }).unwrap()
    }

    /// Runs `code` under `version` over `spec`, returning the stop reason, output, and gas spent.
    #[cfg(feature = "llvm")]
    fn run_with_version(
        spec: SpecId,
        version: Version,
        block: BlockEnvExt,
        code: &[u8],
        gas_limit: u64,
        with_jit: bool,
    ) -> (InstrStop, Bytes, u64) {
        let backend = JitBackend::from_config(BackendConfig {
            gas_params: Some(version.gas_params),
            ..eager()
        })
        .unwrap();
        let mut host = Evm::<BaseEvmTypes>::new_with_execution_config(
            ExecutionConfig::for_spec_and_version(spec, version),
            spec,
            BlockEnv::<BaseEvmTypes>::from(block),
            ethereum_tx_registry(spec),
            InMemoryDB::default(),
            Precompiles::base(spec),
        );
        set_tier(&mut host, TierConfig::eager());
        let message = MessageExt {
            gas_limit,
            code: Bytecode::new_legacy(Bytes::copy_from_slice(code)),
            ..MessageExt::default()
        };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);
        let stop = if with_jit {
            run_interpreter(&backend, &mut interpreter, &mut host).unwrap()
        } else {
            interpreter.run(&mut host).unwrap()
        };
        (stop, Bytes::copy_from_slice(interpreter.output()), interpreter.gas().spent())
    }

    #[cfg(feature = "llvm")]
    fn push20(code: &mut Vec<u8>, address: Address) {
        code.push(op::PUSH20);
        code.extend_from_slice(address.as_slice());
    }

    #[cfg(feature = "llvm")]
    fn staticcall_gas_leaf_code() -> Vec<u8> {
        let mut code = Vec::with_capacity(60_005);
        for _ in 0..12_000 {
            code.extend([op::PUSH1, 1, op::PUSH1, 1, op::ADD]);
        }
        code.extend([op::PUSH1, 1, op::PUSH1, 0, op::SSTORE]);
        code
    }

    #[cfg(feature = "llvm")]
    fn staticcall_loop_code(leaf: Address) -> Vec<u8> {
        let mut code = vec![
            op::JUMPDEST,
            op::PUSH1,
            0x32,
            op::PUSH1,
            0x80,
            op::MLOAD,
            op::LT,
            op::ISZERO,
            op::PUSH1,
            0x3e,
            op::JUMPI,
            op::PUSH1,
            0,
            op::PUSH1,
            0,
            op::PUSH1,
            0,
            op::PUSH1,
            0,
        ];
        push20(&mut code, leaf);
        code.extend([
            op::PUSH5,
            0x14,
            0x8c,
            0x1c,
            0x22,
            0x80,
            op::STATICCALL,
            op::PUSH1,
            0,
            op::SSTORE,
            op::PUSH1,
            1,
            op::PUSH1,
            0x80,
            op::MLOAD,
            op::ADD,
            op::PUSH1,
            0x80,
            op::MSTORE,
            op::PUSH1,
            0,
            op::JUMP,
            op::JUMPDEST,
            op::PUSH1,
            0x80,
            op::MLOAD,
            op::PUSH1,
            1,
            op::SSTORE,
            op::STOP,
        ]);
        code
    }

    #[cfg(feature = "llvm")]
    fn dynamic_call_outer_code() -> Vec<u8> {
        vec![
            op::PUSH1,
            0,
            op::PUSH1,
            0,
            op::PUSH1,
            0,
            op::PUSH1,
            0,
            op::CALLVALUE,
            op::PUSH1,
            0,
            op::CALLDATALOAD,
            op::GAS,
            op::CALL,
            op::PUSH1,
            0,
            op::SSTORE,
            op::PUSH1,
            1,
            op::PUSH1,
            1,
            op::SSTORE,
            op::STOP,
        ]
    }

    #[test]
    fn disabled_backend_falls_back_to_interpreter() {
        let message = MessageExt {
            gas_limit: 1_000_000,
            code: Bytecode::new_legacy(Bytes::from_static(&[op::STOP])),
            ..Default::default()
        };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);
        let mut host = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            BlockEnvExt::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            EmptyDB::default(),
            Precompiles::base(SpecId::CANCUN),
        );
        set_tier(&mut host, TierConfig::eager());

        assert_eq!(
            run_interpreter(
                &JitBackend::from_config(BackendConfig::default()).unwrap(),
                &mut interpreter,
                &mut host
            ),
            None
        );
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn gas_above_i64_max_falls_back_to_interpreter() {
        let message = MessageExt {
            gas_limit: i64::MAX as u64 + 1,
            code: Bytecode::new_legacy(Bytes::from_static(&[op::STOP])),
            ..Default::default()
        };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);
        let mut host = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            BlockEnvExt::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            EmptyDB::default(),
            Precompiles::base(SpecId::CANCUN),
        );
        set_tier(&mut host, TierConfig::eager());

        let backend = blocking_backend();
        assert_eq!(run_interpreter(&backend, &mut interpreter, &mut host), None);
        assert_eq!(backend.stats().interpreter_fallbacks, 1);
        // The frame is no reason to compile the bytecode.
        assert_eq!(backend.stats().compilations_dispatched, 0);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn rejected_gas_schedule_counts_fallback() {
        let spec = SpecId::CANCUN;
        let mut version = Version::new(spec);
        version.gas_params.set(GasId::SstoreStatic, 800);
        let mut host = Evm::<BaseEvmTypes>::new_with_execution_config(
            ExecutionConfig::for_spec_and_version(spec, version),
            spec,
            BlockEnv::<BaseEvmTypes>::default(),
            ethereum_tx_registry(spec),
            InMemoryDB::default(),
            Precompiles::base(spec),
        );
        set_tier(&mut host, TierConfig::eager());
        let supports = |backend: &JitBackend| {
            InterpreterRunner::<BaseEvmTypes>::supports(&backend.runner(), host.execution_config())
        };

        let base = blocking_backend();
        assert!(!supports(&base));
        assert_eq!(base.stats().interpreter_fallbacks, 1);

        let matching = JitBackend::from_config(BackendConfig {
            gas_params: Some(version.gas_params),
            ..eager()
        })
        .unwrap();
        assert!(supports(&matching));
        assert_eq!(matching.stats().interpreter_fallbacks, 0);

        let disabled = JitBackend::from_config(BackendConfig::default()).unwrap();
        assert!(!supports(&disabled));
        assert_eq!(disabled.stats().interpreter_fallbacks, 0);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn new_follows_the_gas_schedule_of_the_execution_config() {
        let exec = |spec: SpecId, version: Version| {
            ExecutionConfig::<BaseEvmTypes>::for_spec_and_version(spec, version)
        };
        let base = exec(SpecId::CANCUN, Version::new(SpecId::CANCUN));
        let mut version = Version::new(SpecId::CANCUN);
        version.gas_params.set(GasId::SstoreStatic, 800);
        let custom = exec(SpecId::CANCUN, version);
        let backend = |exec: &ExecutionConfig<BaseEvmTypes>| {
            let config = RuntimeConfig::eager();
            JitBackend::new(config, exec).unwrap()
        };
        let supports = |backend: &JitBackend, exec: &ExecutionConfig<BaseEvmTypes>| {
            InterpreterRunner::<BaseEvmTypes>::supports(&backend.runner(), exec)
        };

        let (from_base, from_custom) = (backend(&base), backend(&custom));
        assert!(supports(&from_base, &base));
        assert!(!supports(&from_base, &custom));
        assert!(supports(&from_custom, &custom));
        assert!(!supports(&from_custom, &base));
        // The base schedule of every spec is the same host.
        let prague = exec(SpecId::PRAGUE, Version::new(SpecId::PRAGUE));
        assert!(supports(&from_base, &prague));
        assert!(!supports(&from_custom, &prague));

        // The runner brings the tier config of its backend to the EVM it is set on.
        let mut evm = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            BlockEnvExt::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            EmptyDB::default(),
            Precompiles::base(SpecId::CANCUN),
        );
        assert_eq!(evm.execution_config().tier_config(), &TierConfig::default());
        evm.set_interpreter_runner(from_base.runner());
        assert_eq!(evm.execution_config().tier_config(), &TierConfig::eager());
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn compiled_call_executes_message() {
        let target = Address::repeat_byte(0x22);
        let caller = Address::repeat_byte(0x11);
        let mut database = InMemoryDB::default();
        database.insert_account_info(&caller, AccountInfo::default());
        database.insert_account_info(
            &target,
            AccountInfo::default()
                .with_code(Bytecode::new_legacy(Bytes::from_static(BYTECODE_RET42))),
        );
        let backend = blocking_backend();
        let mut host = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            BlockEnvExt::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            database,
            Precompiles::base(SpecId::CANCUN),
        );
        host.set_interpreter_runner(backend.runner());
        // The call output overwrites the word stored before it.
        let mut code = vec![op::PUSH1, 0x69, op::PUSH0, op::MSTORE];
        code.extend([op::PUSH1, 0x20, op::PUSH0, op::PUSH0, op::PUSH0, op::PUSH0]);
        push20(&mut code, target);
        code.extend([
            op::PUSH2,
            0x27,
            0x10,
            op::CALL,
            op::PUSH0,
            op::MLOAD,
            op::PUSH0,
            op::MSTORE,
            op::PUSH1,
            0x20,
            op::PUSH0,
            op::RETURN,
        ]);
        let message = MessageExt {
            gas_limit: 1_000_000,
            destination: caller,
            code: Bytecode::new_legacy(code.into()),
            ..MessageExt::default()
        };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);

        assert_eq!(run_interpreter(&backend, &mut interpreter, &mut host), Some(InstrStop::Return));
        assert_eq!(interpreter.output().len(), 32);
        assert_eq!(interpreter.output()[31], 0x42);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn compiled_create_executes_message() {
        let creator = Address::repeat_byte(0x33);
        let mut database = InMemoryDB::default();
        database.insert_account_info(&creator, AccountInfo::default());
        let backend = blocking_backend();
        let mut host = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            BlockEnvExt::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            database,
            Precompiles::base(SpecId::CANCUN),
        );
        host.set_interpreter_runner(backend.runner());
        let code = [
            op::PUSH10,
            0x60,
            0x00,
            0x60,
            0x00,
            0x53,
            0x60,
            0x01,
            0x60,
            0x00,
            0xf3,
            op::PUSH0,
            op::MSTORE,
            op::PUSH1,
            0x0a,
            op::PUSH1,
            0x16,
            op::PUSH0,
            op::CREATE,
            op::DUP1,
            op::EXTCODESIZE,
            op::PUSH0,
            op::MSTORE,
            op::PUSH1,
            0x20,
            op::PUSH0,
            op::RETURN,
        ];
        let message = MessageExt {
            gas_limit: 1_000_000,
            destination: creator,
            code: Bytecode::new_legacy(Bytes::from(code)),
            ..MessageExt::default()
        };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);

        assert_eq!(run_interpreter(&backend, &mut interpreter, &mut host), Some(InstrStop::Return));
        assert_eq!(interpreter.output().len(), 32);
        assert_eq!(interpreter.output()[31], 1);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn compiled_staticcall_zeros_child_callvalue() {
        let caller = Address::repeat_byte(0x11);
        let target = Address::with_last_byte(0x68);
        let mut database = InMemoryDB::default();
        database.insert_account_info(&caller, AccountInfo::default());
        database.insert_account_info(
            &target,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from_static(&[
                op::CALLVALUE,
                op::PUSH0,
                op::MSTORE,
                op::PUSH1,
                0x20,
                op::PUSH0,
                op::RETURN,
            ]))),
        );
        let backend = blocking_backend();
        let mut host = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            BlockEnvExt::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            database,
            Precompiles::base(SpecId::CANCUN),
        );
        host.set_interpreter_runner(backend.runner());
        let code = vec![
            op::PUSH1,
            0x20,
            op::PUSH0,
            op::PUSH0,
            op::PUSH0,
            op::PUSH1,
            0x68,
            op::PUSH2,
            0x27,
            0x10,
            op::STATICCALL,
            op::POP,
            op::PUSH1,
            0x20,
            op::PUSH0,
            op::RETURN,
        ];
        let message = MessageExt {
            gas_limit: 1_000_000,
            destination: caller,
            value: Word::from(30),
            code: Bytecode::new_legacy(Bytes::copy_from_slice(&code)),
            ..MessageExt::default()
        };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);

        assert_eq!(run_interpreter(&backend, &mut interpreter, &mut host), Some(InstrStop::Return));
        assert_eq!(interpreter.output().len(), 32);
        assert_eq!(interpreter.output()[31], 0);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn compiled_staticcall_child_callvalue_does_not_transfer() {
        let caller = Address::repeat_byte(0x11);
        let child = Address::with_last_byte(0x68);
        let beneficiary = Address::with_last_byte(0x69);
        let initial_beneficiary_balance = Word::from(7);
        let mut database = InMemoryDB::default();
        database.insert_account_info(&caller, AccountInfo::default().with_balance(Word::from(100)));
        database.insert_account_info(
            &child,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from_static(&[
                op::PUSH0,
                op::PUSH0,
                op::PUSH0,
                op::PUSH0,
                op::CALLVALUE,
                op::PUSH0,
                op::CALLDATALOAD,
                op::GAS,
                op::CALL,
                op::STOP,
            ]))),
        );
        database.insert_account_info(
            &beneficiary,
            AccountInfo::default().with_balance(initial_beneficiary_balance),
        );
        let backend = blocking_backend();
        let mut host = Evm::<BaseEvmTypes>::new(
            SpecId::CANCUN,
            BlockEnvExt::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            database,
            Precompiles::base(SpecId::CANCUN),
        );
        host.set_interpreter_runner(backend.runner());
        let code = vec![
            op::PUSH1,
            0x69,
            op::PUSH0,
            op::MSTORE,
            op::PUSH0,
            op::PUSH0,
            op::PUSH1,
            0x20,
            op::PUSH0,
            op::PUSH1,
            0x68,
            op::PUSH2,
            0x27,
            0x10,
            op::STATICCALL,
            op::STOP,
        ];
        let message = MessageExt {
            gas_limit: 1_000_000,
            destination: caller,
            value: Word::from(30),
            code: Bytecode::new_legacy(Bytes::copy_from_slice(&code)),
            ..MessageExt::default()
        };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);

        assert_eq!(run_interpreter(&backend, &mut interpreter, &mut host), Some(InstrStop::Stop));
        let beneficiary_balance = host.read_account_info(&beneficiary).unwrap().unwrap().balance;
        assert_eq!(beneficiary_balance, initial_beneficiary_balance);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn compiled_dynamic_call_to_staticcall_loop_matches_interpreter_gas() {
        let caller = Address::repeat_byte(0x11);
        let outer = Address::with_last_byte(0xfd);
        let middle = Address::with_last_byte(0xed);
        let leaf = Address::with_last_byte(0xdd);
        let outer_code = dynamic_call_outer_code();
        let input = middle.into_word().0;
        let message = MessageExt {
            gas_limit: 0xcd79195900 - 21_368,
            destination: outer,
            caller,
            input: Bytes::from(input).into(),
            value: Word::from(10),
            code: Bytecode::new_legacy(Bytes::copy_from_slice(&outer_code)),
            code_address: outer,
            ..MessageExt::default()
        };
        let run = |with_jit: bool| {
            let mut database = InMemoryDB::default();
            database
                .insert_account_info(&caller, AccountInfo::default().with_balance(Word::from(100)));
            database
                .insert_account_info(&outer, AccountInfo::default().with_balance(Word::from(10)));
            database.insert_account_storage(&outer, &Word::ONE, &Word::ONE);
            database.insert_account_info(
                &middle,
                AccountInfo::default()
                    .with_code(Bytecode::new_legacy(Bytes::from(staticcall_loop_code(leaf)))),
            );
            database.insert_account_info(
                &leaf,
                AccountInfo::default()
                    .with_code(Bytecode::new_legacy(Bytes::from(staticcall_gas_leaf_code()))),
            );
            let backend = blocking_backend();
            let mut host = Evm::<BaseEvmTypes>::new(
                SpecId::CANCUN,
                BlockEnvExt::default(),
                ethereum_tx_registry(SpecId::CANCUN),
                database,
                Precompiles::base(SpecId::CANCUN),
            );
            set_tier(&mut host, TierConfig::eager());
            host.tx_env_mut().gas_price = Word::from(10);
            host.state_mut().prewarm(&caller);
            host.state_mut().prewarm(&outer);
            if with_jit {
                host.set_interpreter_runner(backend.runner());
            }
            let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);
            let stop = if with_jit {
                run_interpreter(&backend, &mut interpreter, &mut host).unwrap()
            } else {
                interpreter.run(&mut host).unwrap()
            };
            (stop, interpreter.gas().spent(), interpreter.gas().refunded())
        };

        let interpreter = run(false);
        let jit = run(true);
        assert_eq!(jit, interpreter);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn compiled_precompile_dispatch_uses_original_callee() {
        use alloy_primitives::bytes;
        let sha256 = Address::with_last_byte(2);
        let delegate = Address::with_last_byte(0x33);
        let parent = Address::with_last_byte(0x44);
        let caller = Address::with_last_byte(0xaa);
        let sha256_output =
            hex!("9f64a747e1b97f131fabb6b447296c9b6f0201e79fb3c5356e6c77e89b6a806a");
        for (callee, delegated, expected_output) in [
            (sha256, delegate, sha256_output.as_slice()),
            (sha256, sha256, sha256_output.as_slice()),
            (Address::with_last_byte(0x55), sha256, &[]),
        ] {
            for opcode in [op::CALL, op::CALLCODE, op::DELEGATECALL, op::STATICCALL] {
                // Copy input, call with no output buffer, then return all return data.
                let mut code = vec![op::CALLDATASIZE, op::PUSH0, op::PUSH0, op::CALLDATACOPY];
                code.extend([op::PUSH0, op::PUSH0, op::PUSH1, 4, op::PUSH0]);
                if matches!(opcode, op::CALL | op::CALLCODE) {
                    code.push(op::PUSH0);
                }
                push20(&mut code, callee);
                code.extend([
                    op::GAS,
                    opcode,
                    op::POP,
                    op::RETURNDATASIZE,
                    op::PUSH0,
                    op::PUSH0,
                    op::RETURNDATACOPY,
                    op::RETURNDATASIZE,
                    op::PUSH0,
                    op::RETURN,
                ]);
                let message = MessageExt {
                    gas_limit: 100_000,
                    destination: parent,
                    call_target: parent,
                    code_address: parent,
                    caller,
                    input: bytes!("01020304").into(),
                    code: Bytecode::new_legacy(code.into()),
                    ..Default::default()
                };
                let run = |with_jit| {
                    let mut database = InMemoryDB::default();
                    database.insert_account_info(
                        &callee,
                        AccountInfo::default().with_code(Bytecode::new_eip7702(delegated)),
                    );
                    database.insert_account_info(
                        &delegate,
                        AccountInfo::default()
                            .with_code(Bytecode::new_legacy(Bytes::from_static(BYTECODE_RET42))),
                    );
                    let mut host = Evm::<BaseEvmTypes>::new(
                        SpecId::PRAGUE,
                        BlockEnvExt::default(),
                        ethereum_tx_registry(SpecId::PRAGUE),
                        database,
                        Precompiles::base(SpecId::PRAGUE),
                    );
                    set_tier(&mut host, TierConfig::eager());
                    host.warm_precompiles();
                    host.state_mut().prewarm(&caller);
                    host.state_mut().prewarm(&parent);
                    if with_jit {
                        host.set_interpreter_runner(blocking_backend().runner());
                    }
                    Host::execute_message(&mut host, &mut message.clone()).unwrap()
                };
                let interpreted = run(false);
                let compiled = run(true);
                assert_eq!(compiled.stop, InstrStop::Return);
                assert_eq!(compiled.output.as_ref(), expected_output);
                assert_eq!(compiled, interpreted);
            }
        }
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn compiled_difficulty_uses_active_features() {
        let block = BlockEnvExt {
            difficulty: Word::from(2),
            prevrandao: Word::from(7),
            ..BlockEnvExt::default()
        };
        for (spec, enabled, expected) in [(SpecId::CANCUN, false, 2), (SpecId::LONDON, true, 7)] {
            let mut version = Version::new(spec);
            if enabled {
                version.features.insert(EvmFeatures::EIP4399);
            } else {
                version.features.remove(EvmFeatures::EIP4399);
            }
            // PUSH0 is not active before Shanghai.
            let zero: &[u8] =
                if spec.enables(SpecId::SHANGHAI) { &[op::PUSH0] } else { &[op::PUSH1, 0] };
            let code =
                [&[op::DIFFICULTY][..], zero, &[op::MSTORE, op::PUSH1, 0x20], zero, &[op::RETURN]]
                    .concat();
            let run = |with_jit| run_with_version(spec, version, block, &code, 100_000, with_jit);
            let interpreted = run(false);
            assert_eq!(interpreted.0, InstrStop::Return);
            assert_eq!(Word::from_be_slice(&interpreted.1), Word::from(expected));
            assert_eq!(run(true), interpreted);
        }
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn section_gas_too_large_to_compile_falls_back_to_interpreter() {
        let spec = SpecId::CANCUN;
        let mut version = Version::new(spec);
        version.gas_params.set(GasId::ExpByte, u32::MAX);
        let backend = JitBackend::from_config(BackendConfig {
            gas_params: Some(version.gas_params),
            ..eager()
        })
        .unwrap();
        let mut host = Evm::<BaseEvmTypes>::new_with_execution_config(
            ExecutionConfig::for_spec_and_version(spec, version),
            spec,
            BlockEnv::<BaseEvmTypes>::default(),
            ethereum_tx_registry(spec),
            InMemoryDB::default(),
            Precompiles::base(spec),
        );
        set_tier(&mut host, TierConfig::eager());
        // `0 ** (2^256 - 1)`: the exponent's 32 bytes cost more than `u32::MAX` gas in one section.
        let mut code = vec![op::PUSH32];
        code.extend([0xff; 32]);
        code.extend([op::PUSH0, op::EXP, op::STOP]);
        let expected_gas = 3 + 2 + 10 + 32 * u32::MAX as u64;
        let message = MessageExt {
            gas_limit: 2 * expected_gas,
            code: Bytecode::new_legacy(Bytes::from(code)),
            ..MessageExt::default()
        };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);

        assert_eq!(run_interpreter(&backend, &mut interpreter, &mut host), None);
        let stats = backend.stats();
        assert_eq!((stats.compilations_failed, stats.interpreter_fallbacks), (1, 1));

        assert_eq!(interpreter.run(&mut host).unwrap(), InstrStop::Stop);
        assert_eq!(interpreter.gas().spent(), expected_gas);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn compiled_sstore_stipend_uses_active_features() {
        let mut version = Version::new(SpecId::PETERSBURG);
        version.features.insert(EvmFeatures::EIP2200);
        version.gas_params.set(GasId::SstoreStatic, 800);
        let mut code = vec![op::PUSH1, 0, op::PUSH1, 0, op::SSTORE];
        code.extend([op::PUSH1, 0, op::POP].repeat(200));
        code.push(op::STOP);
        let run = |with_jit| {
            run_with_version(
                SpecId::PETERSBURG,
                version,
                BlockEnvExt::default(),
                &code,
                3000,
                with_jit,
            )
        };
        let interpreted = run(false);
        assert_eq!(interpreted.0, InstrStop::Stop);
        assert_eq!(interpreted.2, 1806);
        assert_eq!(run(true), interpreted);
    }

    #[test]
    #[cfg(feature = "llvm")]
    fn nested_root_call_and_create_depth_boundaries_match_interpreter() {
        let creator = Address::repeat_byte(0x31);
        let callee = Address::repeat_byte(0x32);
        let backend = blocking_backend();
        for spec in [SpecId::CANCUN, SpecId::AMSTERDAM] {
            for kind in [MessageKind::Call, MessageKind::Create, MessageKind::Create2] {
                let mut code = Vec::new();
                let destination = if kind == MessageKind::Call {
                    code.extend([op::PUSH0; 5]);
                    push20(&mut code, callee);
                    code.extend([op::GAS, op::CALL]);
                    callee
                } else {
                    code.extend([op::PUSH0; 3]);
                    if kind == MessageKind::Create2 {
                        code.push(op::PUSH0);
                    }
                    code.push(if kind == MessageKind::Create { op::CREATE } else { op::CREATE2 });
                    if kind == MessageKind::Create {
                        creator.create(1)
                    } else {
                        creator.create2_from_code([0; 32], [])
                    }
                };
                code.extend([op::PUSH0, op::MSTORE, op::PUSH1, 32, op::PUSH0, op::RETURN]);
                let code = Bytecode::new_legacy(code.into());
                let key = RuntimeCacheKey { code_hash: code.hash_slow(), spec_id: spec };
                backend.compile_jit_sync(key, code.original_bytes()).unwrap();
                assert!(matches!(backend.status(&key), CompileStatus::Ready(_)));
                for (initial_call_depth, descendants) in [0, 7, u16::MAX - CALL_DEPTH_LIMIT - 1]
                    .into_iter()
                    .flat_map(|depth| [(depth, 1023), (depth, 1024)])
                {
                    let run = |with_jit| {
                        let mut database = InMemoryDB::default();
                        database
                            .insert_account_info(&creator, AccountInfo::default().with_nonce(1));
                        database.insert_account_info(&callee, AccountInfo::default().with_nonce(1));
                        let mut host = Evm::<BaseEvmTypes>::new(
                            spec,
                            BlockEnvExt::default(),
                            ethereum_tx_registry(spec),
                            database,
                            Precompiles::base(spec),
                        );
                        set_tier(&mut host, TierConfig::eager());
                        host.set_initial_call_depth(initial_call_depth);
                        if with_jit {
                            host.set_interpreter_runner(backend.runner());
                        }
                        let mut message = MessageExt {
                            depth: initial_call_depth + descendants,
                            gas_limit: 1_000_000,
                            reservoir: 1_000_000,
                            destination: creator,
                            code: code.clone(),
                            ..Default::default()
                        };
                        let result = Host::execute_message(&mut host, &mut message).unwrap();
                        let destination_journaled =
                            host.state_mut().journal().iter().any(|entry| {
                                matches!(
                                    entry,
                                    JournalEntry::AccountChange { address, .. }
                                        if *address == destination
                                )
                            });
                        let nonce = host.state_mut().account(&creator).unwrap().nonce();
                        (result, destination_journaled, nonce)
                    };
                    let interpreted = run(false);
                    let compiled = run(true);
                    assert_eq!(compiled, interpreted, "{spec:?} {kind:?} {descendants}");
                    assert_eq!(compiled.0.stop, InstrStop::Return);
                    let returned = Word::from_be_slice(&compiled.0.output);
                    if descendants == 1023 {
                        let expected = if kind == MessageKind::Call {
                            Word::ONE
                        } else {
                            address_to_word(&destination)
                        };
                        assert_eq!(returned, expected);
                        assert!(compiled.1);
                        assert_eq!(compiled.2, if kind.is_create() { 2 } else { 1 });
                    } else {
                        assert_eq!(returned, Word::ZERO);
                        assert_eq!(compiled.2, 1);
                        if spec == SpecId::AMSTERDAM && kind.is_create() {
                            assert!(
                                !compiled.1,
                                "EIP-8037 must reject before touching the destination"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[cfg(all(test, feature = "llvm"))]
mod slot_tests {
    use super::{
        tests::{blocking_backend, eager},
        *,
    };
    use crate::runtime::{BackendConfig, Limits, tests::poll_until};
    use alloy_primitives::Bytes;
    use evm2::{
        BaseEvmTypes, Evm, Precompiles,
        env::BlockEnvExt,
        ethereum::ethereum_tx_registry,
        evm::EmptyDB,
        interpreter::{MessageExt, op},
        tier::TierConfig,
    };
    use std::time::Duration;

    const RET42: &[u8] =
        &[op::PUSH1, 0x42, op::PUSH0, op::MSTORE, op::PUSH1, 0x20, op::PUSH0, op::RETURN];

    fn bytecode_tier(code: &Bytecode) -> &BytecodeTier {
        code.tier().unwrap()
    }

    fn host(spec: SpecId, tier: TierConfig) -> Evm<'static, BaseEvmTypes> {
        let mut host = Evm::<BaseEvmTypes>::new(
            spec,
            BlockEnvExt::default(),
            ethereum_tx_registry(spec),
            EmptyDB::default(),
            Precompiles::base(spec),
        );
        set_tier(&mut host, tier);
        host
    }

    fn code() -> Bytecode {
        Bytecode::new_legacy(Bytes::from_static(RET42))
    }

    fn run_frame(
        backend: &JitBackend,
        host: &mut Evm<'static, BaseEvmTypes>,
        code: &Bytecode,
    ) -> Option<InstrStop> {
        let message = MessageExt { gas_limit: 1_000_000, code: code.clone(), ..Default::default() };
        let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);
        run_interpreter(backend, &mut interpreter, host)
    }

    /// A backend that asks for the compilation at the first frame, without waiting.
    fn background_backend() -> JitBackend {
        JitBackend::from_config(BackendConfig {
            tier: TierConfig::eager(),
            limits: Limits { worker_count: 1, ..Limits::default() },
            ..Default::default()
        })
        .unwrap()
    }

    fn wait_ready(backend: &JitBackend, code: &Bytecode, spec: SpecId) {
        let key = RuntimeCacheKey { code_hash: code.hash_slow(), spec_id: spec };
        poll_until(Duration::from_secs(30), || {
            matches!(backend.status(&key), CompileStatus::Ready(_)).then_some(())
        });
    }

    #[test]
    fn the_first_hot_frame_fills_the_slot_and_later_frames_skip_the_backend() {
        let backend = blocking_backend();
        let mut host = host(SpecId::CANCUN, TierConfig::eager());
        let code = code();
        assert!(bytecode_tier(&code).compiled().is_none());

        assert_eq!(run_frame(&backend, &mut host, &code), Some(InstrStop::Return));
        let entry = bytecode_tier(&code).compiled().unwrap();
        assert_eq!((entry.owner(), entry.spec()), (backend.owner(), SpecId::CANCUN));
        let stats = backend.stats();
        assert_eq!((stats.compilations_dispatched, stats.compiled_runs), (1, 1));

        // The backend forgets the program, and the bytecode keeps running it.
        backend.clear_resident();
        let key = RuntimeCacheKey { code_hash: code.hash_slow(), spec_id: SpecId::CANCUN };
        poll_until(Duration::from_secs(10), || {
            matches!(backend.status(&key), CompileStatus::Absent).then_some(())
        });
        for runs in 2..=4 {
            assert_eq!(run_frame(&backend, &mut host, &code), Some(InstrStop::Return));
            assert_eq!(backend.stats().compiled_runs, runs);
        }
        let stats = backend.stats();
        assert_eq!((stats.compilations_dispatched, stats.interpreter_fallbacks), (1, 0));
        assert!(matches!(
            backend
                .status(&RuntimeCacheKey { code_hash: code.hash_slow(), spec_id: SpecId::CANCUN }),
            CompileStatus::Absent
        ));
    }

    #[test]
    fn frames_below_the_threshold_do_no_backend_work() {
        let backend = background_backend();
        // The default thresholds: one frame is far below the compile threshold.
        let mut host = host(SpecId::CANCUN, TierConfig::reth());
        let code = code();
        for _ in 0..3 {
            assert_eq!(run_frame(&backend, &mut host, &code), None);
        }
        assert_eq!(bytecode_tier(&code).compile_state(), CompileState::Idle);
        let stats = backend.stats();
        assert_eq!((stats.compilations_dispatched, stats.interpreter_fallbacks), (0, 0));
        assert_eq!(stats.command_queue_len, 0);

        // Frames that compiled code does not apply to do none either.
        let mut host = crate::evm2_evm::slot_tests::host(
            SpecId::CANCUN,
            TierConfig { compile: false, ..TierConfig::eager() },
        );
        assert_eq!(run_frame(&backend, &mut host, &code), None);
        let mut host = crate::evm2_evm::slot_tests::host(
            SpecId::CANCUN,
            TierConfig { compile_max_bytecode_len: RET42.len() as u32 - 1, ..TierConfig::eager() },
        );
        assert_eq!(run_frame(&backend, &mut host, &code), None);
        assert_eq!(bytecode_tier(&code).compile_state(), CompileState::Idle);
        assert_eq!(backend.stats().interpreter_fallbacks, 0);
        assert_eq!(backend.stats().compilations_dispatched, 0);
    }

    #[test]
    fn code_that_is_cold_or_cannot_compile_is_not_hashed() {
        let backend = background_backend();
        let limit =
            TierConfig { compile_max_bytecode_len: RET42.len() as u32 - 1, ..TierConfig::eager() };
        for tier in [TierConfig::reth(), limit] {
            let mut host = host(SpecId::CANCUN, tier);
            let message = MessageExt { gas_limit: 1_000_000, code: code(), ..Default::default() };
            // Debug exposes the hash cache without initializing it.
            let before = format!("{:?}", message.code);
            let mut interpreter = Interpreter::<BaseEvmTypes>::new(&message);
            assert_eq!(run_interpreter(&backend, &mut interpreter, &mut host), None);
            assert!(before == format!("{:?}", message.code), "the code was hashed");
        }
    }

    #[test]
    fn a_hot_frame_asks_once_runs_the_interpreter_and_a_later_one_fills_the_slot() {
        let backend = background_backend();
        let mut host = host(SpecId::CANCUN, TierConfig::eager());
        let code = code();

        assert_eq!(run_frame(&backend, &mut host, &code), None);
        assert_eq!(bytecode_tier(&code).compile_state(), CompileState::Requested);
        wait_ready(&backend, &code, SpecId::CANCUN);
        assert_eq!(backend.stats().compilations_dispatched, 1);

        assert_eq!(run_frame(&backend, &mut host, &code), Some(InstrStop::Return));
        assert!(bytecode_tier(&code).compiled().is_some());
        let stats = backend.stats();
        assert_eq!((stats.compiled_runs, stats.interpreter_fallbacks), (1, 1));
        assert_eq!(stats.compilations_dispatched, 1);
    }

    #[test]
    fn a_new_instance_of_compiled_code_fills_its_slot_without_a_request() {
        let backend = blocking_backend();
        let mut host = host(SpecId::CANCUN, TierConfig::eager());
        let first = code();
        assert_eq!(run_frame(&backend, &mut host, &first), Some(InstrStop::Return));

        let second = code();
        assert!(bytecode_tier(&second).compiled().is_none());
        assert_eq!(run_frame(&backend, &mut host, &second), Some(InstrStop::Return));
        assert!(bytecode_tier(&second).compiled().is_some());
        assert_eq!(backend.stats().compilations_dispatched, 1);
    }

    #[test]
    fn a_blocking_request_that_the_backend_drops_is_asked_again() {
        // The pending-job cap drops every request, and the wait ends with nothing to run.
        let backend = JitBackend::from_config(BackendConfig {
            limits: Limits { max_pending_jobs: 0, ..eager().limits },
            ..eager()
        })
        .unwrap();
        let mut host = host(SpecId::CANCUN, TierConfig::eager());
        let code = code();
        for _ in 0..3 {
            assert_eq!(run_frame(&backend, &mut host, &code), None);
            assert_eq!(bytecode_tier(&code).compile_state(), CompileState::Idle);
        }
        assert_eq!(backend.stats().interpreter_fallbacks, 3);
    }

    #[test]
    fn a_failed_compile_stops_the_requests_of_that_instance() {
        let mut version = evm2::Version::new(SpecId::CANCUN);
        // The compiler cannot fold this gas into one section.
        version.gas_params.set(evm2::version::GasId::ExpByte, u32::MAX);
        let mut host = Evm::<BaseEvmTypes>::new_with_execution_config(
            evm2::ExecutionConfig::for_spec_and_version(SpecId::CANCUN, version)
                .with_tier(TierConfig::eager()),
            SpecId::CANCUN,
            evm2::env::BlockEnv::<BaseEvmTypes>::default(),
            ethereum_tx_registry(SpecId::CANCUN),
            evm2::evm::InMemoryDB::default(),
            Precompiles::base(SpecId::CANCUN),
        );
        let mut code = vec![op::PUSH32];
        code.extend([0xff; 32]);
        code.extend([op::PUSH0, op::EXP, op::STOP]);
        let code = Bytecode::new_legacy(code.into());
        let backend = JitBackend::from_config(BackendConfig {
            gas_params: Some(version.gas_params),
            ..eager()
        })
        .unwrap();

        for _ in 0..3 {
            assert_eq!(run_frame(&backend, &mut host, &code), None);
        }
        assert_eq!(bytecode_tier(&code).compile_state(), CompileState::Failed);
        let stats = backend.stats();
        assert_eq!((stats.compilations_dispatched, stats.compilations_failed), (1, 1));
        assert_eq!(stats.interpreter_fallbacks, 3);
        // A new instance of the same code asks the backend, which knows of the failure.
        let again = Bytecode::new_legacy(code.original_bytes());
        assert_eq!(run_frame(&backend, &mut host, &again), None);
        assert_eq!(backend.stats().compilations_dispatched, 1);
    }

    #[test]
    fn a_slot_of_another_backend_or_spec_is_not_run() {
        let (first, second) = (blocking_backend(), blocking_backend());
        assert_ne!(first.owner(), second.owner());
        let code = code();
        let mut cancun = host(SpecId::CANCUN, TierConfig::eager());
        assert_eq!(run_frame(&first, &mut cancun, &code), Some(InstrStop::Return));

        // The other backend compiles its own program and runs it, and the slot stays.
        assert_eq!(run_frame(&second, &mut cancun, &code), Some(InstrStop::Return));
        assert_eq!(second.stats().compilations_dispatched, 1);
        assert_eq!(bytecode_tier(&code).compiled().unwrap().owner(), first.owner());

        // Another spec of the same backend compiles for that spec.
        let other = code_of_spec_test();
        assert_eq!(run_frame(&first, &mut cancun, &other), Some(InstrStop::Stop));
        let mut prague = host(SpecId::PRAGUE, TierConfig::eager());
        assert_eq!(run_frame(&first, &mut prague, &other), Some(InstrStop::Stop));
        assert_eq!(first.stats().compilations_dispatched, 3);
        assert_eq!(bytecode_tier(&other).compiled().unwrap().spec(), SpecId::CANCUN);
    }

    fn code_of_spec_test() -> Bytecode {
        Bytecode::new_legacy(Bytes::from_static(&[op::PUSH1, 0x43, op::STOP]))
    }

    #[test]
    fn a_disabled_backend_runs_no_compiled_code() {
        let mut host = host(SpecId::CANCUN, TierConfig::eager());
        let code = code();
        let enabled = blocking_backend();
        assert_eq!(run_frame(&enabled, &mut host, &code), Some(InstrStop::Return));
        let disabled = JitBackend::from_config(BackendConfig {
            tier: TierConfig { compile: false, ..TierConfig::eager() },
            ..eager()
        })
        .unwrap();
        assert_eq!(run_frame(&disabled, &mut host, &code), None);
    }

    #[test]
    fn running_a_program_stores_the_epoch() {
        let backend = JitBackend::from_config(BackendConfig {
            limits: Limits {
                eviction_sweep_interval: Duration::from_millis(5),
                idle_evict: None,
                ..eager().limits
            },
            ..eager()
        })
        .unwrap();
        let mut host = host(SpecId::CANCUN, TierConfig::eager());
        let code = code();
        assert_eq!(run_frame(&backend, &mut host, &code), Some(InstrStop::Return));
        let program = || {
            bytecode_tier(&code)
                .compiled()
                .unwrap()
                .program()
                .downcast_ref::<CompiledProgram>()
                .unwrap()
        };

        let first = program().last_used.load(Ordering::Relaxed);
        poll_until(Duration::from_secs(10), || (backend.epoch() >= first + 3).then_some(()));
        assert!(program().last_used.load(Ordering::Relaxed) < backend.epoch());
        assert_eq!(run_frame(&backend, &mut host, &code), Some(InstrStop::Return));
        assert!(program().last_used.load(Ordering::Relaxed) >= first + 3);
    }
}

#[cfg(all(test, feature = "llvm"))]
mod custom_host_tests {
    use super::{
        tests::{blocking_backend, eager},
        *,
    };
    use crate::runtime::{BackendConfig, HostConfig};
    use alloy_primitives::{Address, B256, Bytes, U256};
    use evm2::{
        BaseEvmConfig, Evm, EvmConfig, EvmConfigSelector, ExecutionConfig, ExecutionError,
        OpcodeConfig, SpecId,
        bytecode::Bytecode,
        config::BaseEvmConfigSelector,
        env::BlockEnvExt,
        evm::{EmptyDB, SStore, precompile::NoPrecompiles},
        interpreter::{
            Gas, Hooked, Hooks, InterpreterState, MessageExt, MessageResult, Word,
            instructions::sstore, op,
        },
        registry::TxRegistry,
        tier::TierConfig,
    };
    use evm2_macros::instruction;

    #[derive(Debug)]
    struct CustomTypes;

    impl EvmTypesHost for CustomTypes {
        type ConfigSelector = BaseEvmConfigSelector;
        type SpecId = SpecId;
        type Tx = evm2::ethereum::TxEnvelope;
        type EvmExt = ();
        type MessageExt = [u64; 17];
        type MessageResultExt = ();
        type TxEnvExt = [u64; 9];
        type TxResultExt = ();
        type BlockEnvExt = [u64; 13];
        type Host<'a> = Evm<'a, Self>;
    }

    #[test]
    fn custom_layout_matches_interpreter_and_rejects_wrong_backend() {
        let backend = JitBackend::from_config(BackendConfig {
            single_error: false,
            host: HostConfig::for_types::<CustomTypes>(),
            ..eager()
        })
        .unwrap();
        let mut host = Evm::<CustomTypes>::new(
            SpecId::OSAKA,
            BlockEnvExt::default(),
            TxRegistry::new(),
            EmptyDB::default(),
            NoPrecompiles::default(),
        );
        set_tier(&mut host, TierConfig::eager());
        // Exercise all direct message-field loads plus host and memory builtins.
        let message = MessageExt {
            gas_limit: 100_000,
            destination: Address::repeat_byte(0x11),
            caller: Address::repeat_byte(0x22),
            value: U256::from(0x33),
            input: Bytes::from_static(&[0x44; 32]).into(),
            code: Bytecode::new_legacy(Bytes::from_static(&[
                op::ADDRESS,
                op::PUSH0,
                op::MSTORE,
                op::CALLER,
                op::PUSH1,
                32,
                op::MSTORE,
                op::CALLVALUE,
                op::PUSH1,
                64,
                op::MSTORE,
                op::PUSH0,
                op::CALLDATALOAD,
                op::PUSH1,
                96,
                op::MSTORE,
                op::TIMESTAMP,
                op::PUSH1,
                128,
                op::MSTORE,
                op::PUSH1,
                160,
                op::PUSH0,
                op::RETURN,
            ])),
            ..Default::default()
        };
        let mut interpreted = Interpreter::<CustomTypes>::new(&message);
        assert_eq!(interpreted.run(&mut host).unwrap(), InstrStop::Return);
        let expected_output = interpreted.output().to_vec();
        let expected_gas = interpreted.gas();
        let mut compiled = Interpreter::<CustomTypes>::new(&message);
        assert_eq!(run_interpreter(&backend, &mut compiled, &mut host), Some(InstrStop::Return));
        assert_eq!(compiled.output(), expected_output);
        assert_eq!(compiled.gas(), expected_gas);
        let wrong = blocking_backend();
        let mut fresh = Interpreter::<CustomTypes>::new(&message);
        assert_eq!(run_interpreter(&wrong, &mut fresh, &mut host), None);
        let config = host.execution_config();
        let supports = |backend: &JitBackend| {
            InterpreterRunner::<CustomTypes>::supports(&backend.runner(), config)
        };
        assert!(supports(&backend));
        assert!(!supports(&wrong));
        assert_eq!(
            InterpreterRunner::<CustomTypes>::run(&wrong.runner(), &mut fresh, &mut host,),
            None
        );
        assert_eq!(fresh.run(&mut host).unwrap(), InstrStop::Return);
        assert_eq!(fresh.output(), expected_output);
        assert_eq!(backend.stats().interpreter_fallbacks, 0);
        assert_eq!(wrong.stats().interpreter_fallbacks, 2);
    }

    const SSTORE_SURCHARGE: u64 = 1_000;
    const NUMBER_SURCHARGE: u64 = 5;
    const ADDED_OPCODE: u8 = 0x0c;

    struct SstoreSurcharge;

    impl Hooks<TableTypes, sstore<TableTypes>> for SstoreSurcharge {
        fn after_sstore_write(
            gas: &mut Gas,
            _state: &mut InterpreterState<'_, '_, TableTypes>,
            _address: &Address,
            sstore: &SStore,
        ) -> evm2::interpreter::Result {
            if sstore.is_noop() { Ok(()) } else { gas.spend(SSTORE_SURCHARGE) }
        }
    }

    type SurchargedSstore = Hooked<sstore<TableTypes>, SstoreSurcharge>;

    #[instruction(EvmTypes = TableTypes, dynamic_gas)]
    fn charged_sload(cx: _, [_key]: [Word]) -> Result<out> {
        cx.gas.spend(7)?;
        // Rewrites existing memory, which compiled code must not assume it still knows.
        if cx.state.memory().len() >= 32 {
            cx.state.memory().set(0, B256::with_last_byte(2).as_slice());
        }
        *out = Word::from(0xbeef_u64);
    }

    #[instruction(EvmTypes = TableTypes, dynamic_gas)]
    fn charged_number(cx: _) -> Result<out> {
        cx.gas.spend(NUMBER_SURCHARGE)?;
        *out = Word::from(0x1234_u64);
    }

    #[instruction(EvmTypes = TableTypes)]
    fn skipping_tload(cx: _, [_key]: [Word]) -> out {
        // SAFETY: The test bytecode has a byte after the opcode.
        unsafe { cx.pc.advance_unchecked(1) };
        *out = Word::ZERO;
    }

    #[instruction(EvmTypes = TableTypes, no_stack_preamble)]
    fn reading_balance(_cx: _) -> Result {
        // Replaces its operand with the word below it.
        let words = stack.as_slice_mut();
        let [.., below, top] = words else { return Err(InstrStop::StackUnderflow) };
        *top = *below;
        Ok(())
    }

    #[instruction(EvmTypes = TableTypes, no_stack_preamble)]
    fn position_extcodesize(cx: _) -> Result {
        // Replaces its operand with its own position in the bytecode.
        let position = cx.state.bytecode().pc_offset(*cx.pc);
        let [.., top] = stack.as_slice_mut() else { return Err(InstrStop::StackUnderflow) };
        *top = Word::from(position);
        Ok(())
    }

    #[instruction(EvmTypes = TableTypes, no_stack_preamble)]
    fn pushing_blockhash(_cx: _) -> Result {
        // Keeps its operand, which the opcode's fixed inputs and outputs consume.
        stack.push(Word::ZERO)
    }

    #[instruction(EvmTypes = TableTypes, no_stack_preamble)]
    fn memory_clearing_selfbalance(cx: _) -> Result {
        cx.state.memory().clear();
        stack.push(Word::ZERO)
    }

    #[instruction(EvmTypes = TableTypes)]
    fn added(cx: _) -> out {
        *out = Word::from(0xdead_u64);
    }

    #[derive(Debug)]
    struct TableTypes;

    struct TableConfig<const BASE_SPEC_ID: u32>;

    impl<const BASE_SPEC_ID: u32> EvmConfig<TableTypes> for TableConfig<BASE_SPEC_ID> {
        const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(BASE_SPEC_ID).unwrap();
        const OPCODE_CONFIG: &'static OpcodeConfig<TableTypes> = &{
            let mut config = OpcodeConfig::base::<BaseEvmConfig<BASE_SPEC_ID>>();
            config.set_static_gas(op::ADD, 1);
            config.set_instruction::<SurchargedSstore>(op::SSTORE, 0);
            let sload_gas = config.static_gas(op::SLOAD);
            config.set_instruction::<charged_sload>(op::SLOAD, sload_gas);
            let tload_gas = config.static_gas(op::TLOAD);
            config.set_instruction::<skipping_tload>(op::TLOAD, tload_gas);
            let balance_gas = config.static_gas(op::BALANCE);
            config.set_instruction::<reading_balance>(op::BALANCE, balance_gas);
            let extcodesize_gas = config.static_gas(op::EXTCODESIZE);
            config.set_instruction::<position_extcodesize>(op::EXTCODESIZE, extcodesize_gas);
            let blockhash_gas = config.static_gas(op::BLOCKHASH);
            config.set_instruction::<pushing_blockhash>(op::BLOCKHASH, blockhash_gas);
            let number_gas = config.static_gas(op::NUMBER);
            config.set_instruction::<charged_number>(op::NUMBER, number_gas);
            let selfbalance_gas = config.static_gas(op::SELFBALANCE);
            config.set_instruction::<memory_clearing_selfbalance>(op::SELFBALANCE, selfbalance_gas);
            config.set_instruction::<added>(ADDED_OPCODE, 2);
            config.set_instruction::<added>(op::DUPN, 2);
            config.set_instruction::<added>(op::MCOPY, 3);
            config.remove_instruction(op::BLOBBASEFEE);
            config
        };
    }

    struct TableSelector;

    impl EvmConfigSelector<TableTypes> for TableSelector {
        type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = TableConfig<BASE_SPEC_ID>;

        fn execution_config(_: SpecId) -> ExecutionConfig<TableTypes> {
            ExecutionConfig::for_config::<TableConfig<{ SpecId::OSAKA as u32 }>>()
        }
    }

    impl EvmTypesHost for TableTypes {
        type ConfigSelector = TableSelector;
        type SpecId = SpecId;
        type Tx = evm2::ethereum::TxEnvelope;
        type EvmExt = ();
        type MessageExt = [u64; 17];
        type MessageResultExt = ();
        type TxEnvExt = [u64; 9];
        type TxResultExt = ();
        type BlockEnvExt = [u64; 13];
        type Host<'a> = Evm<'a, Self>;
    }

    /// Runs `code` through the interpreter and the compiled runner on the same host type.
    fn run_both(
        host_config: HostConfig,
        code: &'static [u8],
    ) -> (
        Option<InstrStop>,
        Interpreter<'static, 'static, TableTypes>,
        InstrStop,
        Interpreter<'static, 'static, TableTypes>,
    ) {
        let _ = tracing_subscriber::fmt().with_max_level(tracing::Level::DEBUG).try_init();
        let backend = JitBackend::from_config(BackendConfig {
            single_error: false,
            host: host_config,
            ..eager()
        })
        .unwrap();
        let new_host = || {
            let mut host = Evm::<TableTypes>::new(
                SpecId::OSAKA,
                BlockEnvExt::default(),
                TxRegistry::new(),
                EmptyDB::default(),
                NoPrecompiles::default(),
            );
            set_tier(&mut host, TierConfig::eager());
            host
        };
        let message = Box::leak(Box::new(MessageExt {
            gas_limit: 100_000,
            caller: Address::repeat_byte(0x11),
            code: Bytecode::new_legacy(Bytes::from_static(code)),
            ..Default::default()
        }));
        let mut interpreted = Interpreter::<TableTypes>::new(message);
        let stop = interpreted.run(&mut new_host()).unwrap();
        let mut compiled = Interpreter::<TableTypes>::new(message);
        let compiled_stop = run_interpreter(&backend, &mut compiled, &mut new_host());
        (compiled_stop, compiled, stop, interpreted)
    }

    /// Runs `code` as a message through a host that uses the compiled runner.
    fn run_compiled_message(
        host_config: HostConfig,
        code: &'static [u8],
    ) -> Result<MessageResult<TableTypes>, ExecutionError> {
        let backend = JitBackend::from_config(BackendConfig {
            single_error: false,
            host: host_config,
            ..eager()
        })
        .unwrap();
        let mut host = Evm::<TableTypes>::new(
            SpecId::OSAKA,
            BlockEnvExt::default(),
            TxRegistry::new(),
            EmptyDB::default(),
            NoPrecompiles::default(),
        );
        host.set_interpreter_runner(backend.runner());
        let mut message = MessageExt {
            gas_limit: 100_000,
            code: Bytecode::new_legacy(Bytes::from_static(code)),
            ..Default::default()
        };
        Host::execute_message(&mut host, &mut message)
    }

    fn table_host() -> HostConfig {
        let config = TableSelector::execution_config(SpecId::OSAKA);
        HostConfig::for_config::<TableTypes>(&config)
    }

    #[test]
    fn host_table_gas_and_overridden_sstore_match_interpreter() {
        for code in [
            &[op::PUSH1, 1, op::PUSH1, 2, op::ADD, op::STOP][..],
            &[op::PUSH1, 1, op::PUSH0, op::SSTORE, op::STOP][..],
        ] {
            let (compiled_stop, compiled, stop, interpreted) = run_both(table_host(), code);
            assert_eq!(compiled_stop, Some(stop));
            assert_eq!(compiled.gas().spent(), interpreted.gas().spent());
        }
        let (_, _, _, sstore) =
            run_both(table_host(), &[op::PUSH1, 1, op::PUSH0, op::SSTORE, op::STOP]);
        assert!(sstore.gas().spent() >= SSTORE_SURCHARGE);
    }

    #[test]
    fn host_table_overridden_sload_and_invalid_match_interpreter() {
        // Both a constant and a dynamic key reach the host's `SLOAD`.
        for code in [
            &[op::PUSH1, 0, op::SLOAD, op::PUSH0, op::MSTORE, op::PUSH1, 32, op::PUSH0, op::RETURN]
                [..],
            &[
                op::PUSH0,
                op::CALLDATASIZE,
                op::ADD,
                op::SLOAD,
                op::PUSH0,
                op::MSTORE,
                op::PUSH1,
                32,
                op::PUSH0,
                op::RETURN,
            ][..],
            &[
                op::PUSH1,
                1,
                op::PUSH0,
                op::MSTORE,
                op::PUSH0,
                op::SLOAD,
                op::POP,
                op::PUSH0,
                op::MLOAD,
                op::PUSH0,
                op::MSTORE,
                op::PUSH1,
                32,
                op::PUSH0,
                op::RETURN,
            ][..],
            // The override reads the `CALLER` word below its operand, which the program
            // otherwise discards.
            &[
                op::CALLER,
                op::PUSH0,
                op::BALANCE,
                op::PUSH0,
                op::MSTORE,
                op::POP,
                op::PUSH1,
                32,
                op::PUSH0,
                op::RETURN,
            ][..],
            // Two identical blocks at different offsets must report their own positions.
            &[
                op::CALLDATASIZE,
                op::PUSH1,
                7,
                op::JUMPI,
                op::PUSH1,
                16,
                op::JUMP,
                op::JUMPDEST,
                op::PUSH0,
                op::EXTCODESIZE,
                op::PUSH0,
                op::MSTORE,
                op::PUSH1,
                32,
                op::PUSH0,
                op::RETURN,
                op::JUMPDEST,
                op::PUSH0,
                op::EXTCODESIZE,
                op::PUSH0,
                op::MSTORE,
                op::PUSH1,
                32,
                op::PUSH0,
                op::RETURN,
            ][..],
            &[op::INVALID][..],
        ] {
            let (compiled_stop, compiled, stop, interpreted) = run_both(table_host(), code);
            assert_eq!(compiled_stop, Some(stop));
            assert_eq!(compiled.gas().spent(), interpreted.gas().spent());
            assert_eq!(compiled.output(), interpreted.output());
        }
    }

    #[test]
    fn host_table_overridden_number_is_compiled() {
        // The first `NUMBER` has a dead output, but its host instruction still charges gas.
        let (compiled_stop, compiled, stop, interpreted) = run_both(
            table_host(),
            &[
                op::NUMBER,
                op::POP,
                op::NUMBER,
                op::PUSH0,
                op::MSTORE,
                op::PUSH1,
                32,
                op::PUSH0,
                op::RETURN,
            ],
        );
        assert_eq!(compiled_stop, Some(stop));
        assert_eq!(compiled.gas().spent(), interpreted.gas().spent());
        assert_eq!(interpreted.output()[24..], 0x1234_u64.to_be_bytes());
        assert_eq!(compiled.output(), interpreted.output());
    }

    #[test]
    fn host_table_with_removed_opcode_stops_at_end_of_code() {
        // The code ends without a terminator, so both runners stop on the implicit `STOP`.
        let (compiled_stop, compiled, stop, interpreted) =
            run_both(table_host(), &[op::PUSH0, op::PUSH0, op::POP]);
        assert_eq!(stop, InstrStop::Stop);
        assert_eq!(compiled_stop, Some(stop));
        assert_eq!(compiled.gas().spent(), interpreted.gas().spent());
    }

    #[test]
    fn host_table_removed_opcode_halts_as_in_interpreter() {
        let (compiled_stop, compiled, stop, interpreted) =
            run_both(table_host(), &[op::PUSH0, op::BLOBBASEFEE, op::STOP]);
        assert_eq!(stop, InstrStop::NotActivated);
        assert_eq!(compiled_stop, Some(stop));
        assert_eq!(compiled.gas().spent(), interpreted.gas().spent());
    }

    #[test]
    fn host_instruction_that_breaks_compiled_code_assumptions_fails() {
        for (code, error) in [
            (
                // The interpreter skips the `POP` after the override, which compiled code cannot
                // do.
                &[op::PUSH0, op::TLOAD, op::POP, op::STOP][..],
                "host instruction TLOAD (0x5c) at pc 1 moved the program counter, which compiled \
                 code cannot follow",
            ),
            (
                &[op::PUSH0, op::BLOCKHASH, op::STOP][..],
                "host instruction BLOCKHASH (0x40) at pc 1 left 2 stack items, but compiled code \
                 expects 1 from the opcode's fixed inputs and outputs",
            ),
            (
                &[op::PUSH0, op::PUSH0, op::MSTORE, op::SELFBALANCE, op::STOP][..],
                "host instruction SELFBALANCE (0x47) at pc 3 shrank memory from 32 to 0 bytes, \
                 but compiled code expects memory never to shrink",
            ),
        ] {
            let result = run_compiled_message(table_host(), code);
            let Err(ExecutionError::Fatal(fatal)) = result else {
                panic!("expected a fatal error, got {:?} for {code:?}", result.map(|r| r.stop));
            };
            assert_eq!(fatal.to_string(), error);
        }
    }

    #[test]
    fn host_table_mismatch_and_added_opcodes_use_the_interpreter() {
        // A backend built for the base table must not run frames with this host's table.
        let (compiled_stop, _, stop, interpreted) =
            run_both(HostConfig::for_types::<TableTypes>(), &[op::PUSH0, op::STOP]);
        assert_eq!(compiled_stop, None);
        assert_eq!(stop, InstrStop::Stop);
        assert_eq!(interpreted.gas().spent(), 2);
        // A jump target inside the immediate of an unsupported host opcode stays reachable.
        let (compiled_stop, _, stop, _) =
            run_both(table_host(), &[op::PUSH1, 4, op::JUMP, op::DUPN, op::JUMPDEST, op::STOP]);
        assert_eq!(compiled_stop, Some(stop));
        // An unreachable added opcode, such as metadata after `STOP`, does not block compilation.
        let (compiled_stop, compiled, stop, interpreted) =
            run_both(table_host(), &[op::PUSH0, op::STOP, ADDED_OPCODE, 0xa2, 0x64]);
        assert_eq!(compiled_stop, Some(stop));
        assert_eq!(compiled.gas().spent(), interpreted.gas().spent());
        // A reachable added opcode stays on the interpreter, which runs it.
        let (compiled_stop, _, stop, interpreted) = run_both(
            table_host(),
            &[ADDED_OPCODE, op::PUSH0, op::MSTORE, op::PUSH1, 32, op::PUSH0, op::RETURN],
        );
        assert_eq!(compiled_stop, None);
        assert_eq!(stop, InstrStop::Return);
        assert_eq!(interpreted.output()[24..], 0xdead_u64.to_be_bytes());
    }

    #[test]
    fn host_table_overridden_memory_opcode_uses_the_interpreter() {
        // The overridden opcode has no stack inputs in analysis: compiling it must fail the job,
        // not the process, and the frame runs on the interpreter.
        let (compiled_stop, _, stop, _) = run_both(table_host(), &[op::MCOPY, op::STOP]);
        assert_eq!(compiled_stop, None);
        assert_eq!(stop, InstrStop::Stop);
    }
}
