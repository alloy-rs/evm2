use crate::fixture::{CompiledAccount, Suites};
use alloy_primitives::{B256, map::B256Map};
use criterion::{BatchSize, BenchmarkGroup, black_box, measurement::WallTime};
use evm2::{
    BaseEvmTypes, Evm, InterpreterRunner, Precompiles, SpecId,
    env::BlockEnv,
    ethereum::{RecoveredTxEnvelope, ethereum_tx_registry},
    evm::InMemoryDB,
    interpreter::{InstrStop, Interpreter},
    tier::TierConfig,
};
use evm2_cli::evm_bench::{BenchCase, JitBench};
use evm2_jit_context::{EvmCompilerFn, can_run_compiled};
use evm2_jit_llvm::EvmLlvmBackend;
use evm2_jit_runtime::{
    EvmCompiler, OptimizationLevel,
    evm2_evm::JitInterpreterRunner,
    runtime::{JitBackend, RuntimeCacheKey, RuntimeConfig},
};
use std::{borrow::Cow, collections::HashMap, sync::Arc};

type BenchEvm = Evm<'static, BaseEvmTypes>;
type LlvmCompiler = EvmCompiler<EvmLlvmBackend>;

#[derive(Debug)]
pub(crate) struct Compiler {
    compiler: LlvmCompiler,
    /// Functions compiled so far, shared by fixtures that contain the same contract.
    functions: HashMap<(B256, SpecId), EvmCompilerFn>,
}

impl Compiler {
    pub(crate) fn new() -> Self {
        Self {
            compiler: EvmCompiler::new_llvm(false).expect("LLVM JIT compiler must initialize"),
            functions: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedBench {
    name: Cow<'static, str>,
    jit: JitBench,
    spec: SpecId,
    block: BlockEnv,
    db: InMemoryDB,
    tx: RecoveredTxEnvelope,
    entry_bytecode: Option<alloy_primitives::Bytes>,
    functions: Arc<B256Map<EvmCompilerFn>>,
    accounts: Arc<Vec<CompiledAccount>>,
}

impl PreparedBench {
    pub(crate) fn load(
        bench: &BenchCase,
        suites: &Suites,
        compiler: &mut Compiler,
    ) -> Option<Self> {
        if bench.jit == JitBench::Skip {
            return None;
        }

        let spec = bench.transaction_spec().expect("transaction benchmark must have a spec");
        let suite = suites.get(bench.fixture_path);
        let case = suite.case(&bench.name, spec);
        let accounts = case.compiled_accounts();
        if accounts.is_empty() {
            return None;
        }

        let mut functions = B256Map::default();
        for account in &accounts {
            let func = *compiler.functions.entry((account.code_hash, spec)).or_insert_with(|| {
                let name = format!("contract_{:x}_{spec:?}", account.code_hash);
                let func = unsafe {
                    compiler.compiler.jit(&name, account.bytecode.as_ref(), spec).unwrap_or_else(
                        |err| panic!("{} benchmark JIT compilation failed: {err:?}", bench.name),
                    )
                };
                compiler.compiler.clear_ir().expect("benchmark JIT compiler IR must clear");
                func
            });
            functions.insert(account.code_hash, func);
        }

        Some(Self {
            name: bench.name.clone(),
            jit: bench.jit,
            spec,
            block: case.block(),
            db: case.state(),
            tx: case.tx(),
            entry_bytecode: case.entry_bytecode(),
            functions: Arc::new(functions),
            accounts: Arc::new(accounts),
        })
    }

    pub(crate) fn sanity_check(&self) {
        let interpreter = self.run_interpreter().unwrap_or_else(|err| {
            panic!("{} interpreter benchmark transaction must execute: {err:?}", self.name)
        });
        let jit = self.run_jit().unwrap_or_else(|err| {
            panic!("{} JIT benchmark transaction must execute: {err:?}", self.name)
        });
        assert!(
            interpreter.is_success(),
            "{} benchmark transaction must succeed: {:?}",
            self.name,
            interpreter.stop
        );
        assert_eq!(interpreter, jit, "{} interpreter and JIT results differ", self.name);
    }

    pub(crate) fn bench(&self, group: &mut BenchmarkGroup<'_, WallTime>) {
        if let Some(bytecode) = &self.entry_bytecode {
            group.bench_function(format!("{}/jit/translate", self.name), |b| {
                b.iter_batched_ref(
                    || new_compiler(OptimizationLevel::Default),
                    |compiler| {
                        compiler
                            .translate(self.name.as_ref(), bytecode.as_ref(), self.spec)
                            .unwrap();
                    },
                    BatchSize::PerIteration,
                )
            });

            if self.jit == JitBench::Full {
                group.bench_function(format!("{}/jit/compile", self.name), |b| {
                    b.iter_batched_ref(
                        || {
                            let mut compiler = new_compiler(OptimizationLevel::default());
                            let id = compiler
                                .translate(self.name.as_ref(), bytecode.as_ref(), self.spec)
                                .expect("benchmark translation must succeed");
                            (compiler, id)
                        },
                        |(compiler, id)| unsafe {
                            compiler
                                .jit_function(*id)
                                .expect("benchmark JIT compilation must succeed");
                        },
                        BatchSize::PerIteration,
                    )
                });
            }
        }

        if self.jit == JitBench::Full {
            // The runner reads the compiled code from the bytecode of each account after the
            // first frame, and finds it in the backend before that.
            let backend =
                JitBackend::new(RuntimeConfig { tier: TierConfig::eager(), ..Default::default() })
                    .expect("benchmark JIT backend must start");
            for account in self.accounts.iter() {
                let key = RuntimeCacheKey { code_hash: account.code_hash, spec_id: self.spec };
                backend
                    .compile_jit_sync(key, account.bytecode.clone())
                    .expect("benchmark JIT compilation must complete");
            }
            group.bench_function(format!("{}/jit/runner", self.name), |b| {
                b.iter_batched(
                    || {
                        let mut evm = new_evm(self.spec, self.block, self.db.clone());
                        evm.set_tier_config(TierConfig::eager());
                        evm.set_interpreter_runner(JitInterpreterRunner::new(backend.clone()));
                        Runner { evm, tx: self.tx.clone() }
                    },
                    |mut runner| {
                        black_box(runner.run().unwrap_or_else(|err| {
                            panic!(
                                "{} runner benchmark transaction must execute: {err:?}",
                                self.name
                            )
                        }))
                    },
                    BatchSize::SmallInput,
                );
            });
        }

        group.bench_function(format!("{}/jit/run", self.name), |b| {
            b.iter_batched(
                || Runner::new(self),
                |mut runner| {
                    black_box(runner.run().unwrap_or_else(|err| {
                        panic!("{} JIT benchmark transaction must execute: {err:?}", self.name)
                    }))
                },
                BatchSize::SmallInput,
            );
        });
    }

    fn run_interpreter(&self) -> evm2::registry::HandlerResult<evm2::TxResult> {
        let mut evm = new_evm(self.spec, self.block, self.db.clone());
        evm.transact(&self.tx).map(evm2::ExecutedTx::commit)
    }

    fn run_jit(&self) -> evm2::registry::HandlerResult<evm2::TxResult> {
        let mut runner = Runner::new(self);
        runner.run()
    }
}

struct Runner {
    evm: BenchEvm,
    tx: RecoveredTxEnvelope,
}

impl Runner {
    fn new(prepared: &PreparedBench) -> Self {
        let mut evm = new_evm(prepared.spec, prepared.block, prepared.db.clone());
        evm.set_interpreter_runner(FixedJitRunner { functions: Arc::clone(&prepared.functions) });
        Self { evm, tx: prepared.tx.clone() }
    }

    fn run(&mut self) -> evm2::registry::HandlerResult<evm2::TxResult> {
        self.evm.transact(&self.tx).map(evm2::ExecutedTx::commit)
    }
}

#[derive(Clone, Debug)]
struct FixedJitRunner {
    functions: Arc<B256Map<EvmCompilerFn>>,
}

impl InterpreterRunner<BaseEvmTypes> for FixedJitRunner {
    fn run<'frame, 'host>(
        &self,
        interpreter: &mut Interpreter<'frame, 'host, BaseEvmTypes>,
        host: &mut Evm<'host, BaseEvmTypes>,
    ) -> Option<InstrStop> {
        if !can_run_compiled(interpreter) {
            return None;
        }
        let func = *self.functions.get(&interpreter.original_bytecode_hash())?;
        interpreter.prepare_run(host);
        Some(unsafe { func.call_with_interpreter(interpreter) })
    }
}

fn new_evm(spec: SpecId, block: BlockEnv, db: InMemoryDB) -> BenchEvm {
    BenchEvm::new(spec, block, ethereum_tx_registry(spec), db, Precompiles::base(spec))
}

fn new_compiler(opt_level: OptimizationLevel) -> LlvmCompiler {
    let mut compiler = EvmCompiler::new_llvm(false).expect("LLVM JIT compiler must initialize");
    compiler.set_opt_level(opt_level);
    compiler
}
