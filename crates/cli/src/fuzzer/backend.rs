use crate::fuzzer::{
    case::{EvmCase, FuzzTxKind},
    normalize::{
        CanonicalAccount, CanonicalState, FuzzOutcomeKind, Outcome, TxReceipt,
        apply_account_changes, canonical_accounts, canonical_log, state_from_revm,
    },
};
use alloy_primitives::map::AddressMap;
use evm2::{
    BaseEvmConfigSelector, BaseEvmTypes, Evm, EvmConfigSelector, Precompiles,
    bytecode::Bytecode,
    ethereum::ethereum_tx_registry,
    evm::{AccountInfo as Evm2AccountInfo, InMemoryDB},
    interpreter::InstrStop,
};
use evm2_cli::reference;
use revm::{
    ExecuteCommitEvm, ExecuteEvm, MainBuilder, MainContext,
    context::{CfgEnv, Context},
    context_interface::either::Either,
    database::{EmptyDB as RevmEmptyDB, InMemoryDB as RevmInMemoryDB, State as RevmState},
};

#[cfg(feature = "jit")]
use evm2::{SpecId, evm::TxResult};
#[cfg(feature = "jit")]
use evm2_jit_runtime::{
    evm2_evm::JitInterpreterRunner,
    runtime::{JitBackend as Runtime, RuntimeConfig},
};

#[derive(Default)]
struct Evm2Backend {
    evm: Option<Evm<'static, BaseEvmTypes>>,
    #[cfg(feature = "jit")]
    runner: Option<JitInterpreterRunner>,
    #[cfg(feature = "jit")]
    results: Vec<TxResult>,
}

impl Evm2Backend {
    fn run(&mut self, case: &EvmCase) -> Outcome {
        let evm = if let Some(evm) = &mut self.evm {
            evm.set_block(case.block.evm2());
            if evm.spec_id() != case.spec {
                evm.set_execution_config(
                    BaseEvmConfigSelector::execution_config(case.spec),
                    case.spec,
                    ethereum_tx_registry(case.spec),
                    Precompiles::base(case.spec),
                );
            }
            evm.set_database(evm2_db(case));
            evm
        } else {
            let evm = self.evm.insert(Evm::new(
                case.spec,
                case.block.evm2(),
                ethereum_tx_registry(case.spec),
                evm2_db(case),
                Precompiles::base(case.spec),
            ));
            #[cfg(feature = "jit")]
            if let Some(runner) = &self.runner {
                evm.set_interpreter_runner(runner.clone());
            }
            evm
        };
        #[cfg(feature = "jit")]
        self.results.clear();
        let mut receipts = Vec::with_capacity(1 + case.extra_txs.len());
        for tx in case.txs() {
            let result = evm.transact(&tx.evm2());
            match result {
                Ok(result) => {
                    let mut state = CanonicalState::default();
                    let Ok(tx_result) = result.commit_with(&mut state);
                    let output = if tx_result.is_success() || tx_result.stop == InstrStop::Revert {
                        Some(tx_result.output.to_vec())
                    } else {
                        None
                    };
                    receipts.push(TxReceipt {
                        kind: if tx_result.is_success() {
                            FuzzOutcomeKind::Success
                        } else {
                            FuzzOutcomeKind::RevertOrHalt
                        },
                        gas_used: Some(tx_result.tx_gas_used()),
                        output,
                        logs: tx_result.logs.iter().map(canonical_log).collect(),
                        state,
                        error: None,
                    });
                    #[cfg(feature = "jit")]
                    self.results.push(tx_result);
                }
                Err(err) => {
                    receipts.push(TxReceipt::error(err.into()));
                    break;
                }
            }
        }
        Outcome::from_receipts(receipts)
    }
}

/// Runs cases on compiled code, with one runtime per spec: a runtime compiles for the gas schedule
/// and opcode table of one spec and leaves frames of any other to the interpreter.
#[cfg(feature = "jit")]
struct JitBackend {
    config: RuntimeConfig,
    runtimes: Vec<(SpecId, Runtime)>,
    spec: SpecId,
    executor: Evm2Backend,
}

#[cfg(feature = "jit")]
impl JitBackend {
    fn new(config: RuntimeConfig) -> Result<Self, String> {
        let spec = SpecId::default();
        let runtime = Self::start(&config, spec)?;
        let executor = Evm2Backend { runner: Some(runtime.runner()), ..Default::default() };
        Ok(Self { config, runtimes: vec![(spec, runtime)], spec, executor })
    }

    fn start(config: &RuntimeConfig, spec: SpecId) -> Result<Runtime, String> {
        Runtime::new::<BaseEvmTypes>(config.clone(), &BaseEvmConfigSelector::execution_config(spec))
            .map_err(|err| format!("cannot start evm2-jit: {err}"))
    }

    fn run(&mut self, case: &EvmCase) -> Result<Outcome, Failure> {
        let index = match self.runtimes.iter().position(|(spec, _)| *spec == case.spec) {
            Some(index) => index,
            None => {
                let runtime =
                    Self::start(&self.config, case.spec).expect("evm2-jit started before");
                self.runtimes.push((case.spec, runtime));
                self.runtimes.len() - 1
            }
        };
        let runtime = &self.runtimes[index].1;
        if self.spec != case.spec {
            self.spec = case.spec;
            self.executor.evm = None;
            self.executor.runner = Some(runtime.runner());
        }
        let before = runtime.stats();
        let outcome = self.executor.run(case);
        let after = runtime.stats();
        if after.interpreter_fallbacks != before.interpreter_fallbacks {
            return Err(Failure::Fallback);
        }
        // Invalid transactions and direct precompiles may never enter the runner.
        if after.compiled_runs == before.compiled_runs {
            return Err(Failure::NoFrame);
        }
        Ok(outcome)
    }
}

#[derive(Debug)]
pub(super) enum Failure {
    #[cfg(feature = "jit")]
    Fallback,
    #[cfg(feature = "jit")]
    NoFrame,
    Mismatch {
        kinds: Mismatch,
        details: String,
    },
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Mismatch: u8 {
        const REVM = 1;
        const JIT = 2;
        const JIT_RESULTS = 4;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(super) enum Backend {
    Evm2,
    Revm,
    #[cfg(feature = "jit")]
    #[value(name = "evm2-jit")]
    Evm2Jit,
}

pub(super) struct Backends {
    interpreter: Evm2Backend,
    revm: Option<RevmBackend>,
    #[cfg(feature = "jit")]
    jit: Option<JitBackend>,
}

impl Backends {
    pub(super) fn new(selected: &[Backend]) -> Result<Self, String> {
        Ok(Self {
            interpreter: Evm2Backend::default(),
            revm: selected.contains(&Backend::Revm).then(RevmBackend::default),
            #[cfg(feature = "jit")]
            jit: selected
                .contains(&Backend::Evm2Jit)
                .then(|| {
                    JitBackend::new(RuntimeConfig {
                        // A collapsed OutOfGas would hide differences between exceptional stops.
                        single_error: false,
                        worker_count: 1,
                        ..RuntimeConfig::eager()
                    })
                })
                .transpose()?,
        })
    }

    pub(super) fn compare(&mut self, case: &EvmCase) -> Result<Outcome, Failure> {
        let reference = self.revm.as_mut().map(|revm| revm.run(case));
        let baseline = self.interpreter.run(case);
        #[cfg(feature = "jit")]
        let compiled = self.jit.as_mut().map(|jit| jit.run(case));
        let mut kinds = Mismatch::empty();
        let mut details = String::new();
        if let Some(got) = reference
            && got != baseline
        {
            kinds.insert(Mismatch::REVM);
            details = format!("\nrevm: {got:#?}");
        }
        #[cfg(feature = "jit")]
        if let (Some(jit), Some(Ok(got))) = (&self.jit, &compiled)
            && (*got != baseline || jit.executor.results != self.interpreter.results)
        {
            kinds.insert(if *got != baseline { Mismatch::JIT } else { Mismatch::JIT_RESULTS });
            details = format!(
                " {:#?}\nevm2-jit: {got:#?} {:#?}{details}",
                self.interpreter.results, jit.executor.results
            );
        }
        if !kinds.is_empty() {
            return Err(Failure::Mismatch {
                kinds,
                details: format!("evm2: {baseline:#?}{details}"),
            });
        }
        #[cfg(feature = "jit")]
        compiled.transpose()?;
        Ok(baseline)
    }
}

type RevmExecutor = revm::MainnetEvm<revm::handler::MainnetContext<RevmState<RevmInMemoryDB>>>;

#[derive(Default)]
struct RevmBackend {
    evm: Option<RevmExecutor>,
    accounts: AddressMap<CanonicalAccount>,
}

impl RevmBackend {
    fn run(&mut self, case: &EvmCase) -> Outcome {
        let mut cfg = CfgEnv::new();
        cfg.set_spec_and_mainnet_gas_params(reference::spec_id(case.spec));
        cfg = cfg.disable_tx_chain_id_check();
        let context = Context::mainnet()
            .with_cfg(cfg)
            .with_block(case.block.revm())
            .with_db(RevmState::builder().with_database(revm_db(case)).build());
        let evm = if let Some(evm) = &mut self.evm {
            evm.ctx = context;
            evm.instruction = revm::handler::instructions::EthInstructions::new_mainnet_with_spec(
                reference::spec_id(case.spec),
            );
            evm
        } else {
            self.evm.insert(context.build_mainnet())
        };

        let mut receipts = Vec::with_capacity(1 + case.extra_txs.len());
        let accounts = &mut self.accounts;
        canonical_accounts(case, accounts);
        for tx in case.txs() {
            let mut tx_env = tx.revm();
            if tx.kind == FuzzTxKind::Eip7702 {
                tx_env.authorization_list =
                    tx.eip7702_authorization_list().into_iter().map(Either::Left).collect();
            }
            match evm.transact(tx_env) {
                Ok(result) => {
                    let kind = if result.result.is_success() {
                        FuzzOutcomeKind::Success
                    } else {
                        FuzzOutcomeKind::RevertOrHalt
                    };
                    let state = result.state;
                    let canonical_state = state_from_revm(&state, accounts);
                    let receipt = TxReceipt {
                        kind,
                        gas_used: Some(result.result.tx_gas_used()),
                        output: result.result.output().map(|output| output.to_vec()),
                        logs: result.result.logs().iter().map(canonical_log).collect(),
                        state: canonical_state,
                        error: None,
                    };
                    evm.commit(state);
                    apply_account_changes(accounts, &receipt.state);
                    receipts.push(receipt);
                }
                Err(err) => {
                    receipts.push(TxReceipt::error(err.into()));
                    break;
                }
            }
        }
        Outcome::from_receipts(receipts)
    }
}

fn evm2_db(case: &EvmCase) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for account in &case.accounts {
        db.insert_account_info(
            &account.address,
            Evm2AccountInfo::default()
                .with_balance(account.balance)
                .with_nonce(account.nonce)
                .with_code(Bytecode::new_legacy(account.code.clone())),
        );
        for (key, value) in &account.storage {
            db.insert_account_storage(&account.address, key, value);
        }
    }
    db
}

fn revm_db(case: &EvmCase) -> RevmInMemoryDB {
    let mut db = RevmInMemoryDB::new(RevmEmptyDB::new());
    for account in &case.accounts {
        let mut info = revm::state::AccountInfo {
            balance: account.balance,
            nonce: account.nonce,
            code: Some(revm::state::Bytecode::new_legacy(account.code.clone())),
            ..Default::default()
        };
        db.insert_contract(&mut info);
        db.insert_account_info(account.address, info);
        for (key, value) in &account.storage {
            if let Err(err) = db.insert_account_storage(account.address, *key, *value) {
                panic!("revm in-memory storage insertion failed: {err:?}");
            }
        }
    }
    db
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzzer::{case::CaseGenerator, rng::Gen};
    use alloy_primitives::U256;
    use evm2::interpreter::op;

    #[cfg(feature = "jit")]
    use crate::fuzzer::minimize::minimize_case;

    #[test]
    fn cleared_storage_keeps_the_slot_key() {
        let mut case: EvmCase =
            serde_json::from_str(include_str!("../../fuzzer/corpus/failures/jit-913.json"))
                .unwrap();
        let target = &mut case.accounts[1];
        let address = target.address;
        target.storage.insert(U256::ZERO, U256::ONE);
        target.code = [op::PUSH0, op::PUSH0, op::SSTORE, op::STOP].into();
        let outcome =
            Backends::new(&[Backend::Evm2, Backend::Revm]).unwrap().compare(&case).unwrap();
        assert_eq!(outcome.receipts[0].state.storage[&(address, U256::ZERO)], U256::ZERO);
    }

    #[test]
    fn reused_backends_match_fresh_executors() {
        let mut generator = CaseGenerator::default();
        let mut evm2 = Evm2Backend::default();
        let mut revm = RevmBackend::default();
        for seed in 0..512 {
            let case = generator.generate(&mut Gen::new(seed), 0);
            let expected = RevmBackend::default().run(case);
            assert_eq!(revm.run(case), expected, "revm seed {seed}");
            assert_eq!(Evm2Backend::default().run(case), expected, "fresh evm2 seed {seed}");
            assert_eq!(evm2.run(case), expected, "reused evm2 seed {seed}");
        }
    }

    #[cfg(feature = "jit")]
    #[test]
    fn fallback_is_not_a_comparison() {
        let case: EvmCase =
            serde_json::from_str(include_str!("../../fuzzer/corpus/failures/jit-913.json"))
                .unwrap();
        let mut backends = Backends::new(&[Backend::Evm2]).unwrap();
        backends.jit = Some(
            // The first frame asks for its compilation and runs on the interpreter.
            JitBackend::new(RuntimeConfig {
                compile_mode: evm2_jit_runtime::runtime::CompileMode::Background,
                ..RuntimeConfig::eager()
            })
            .unwrap(),
        );
        assert!(matches!(backends.compare(&case), Err(Failure::Fallback)));
        let mut invalid = case.clone();
        invalid.tx.nonce = 1;
        assert!(matches!(backends.compare(&invalid), Err(Failure::NoFrame)));
    }

    #[cfg(feature = "jit")]
    #[test]
    fn minimization_preserves_a_compiled_stop_mismatch() {
        let mut case: EvmCase =
            serde_json::from_str(include_str!("../../fuzzer/corpus/failures/jit-913.json"))
                .unwrap();
        case.accounts[1].code = [op::POP; 8].into();
        case.tx.input = vec![1; 32].into();
        let mut backends = Backends::new(&[Backend::Evm2]).unwrap();
        // Force a real disagreement without relying on a compiler bug. Both normalized
        // receipts still describe a halt with the same gas charge.
        backends.jit = Some(
            JitBackend::new(RuntimeConfig { single_error: true, ..RuntimeConfig::eager() })
                .unwrap(),
        );
        assert!(matches!(
            backends.compare(&case),
            Err(Failure::Mismatch { kinds: Mismatch::JIT_RESULTS, .. })
        ));
        // A stop-only difference cannot replace a state difference or a three-way failure.
        for required in [Mismatch::JIT, Mismatch::JIT_RESULTS | Mismatch::REVM] {
            assert_eq!(minimize_case(&mut backends, case.clone(), required), case);
        }
        let minimized = minimize_case(&mut backends, case, Mismatch::JIT_RESULTS);
        assert!(minimized.tx.input.is_empty());
        assert_eq!(minimized.accounts[1].code.as_ref(), &[op::POP, op::STOP]);
        assert!(matches!(
            backends.compare(&minimized),
            Err(Failure::Mismatch { kinds: Mismatch::JIT_RESULTS, .. })
        ));
        assert_eq!(backends.interpreter.results[0].stop, InstrStop::StackUnderflow);
        let jit = backends.jit.unwrap();
        assert_eq!(jit.executor.results[0].stop, InstrStop::OutOfGas);
        assert!(jit.runtimes.iter().all(|(_, runtime)| runtime.stats().interpreter_fallbacks == 0));
    }

    #[cfg(feature = "jit")]
    #[test]
    fn compiled_regressions_match_interpreter() {
        let mut backends = Backends::new(&[Backend::Evm2, Backend::Evm2Jit]).unwrap();
        for (json, stop) in [
            (include_str!("../../fuzzer/corpus/failures/jit-810.json"), InstrStop::Stop),
            (
                include_str!("../../fuzzer/corpus/failures/jit-913.json"),
                InstrStop::InvalidImmediateEncoding,
            ),
        ] {
            let case = serde_json::from_str(json).unwrap();
            backends.compare(&case).unwrap();
            assert_eq!(backends.interpreter.results[0].stop, stop);
        }
    }
}
