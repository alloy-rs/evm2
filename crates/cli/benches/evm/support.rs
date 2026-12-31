use crate::fixture::Suites;
use criterion::{BatchSize, BenchmarkGroup, black_box, measurement::WallTime};
use evm2::{
    BaseEvmTypes, Evm, ExecutionConfig, Precompiles, SpecId, Version,
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{RecoveredTxEnvelope, ethereum_tx_registry},
    evm::InMemoryDB,
    tier::TierConfig,
};
use evm2_cli::evm_bench::BenchCase;
use std::{borrow::Cow, env};

type BenchEvm = Evm<'static, BaseEvmTypes>;

/// The runs that move the bytecode of a transaction through the tiers before its hot case.
const WARM_UP_RUNS: usize = 16;

#[derive(Clone, Debug)]
pub(crate) struct PreparedBench {
    name: Cow<'static, str>,
    spec: SpecId,
    block: BlockEnv,
    db: InMemoryDB,
    tx: RecoveredTxEnvelope,
}

impl PreparedBench {
    pub(crate) fn load(bench: &BenchCase, suites: &Suites) -> Self {
        let spec = bench.transaction_spec().expect("transaction benchmark must have a spec");
        let suite = suites.get(bench.fixture_path);
        let case = suite.case(&bench.name, spec);
        Self {
            name: bench.name.clone(),
            spec,
            block: case.block(),
            db: case.state(),
            tx: case.tx(),
        }
    }

    pub(crate) fn sanity_check(&self) {
        let mut runner = Runner::new(self);
        let result = runner.run().unwrap_or_else(|err| {
            panic!("{} benchmark transaction must execute: {err:?}", self.name)
        });
        assert!(
            result.is_success(),
            "{} benchmark transaction must succeed: {:?}",
            self.name,
            result.stop
        );
    }

    pub(crate) fn bench(&self, group: &mut BenchmarkGroup<'_, WallTime>) {
        // The iterations share the bytecode of the pre-state, so they count its hotness. Runs
        // before the measurement move it through the tiers, which a measurement that has few
        // iterations would otherwise pay for: the `/cold` case measures the first run.
        for _ in 0..WARM_UP_RUNS {
            black_box(Runner::new(self).run().ok());
        }
        group.bench_function(self.name.as_ref(), |b| {
            b.iter_batched(
                || Runner::new(self),
                |mut runner| {
                    black_box(runner.run().unwrap_or_else(|err| {
                        panic!("{} benchmark transaction must execute: {err:?}", self.name)
                    }))
                },
                BatchSize::SmallInput,
            );
        });
    }

    /// Benchmarks a transaction on bytecode that has never run, which no tier counted: each
    /// iteration replaces the bytecodes of the pre-state with new ones. Jump analysis runs outside
    /// the measurement, as for the other cases.
    pub(crate) fn bench_cold(&self, group: &mut BenchmarkGroup<'_, WallTime>) {
        group.bench_function(format!("{}/cold", self.name), |b| {
            b.iter_batched(
                || {
                    let mut db = self.db.clone();
                    for code in db.cache.contracts.values_mut() {
                        *code = Bytecode::from_stored(code.original_bytes());
                        let _ = code.legacy_jump_table();
                    }
                    Runner { evm: new_evm(self.spec, self.block, db), tx: self.tx.clone() }
                },
                |mut runner| {
                    black_box(runner.run().unwrap_or_else(|err| {
                        panic!("{} benchmark transaction must execute: {err:?}", self.name)
                    }))
                },
                BatchSize::SmallInput,
            );
        });
    }
}

struct Runner {
    evm: BenchEvm,
    tx: RecoveredTxEnvelope,
}

impl Runner {
    fn new(prepared: &PreparedBench) -> Self {
        Self {
            evm: new_evm(prepared.spec, prepared.block, prepared.db.clone()),
            tx: prepared.tx.clone(),
        }
    }

    fn run(&mut self) -> evm2::registry::HandlerResult<evm2::TxResult> {
        self.evm.transact(&self.tx).map(evm2::ExecutedTx::commit)
    }
}

fn new_evm(spec: SpecId, block: BlockEnv, db: InMemoryDB) -> BenchEvm {
    BenchEvm::new_with_execution_config(
        ExecutionConfig::for_spec_and_version(spec, Version::new(spec)).with_tier(tier_config()),
        spec,
        block,
        ethereum_tx_registry(spec),
        db,
        Precompiles::base(spec),
    )
}

/// The tiers of the benchmark EVMs: `EVM2_BENCH_TIER` is `off` for the interpreter alone, `tempo`
/// for that preset, `reth-pb<N>` for the `reth` preset with `superinstructions_per_byte` set to
/// `N`, and the `reth` preset otherwise.
fn tier_config() -> TierConfig {
    match env::var("EVM2_BENCH_TIER").as_deref() {
        Ok("off") => TierConfig { superinstructions: false, compile: false, ..TierConfig::reth() },
        Ok("tempo") => TierConfig::tempo(),
        Ok(tier) => TierConfig {
            superinstructions_per_byte: tier
                .strip_prefix("reth-pb")
                .map_or(TierConfig::reth().superinstructions_per_byte, |n| {
                    n.parse().expect("`reth-pb<N>` takes a number")
                }),
            ..TierConfig::reth()
        },
        Err(_) => TierConfig::reth(),
    }
}
