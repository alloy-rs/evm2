use crate::fixture::Suites;
use criterion::{BatchSize, BenchmarkGroup, black_box, measurement::WallTime};
use evm2::{
    BaseEvmTypes, Evm, Precompiles, SpecId,
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{RecoveredTxEnvelope, ethereum_tx_registry},
    evm::InMemoryDB,
};
use evm2_cli::evm_bench::BenchCase;
use std::borrow::Cow;

type BenchEvm = Evm<'static, BaseEvmTypes>;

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
        let mut runner = Runner::new(self, false);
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

    /// Benchmarks the transaction. With `cold`, every sample runs on freshly loaded bytecode that
    /// has never been executed.
    pub(crate) fn bench(&self, group: &mut BenchmarkGroup<'_, WallTime>, cold: bool) {
        let name = if cold { format!("{}/cold", self.name) } else { self.name.to_string() };
        group.bench_function(name, |b| {
            b.iter_batched(
                || Runner::new(self, cold),
                |mut runner| {
                    black_box(runner.run().unwrap_or_else(|err| {
                        panic!("{} benchmark transaction must execute: {err:?}", self.name)
                    }))
                },
                // Cold samples set up right before each run, like code just loaded from a
                // database.
                if cold { BatchSize::PerIteration } else { BatchSize::SmallInput },
            );
        });
    }
}

struct Runner {
    evm: BenchEvm,
    tx: RecoveredTxEnvelope,
}

impl Runner {
    fn new(prepared: &PreparedBench, cold: bool) -> Self {
        let mut db = prepared.db.clone();
        if cold {
            for (&hash, code) in &mut db.cache.contracts {
                *code = Bytecode::from_stored(code.original_bytes());
                code.seed_hash(hash);
            }
        }
        Self { evm: new_evm(prepared.spec, prepared.block, db), tx: prepared.tx.clone() }
    }

    fn run(&mut self) -> evm2::registry::HandlerResult<evm2::TxResult> {
        self.evm.transact(&self.tx).map(evm2::ExecutedTx::commit)
    }
}

fn new_evm(spec: SpecId, block: BlockEnv, db: InMemoryDB) -> BenchEvm {
    BenchEvm::new(spec, block, ethereum_tx_registry(spec), db, Precompiles::base(spec))
}
