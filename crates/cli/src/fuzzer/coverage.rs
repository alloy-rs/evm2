use crate::fuzzer::{
    case::{EvmCase, FuzzTxKind, TARGET},
    features::FuzzFeatures,
    normalize::{FuzzError, FuzzOutcomeKind, Outcome},
};
use alloy_primitives::map::HashMap;
use evm2::{
    SpecId,
    bytecode::analyze_legacy,
    interpreter::{op, opcode::OpCode},
};
use std::hash::Hash;

#[derive(Debug, Default)]
pub(crate) struct Coverage {
    cases: u64,
    pub(super) fallbacks: u64,
    pub(super) no_frame: u64,
    opcodes: HashMap<u8, u64>,
    backward: u64,
    forks: HashMap<SpecId, u64>,
    tx_kinds: HashMap<FuzzTxKind, u64>,
    txs_per_case: HashMap<usize, u64>,
    features: HashMap<FuzzFeatures, u64>,
    outcomes: HashMap<FuzzOutcomeKind, u64>,
    receipt_outcomes: HashMap<FuzzOutcomeKind, u64>,
    errors: HashMap<FuzzError, u64>,
}

impl Coverage {
    pub(super) const fn skipped(&self) -> u64 {
        self.fallbacks + self.no_frame
    }

    pub(crate) fn record_case(&mut self, case: &EvmCase) {
        self.cases += 1;
        // Count encoded instructions, including dead code. Skip immediate data.
        if let Some(target) = case.accounts.iter().rfind(|a| a.address == TARGET) {
            let code = &target.code;
            let mut pc = 0;
            let mut destination = None;
            // Jump analysis skips only PUSH data, even on Amsterdam.
            let jumpdests = analyze_legacy(code);
            let count = jumpdests.as_slice().iter().map(|b| u64::from(b.count_ones())).sum::<u64>();
            if count != 0 {
                *self.opcodes.entry(op::JUMPDEST).or_default() += count;
            }
            while let Some(&byte) = code.get(pc) {
                let Some(opcode) = OpCode::new(byte) else {
                    pc += 1;
                    destination = None;
                    continue;
                };
                if !opcode.is_jumpdest() {
                    inc(&mut self.opcodes, byte);
                }
                if matches!(byte, op::JUMP | op::JUMPI)
                    && let Some(dest) = destination
                    && dest < pc
                    && jumpdests.is_valid(dest)
                {
                    self.backward += 1;
                }
                let next = if opcode.is_push() || case.spec == SpecId::AMSTERDAM {
                    pc + 1 + opcode.immediate_size() as usize
                } else {
                    pc + 1
                };
                destination = match byte {
                    op::PUSH1 | op::PUSH2 => code
                        .get(pc + 1..next)
                        .map(|data| data.iter().fold(0usize, |n, &b| n * 256 + b as usize)),
                    _ => None,
                };
                pc = next;
            }
        }
        inc(&mut self.forks, case.spec);
        let tx_count = case.txs().count();
        inc(&mut self.txs_per_case, tx_count);
        for tx in case.txs() {
            inc(&mut self.tx_kinds, tx.kind);
            if tx.is_create() {
                inc(&mut self.features, FuzzFeatures::TX_CREATE);
            }
            if let Some(precompile) = tx.direct_precompile() {
                inc(&mut self.features, FuzzFeatures::PRECOMPILE_DIRECT_TX);
                inc(&mut self.features, precompile.feature());
                inc(&mut self.features, tx.precompile_input_shape(precompile));
                if !precompile.is_enabled(case.spec) {
                    inc(&mut self.features, FuzzFeatures::PRECOMPILE_FUTURE_ADDRESS);
                }
            }
            if !tx.kind.is_enabled(case.spec) {
                inc(&mut self.features, FuzzFeatures::FORK_INVALID_TX);
            }
        }
        for feature in case.features.iter() {
            inc(&mut self.features, feature);
        }
    }

    pub(crate) fn record_outcome(&mut self, outcome: &Outcome) {
        inc(&mut self.outcomes, outcome.kind);
        for receipt in &outcome.receipts {
            inc(&mut self.receipt_outcomes, receipt.kind);
            if let Some(error) = &receipt.error {
                inc(&mut self.errors, error.clone());
            }
        }
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.cases += other.cases;
        self.fallbacks += other.fallbacks;
        self.no_frame += other.no_frame;
        self.backward += other.backward;
        merge_counts(&mut self.opcodes, other.opcodes);
        merge_counts(&mut self.forks, other.forks);
        merge_counts(&mut self.tx_kinds, other.tx_kinds);
        merge_counts(&mut self.txs_per_case, other.txs_per_case);
        merge_counts(&mut self.features, other.features);
        merge_counts(&mut self.outcomes, other.outcomes);
        merge_counts(&mut self.receipt_outcomes, other.receipt_outcomes);
        merge_counts(&mut self.errors, other.errors);
    }

    pub(crate) fn print(&self) {
        if self.cases == 0 {
            return;
        }
        println!("coverage:");
        println!("  cases: {}", self.cases);
        println!("  not compiled: {} fallbacks, {} without a frame", self.fallbacks, self.no_frame);
        println!(
            "  target bytecode: {} distinct opcodes, {} JUMP, {} JUMPI, {} JUMPDEST, {} backward",
            self.opcodes.len(),
            self.opcodes.get(&op::JUMP).unwrap_or(&0),
            self.opcodes.get(&op::JUMPI).unwrap_or(&0),
            self.opcodes.get(&op::JUMPDEST).unwrap_or(&0),
            self.backward
        );
        print_counts("forks", &self.forks, |spec| format!("{spec:?}").to_lowercase());
        print_counts("tx kinds", &self.tx_kinds, ToString::to_string);
        print_counts("txs/case", &self.txs_per_case, ToString::to_string);
        print_counts("features", &self.features, ToString::to_string);
        print_counts("outcomes", &self.outcomes, ToString::to_string);
        print_counts("receipt outcomes", &self.receipt_outcomes, ToString::to_string);
        print_counts("errors", &self.errors, ToString::to_string);
    }
}

fn inc<K: Eq + Hash>(counts: &mut HashMap<K, u64>, key: K) {
    *counts.entry(key).or_default() += 1;
}

fn merge_counts<K: Eq + Hash>(counts: &mut HashMap<K, u64>, other: HashMap<K, u64>) {
    for (key, count) in other {
        *counts.entry(key).or_default() += count;
    }
}

fn print_counts<K>(label: &str, counts: &HashMap<K, u64>, name: impl Fn(&K) -> String) {
    if counts.is_empty() {
        return;
    }
    println!("  {label}:");
    let mut counts = counts.iter().map(|(key, count)| (name(key), count)).collect::<Vec<_>>();
    counts.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    for (key, count) in counts {
        println!("    {key}: {count}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzzer::case::CaseAccount;

    #[test]
    fn coverage_skips_immediates_and_counts_back_edges() {
        let case = EvmCase {
            spec: SpecId::AMSTERDAM,
            accounts: vec![CaseAccount {
                address: TARGET,
                code: [
                    op::JUMPDEST,
                    op::PUSH1,
                    op::JUMP,
                    op::PUSH1,
                    0,
                    op::JUMPI,
                    op::DUPN,
                    op::JUMP,
                    op::PUSH2,
                ]
                .into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut coverage = Coverage::default();
        coverage.record_case(&case);
        assert_eq!(coverage.backward, 1);
        assert_eq!(coverage.opcodes[&op::JUMPI], 1);
        assert!(!coverage.opcodes.contains_key(&op::JUMP));
    }

    #[test]
    fn coverage_uses_effective_code_and_valid_jump_destinations() {
        for spec in [SpecId::OSAKA, SpecId::AMSTERDAM] {
            let mut case = EvmCase { spec, ..Default::default() };
            for code in [
                vec![op::STOP],
                vec![
                    op::PUSH1,
                    op::JUMPDEST,
                    op::PUSH1,
                    1,
                    op::JUMP,
                    op::DUPN,
                    op::JUMPDEST,
                    op::SWAPN,
                    op::JUMPDEST,
                    op::EXCHANGE,
                    op::JUMPDEST,
                ],
            ] {
                case.accounts.push(CaseAccount {
                    address: TARGET,
                    code: code.into(),
                    ..Default::default()
                });
            }
            let mut coverage = Coverage::default();
            coverage.record_case(&case);
            assert_eq!(coverage.backward, 0);
            assert_eq!(coverage.opcodes[&op::JUMPDEST], 3);
            assert!(!coverage.opcodes.contains_key(&op::STOP));
        }
    }
}
