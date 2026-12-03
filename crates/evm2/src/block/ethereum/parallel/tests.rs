use super::*;
use crate::{
    Precompiles, SpecId,
    block::{
        BlockExecutionOutput, StateUpdate,
        ethereum::{EthBlockExecutionCtx, EthBlockRules, EthReceiptBuilder},
    },
    env::BlockEnvExt,
    ethereum::ethereum_tx_registry,
    evm::{BEACON_ROOTS_ADDRESS, EmptyDB, HISTORY_STORAGE_ADDRESS, InMemoryDB},
};
use alloc::{sync::Arc, vec};
use alloy_consensus::{
    EthereumTxEnvelope, ReceiptEnvelope, SignableTransaction, TxEip4844, TxLegacy,
    constants::ETH_TO_WEI,
};
use alloy_eips::{eip2935::HISTORY_STORAGE_CODE, eip4788::BEACON_ROOTS_CODE};
use alloy_primitives::{Bytes, Signature, TxKind, U256};

type Tx = Recovered<EthereumTxEnvelope<TxEip4844>>;
type Updates = Arc<Mutex<Vec<StateUpdate>>>;

const SPEC: SpecId = SpecId::PRAGUE;
const ACCOUNTS: u8 = 24;
const BENEFICIARY: Address = Address::repeat_byte(0xbe);
/// Increments slot 0.
const COUNTER: Address = Address::repeat_byte(0xc0);
const COUNTER_CODE: [u8; 10] = [0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00];
/// Sets the caller's slot to 1.
const WRITER: Address = Address::repeat_byte(0xc1);
const WRITER_CODE: [u8; 5] = [0x60, 0x01, 0x33, 0x55, 0x00];
/// Stores the beneficiary balance in slot 0.
const COINBASE_READER: Address = Address::repeat_byte(0xc2);
const COINBASE_READER_CODE: [u8; 6] = [0x41, 0x31, 0x60, 0x00, 0x55, 0x00];
/// Stores the balance of the first user in slot 0.
const BALANCE_READER: Address = Address::repeat_byte(0xc3);
/// Accepts value and does nothing.
const SINK: Address = Address::repeat_byte(0xc4);
/// Sends 100 wei to its caller, which fails once its balance runs out.
const SPENDER: Address = Address::repeat_byte(0xc5);
const SPENDER_CODE: [u8; 16] =
    [0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0x64, 0x33, 0x5a, 0xf1, 0x50, 0x00, 0x00];

/// The pre-block state as a shared database for the workers.
struct Snapshot(Cache);

impl DynDatabaseRef for Snapshot {
    fn get_account(&self, address: &Address) -> DbResult<Option<AccountInfo>> {
        Ok(self.0.accounts.get(address).cloned().flatten())
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> DbResult<Bytecode> {
        Ok(self.0.contracts.get(code_hash).cloned().unwrap_or_default())
    }

    fn get_storage(&self, address: &Address, key: &Word) -> DbResult<Word> {
        Ok(self
            .0
            .storage
            .get(address)
            .and_then(|storage| storage.slots.get(key))
            .copied()
            .unwrap_or_default())
    }

    fn get_block_hash(&self, number: &Word) -> DbResult<B256> {
        DynDatabase::get_block_hash(&mut EmptyDB::default(), number)
    }
}

fn user(index: u8) -> Address {
    Address::with_last_byte(index + 1)
}

fn database(beneficiary: Option<AccountInfo>) -> InMemoryDB {
    let mut database = InMemoryDB::default();
    for index in 0..ACCOUNTS {
        let info = AccountInfo { balance: U256::from(ETH_TO_WEI), ..AccountInfo::default() };
        database.insert_account_info(&user(index), info);
    }
    for (address, code) in [
        (HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE.clone()),
        (BEACON_ROOTS_ADDRESS, BEACON_ROOTS_CODE.clone()),
        (COUNTER, Bytes::from_static(&COUNTER_CODE)),
        (WRITER, Bytes::from_static(&WRITER_CODE)),
        (COINBASE_READER, Bytes::from_static(&COINBASE_READER_CODE)),
        (BALANCE_READER, balance_reader_code()),
        (SINK, Bytes::from_static(&[0x00])),
        (SPENDER, Bytes::from_static(&SPENDER_CODE)),
    ] {
        let code = Bytecode::new_legacy(code);
        let balance = if address == SPENDER { U256::from(1000) } else { U256::ZERO };
        database.insert_account_info(
            &address,
            AccountInfo { balance, ..AccountInfo::default() }.with_code(code),
        );
    }
    if let Some(info) = beneficiary {
        database.insert_account_info(&BENEFICIARY, info);
    }
    database
}

fn balance_reader_code() -> Bytes {
    let mut code = vec![0x73];
    code.extend_from_slice(user(0).as_slice());
    code.extend_from_slice(&[0x31, 0x60, 0x00, 0x55, 0x00]);
    code.into()
}

fn block() -> BlockEnvExt {
    BlockEnvExt {
        number: U256::ONE,
        timestamp: U256::from(12),
        beneficiary: BENEFICIARY,
        gas_limit: U256::from(1_000_000_000_u64),
        ..BlockEnvExt::default()
    }
}

fn evm<'x>(database: impl DynDatabase + 'x) -> Evm<'x, crate::BaseEvmTypes> {
    Evm::new(SPEC, block(), ethereum_tx_registry(SPEC), database, Precompiles::base(SPEC))
}

fn executor(database: InMemoryDB, updates: &Updates) -> EthBlockExecutor<'static> {
    let ctx = EthBlockExecutionCtx {
        parent_hash: B256::repeat_byte(0x11),
        parent_beacon_block_root: Some(B256::repeat_byte(0x22)),
        ..EthBlockExecutionCtx::default()
    };
    let mut executor =
        EthBlockExecutor::new(evm(database), ctx, EthBlockRules::default(), EthReceiptBuilder);
    let updates = updates.clone();
    executor.set_state_hook(move |update| updates.lock().unwrap().push(update));
    executor.apply_pre_execution_changes().unwrap();
    executor
}

fn tx(from: Address, nonce: u64, to: TxKind, value: u64, gas_price: u128, input: Vec<u8>) -> Tx {
    let tx = TxLegacy {
        nonce,
        gas_price,
        gas_limit: 300_000,
        to,
        value: U256::from(value),
        input: input.into(),
        ..TxLegacy::default()
    };
    let signature = Signature::new(U256::ONE, U256::ONE, false);
    Recovered::new_unchecked(EthereumTxEnvelope::Legacy(tx.into_signed(signature)), from)
}

/// Sorts each update's accounts and slots: stream order within one transaction is unspecified.
fn normalize(updates: &Updates) -> Vec<StateUpdate> {
    let mut updates = updates.lock().unwrap().clone();
    for update in &mut updates {
        update.accounts.sort_by_key(|account| account.address);
        for account in &mut update.accounts {
            account.storage.sort_by_key(|(key, _)| *key);
        }
    }
    updates
}

struct Run {
    output: BlockExecutionOutput<ReceiptEnvelope>,
    updates: Vec<StateUpdate>,
    stats: ParallelExecutionStats,
}

fn sequential(database: InMemoryDB, txs: &[Tx]) -> Run {
    let updates = Updates::default();
    let mut executor = executor(database, &updates);
    for tx in txs {
        executor.execute_transaction(tx).unwrap();
    }
    let output = executor.finish().unwrap();
    let stats = ParallelExecutionStats { transactions: txs.len(), ..Default::default() };
    Run { output, updates: normalize(&updates), stats }
}

fn parallel(database: InMemoryDB, txs: &[Tx], threads: usize) -> Run {
    let snapshot = Snapshot(database.cache.clone());
    let updates = Updates::default();
    let mut executor = executor(database, &updates);
    let stats = executor
        .execute_transactions_parallel(
            txs,
            &snapshot,
            |database| evm(database),
            NonZeroUsize::new(threads).unwrap(),
            |_, _| {},
        )
        .unwrap();
    let output = executor.finish().unwrap();
    Run { output, updates: normalize(&updates), stats }
}

fn assert_matches_sequential(
    database: InMemoryDB,
    txs: &[Tx],
    threads: usize,
) -> ParallelExecutionStats {
    let expected = sequential(database.clone(), txs);
    let actual = parallel(database, txs, threads);
    assert_eq!(actual.output, expected.output, "block output differs");
    assert_eq!(actual.updates, expected.updates, "streamed state updates differ");
    assert_eq!(actual.stats.transactions, txs.len());
    assert_eq!(actual.stats.speculative + actual.stats.reexecuted, txs.len());
    actual.stats
}

/// Deterministic xorshift generator.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A random block over a small set of accounts: transfers, a hot counter slot, per-caller slots,
/// beneficiary reads and transfers, contract creations, calls into contracts created earlier in
/// the block, and contracts that self-destruct in their creating transaction.
fn random_block(seed: u64, len: usize) -> Vec<Tx> {
    let mut rng = Rng::new(seed);
    let mut nonces = [0u64; ACCOUNTS as usize];
    let mut created = Vec::new();
    let mut counter_init = vec![0x69];
    counter_init.extend_from_slice(&COUNTER_CODE);
    counter_init.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x0a, 0x60, 0x16, 0xf3]);
    (0..len)
        .map(|_| {
            let sender = rng.below(ACCOUNTS as u64) as u8;
            let from = user(sender);
            let nonce = nonces[sender as usize];
            nonces[sender as usize] += 1;
            let gas_price = [0, 1, 2, 7][rng.below(4) as usize];
            let to_user = user(rng.below(ACCOUNTS as u64) as u8);
            match rng.below(11) {
                0 | 1 => {
                    tx(from, nonce, TxKind::Call(to_user), 1 + rng.below(1000), gas_price, vec![])
                }
                2 => tx(from, nonce, TxKind::Call(COUNTER), 0, gas_price, vec![]),
                3 => tx(from, nonce, TxKind::Call(WRITER), 0, gas_price, vec![]),
                4 => tx(from, nonce, TxKind::Call(COINBASE_READER), 0, gas_price, vec![]),
                5 => {
                    created.push(from.create(nonce));
                    tx(from, nonce, TxKind::Create, 0, gas_price, counter_init.clone())
                }
                6 if !created.is_empty() => {
                    let target = created[rng.below(created.len() as u64) as usize];
                    tx(from, nonce, TxKind::Call(target), 0, gas_price, vec![])
                }
                7 => {
                    let mut init = vec![0x73];
                    init.extend_from_slice(to_user.as_slice());
                    init.push(0xff);
                    tx(from, nonce, TxKind::Create, 5, gas_price, init)
                }
                9 => tx(from, nonce, TxKind::Call(BALANCE_READER), 0, gas_price, vec![]),
                10 => tx(from, nonce, TxKind::Call(SPENDER), rng.below(2), gas_price, vec![]),
                _ => tx(from, nonce, TxKind::Call(BENEFICIARY), 1, gas_price, vec![]),
            }
        })
        .collect()
}

#[test]
fn independent_transactions_commit_speculatively() {
    // Every transaction pays the beneficiary, but deferring the reward keeps them independent.
    let txs: Vec<_> = (0..ACCOUNTS / 2)
        .map(|index| tx(user(index), 0, TxKind::Call(user(index + ACCOUNTS / 2)), 1, 3, vec![]))
        .collect();
    let stats = assert_matches_sequential(database(None), &txs, 4);
    assert_eq!(stats.speculative, txs.len());
}

#[test]
fn dependent_transactions_match_sequential() {
    // A nonce chain, a balance chain and a hot slot.
    let (a, b, c) = (user(0), user(1), user(2));
    let txs = vec![
        tx(a, 0, TxKind::Call(b), ETH_TO_WEI as u64 / 2, 1, vec![]),
        tx(b, 0, TxKind::Call(c), ETH_TO_WEI as u64, 1, vec![]),
        tx(a, 1, TxKind::Call(COUNTER), 0, 1, vec![]),
        tx(c, 0, TxKind::Call(COUNTER), 0, 1, vec![]),
        tx(a, 2, TxKind::Call(COUNTER), 0, 1, vec![]),
        tx(b, 1, TxKind::Call(COINBASE_READER), 0, 1, vec![]),
    ];
    for threads in [2, 4, 8] {
        assert_matches_sequential(database(None), &txs, threads);
    }
}

#[test]
fn zero_fee_transactions_keep_empty_beneficiary_rules() {
    // Touching an existing empty beneficiary with a zero reward deletes it under EIP-161.
    let txs: Vec<_> = (0..8)
        .map(|index| tx(user(index), 0, TxKind::Call(user(index + 8)), 1, 0, vec![]))
        .collect();
    assert_matches_sequential(database(Some(AccountInfo::default())), &txs, 4);
    assert_matches_sequential(database(None), &txs, 4);
}

#[test]
fn random_blocks_match_sequential() {
    let (mut speculative, mut reexecuted) = (0, 0);
    for seed in 0..60 {
        let txs = random_block(seed, 96);
        for threads in [2, 5, 8] {
            let stats = assert_matches_sequential(database(None), &txs, threads);
            speculative += stats.speculative;
            reexecuted += stats.reexecuted;
        }
        let beneficiary = AccountInfo { balance: U256::from(1), ..AccountInfo::default() };
        assert_matches_sequential(database(Some(beneficiary)), &txs, 4);
    }
    // Both paths run: transactions commit speculatively, and conflicting ones execute again.
    assert!(
        speculative > 0 && reexecuted > 0,
        "{speculative} speculative, {reexecuted} re-executed"
    );
}

#[test]
fn credits_to_one_account_commit_without_conflicts() {
    // Every transaction sends value to the same account or contract, which none of them reads.
    for to in [user(0), SINK] {
        let txs: Vec<_> = (1..ACCOUNTS)
            .map(|index| tx(user(index), 0, TxKind::Call(to), 1 + u64::from(index), 1, vec![]))
            .collect();
        for threads in [2, 4, 8] {
            let stats = assert_matches_sequential(database(None), &txs, threads);
            assert_eq!(stats.reexecuted, 0, "to {to}, {threads} threads");
        }
    }
}

#[test]
fn balance_reads_of_credited_accounts_match_sequential() {
    // Credits to user 0 mixed with reads of its balance, transfers it sends, which check its
    // balance, and value sent from a contract that runs out of balance.
    let mut reexecuted = 0;
    for seed in 0..30_u64 {
        let mut rng = Rng::new(seed);
        let mut nonces = [0u64; ACCOUNTS as usize];
        let txs: Vec<_> = (0..96)
            .map(|_| {
                let sender = rng.below(u64::from(ACCOUNTS)) as u8;
                let nonce = nonces[sender as usize];
                nonces[sender as usize] += 1;
                let from = user(sender);
                let value = 1 + rng.below(1_000_000);
                match rng.below(7) {
                    0 | 1 => tx(from, nonce, TxKind::Call(user(0)), value, 1, vec![]),
                    2 => tx(from, nonce, TxKind::Call(BALANCE_READER), 0, 1, vec![]),
                    3 => tx(from, nonce, TxKind::Call(SINK), value, 1, vec![]),
                    4 => tx(from, nonce, TxKind::Call(SPENDER), 0, 1, vec![]),
                    _ => tx(from, nonce, TxKind::Call(user(1 + sender % 3)), value, 1, vec![]),
                }
            })
            .collect();
        for threads in [2, 5, 8] {
            reexecuted += assert_matches_sequential(database(None), &txs, threads).reexecuted;
        }
    }
    // Readers of the balance conflict with the credits before them.
    assert!(reexecuted > 0);
}

#[test]
fn invalid_transaction_fails_like_sequential() {
    // A nonce gap in the middle of the block, after transactions that commit.
    let mut txs: Vec<_> = (0..8)
        .map(|index| tx(user(index), 0, TxKind::Call(user(index + 8)), 1, 1, vec![]))
        .collect();
    txs[5] = tx(user(5), 3, TxKind::Call(user(13)), 1, 1, vec![]);
    let mut sequential = executor(database(None), &Updates::default());
    let expected = txs.iter().try_for_each(|tx| sequential.execute_transaction(tx).map(|_| ()));
    let snapshot = Snapshot(database(None).cache);
    let mut parallel = executor(database(None), &Updates::default());
    let actual = parallel.execute_transactions_parallel(
        &txs,
        &snapshot,
        |database| evm(database),
        NonZeroUsize::new(4).unwrap(),
        |_, _| {},
    );
    assert_eq!(actual.unwrap_err().to_string(), expected.unwrap_err().to_string());
    assert_eq!(parallel.receipts.len(), sequential.receipts.len());
}

#[test]
fn committer_panic_stops_the_workers() {
    // Workers wait for the committer once they are done: a panic in the state hook must unwind
    // instead of hanging the block.
    let txs = random_block(3, 16);
    let snapshot = Snapshot(database(None).cache);
    let mut executor = executor(database(None), &Updates::default());
    executor.set_state_hook(|_| panic!("state hook"));
    let result = catch_unwind(AssertUnwindSafe(|| {
        executor.execute_transactions_parallel(
            &txs,
            &snapshot,
            |database| evm(database),
            NonZeroUsize::new(4).unwrap(),
            |_, _| {},
        )
    }));
    assert!(result.is_err());
}

#[test]
fn single_thread_executes_sequentially() {
    let txs = random_block(7, 16);
    let stats = assert_matches_sequential(database(None), &txs, 1);
    assert_eq!(stats.reexecuted, txs.len());
}
