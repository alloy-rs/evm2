use super::*;
use crate::{
    BaseEvmConfigSelector, BaseEvmTypes, BlockStateAccumulator, Evm, EvmConfigSelector,
    ExecutionConfig, Precompiles, SpecId, TxResult,
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{TxEnvelope, ethereum_tx_registry},
    evm::{AccountInfo, InMemoryDB},
    interpreter::{Word, op},
    storage_key::StorageKey,
    tier::TierConfig,
};
use alloy_consensus::{Transaction, TxEip1559, TxEip2930, TxLegacy, transaction::Recovered};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use rand::{RngExt, SeedableRng, rngs::StdRng};

fn exec_config(spec_id: SpecId, enable_sx: bool) -> ExecutionConfig<BaseEvmTypes> {
    let tier = if enable_sx {
        TierConfig { compile: false, ..TierConfig::eager() }
    } else {
        TierConfig { superinstructions: false, compile: false, ..TierConfig::reth() }
    };
    BaseEvmConfigSelector::execution_config(spec_id).with_tier(tier)
}

fn make_legacy_tx(
    sender: Address,
    nonce: u64,
    to: TxKind,
    value: U256,
    input: Bytes,
    gas_limit: u64,
    gas_price: u128,
) -> Recovered<TxEnvelope> {
    let tx = TxLegacy { chain_id: Some(1), nonce, gas_price, gas_limit, to, value, input };
    Recovered::new_unchecked(TxEnvelope::Legacy(tx), sender)
}

#[allow(clippy::too_many_arguments)]
fn make_eip1559_tx(
    sender: Address,
    nonce: u64,
    to: TxKind,
    value: U256,
    input: Bytes,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    access_list: AccessList,
) -> Recovered<TxEnvelope> {
    let tx = TxEip1559 {
        chain_id: 1,
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to,
        value,
        access_list,
        input,
    };
    Recovered::new_unchecked(TxEnvelope::Eip1559(tx), sender)
}

#[allow(clippy::too_many_arguments)]
fn make_eip2930_tx(
    sender: Address,
    nonce: u64,
    to: TxKind,
    value: U256,
    input: Bytes,
    gas_limit: u64,
    gas_price: u128,
    access_list: AccessList,
) -> Recovered<TxEnvelope> {
    let tx = TxEip2930 { chain_id: 1, nonce, gas_limit, gas_price, to, value, access_list, input };
    Recovered::new_unchecked(TxEnvelope::Eip2930(tx), sender)
}

fn default_block(beneficiary: Address) -> BlockEnv<BaseEvmTypes> {
    BlockEnv::<BaseEvmTypes> {
        number: U256::from(100),
        timestamp: U256::from(1_700_000_000u64),
        gas_limit: U256::from(30_000_000u64),
        basefee: U256::from(10u64),
        beneficiary,
        ..Default::default()
    }
}

/// Plain sequential baseline oracle using standard `Evm::transact().commit_to()`.
fn run_sequential(
    spec_id: SpecId,
    execution_config: ExecutionConfig<BaseEvmTypes>,
    block: BlockEnv<BaseEvmTypes>,
    base_db: &InMemoryDB,
    txs: &[Recovered<TxEnvelope>],
) -> (Vec<TxResult<BaseEvmTypes>>, BlockStateAccumulator) {
    let mut evm = Evm::new_with_execution_config(
        execution_config,
        spec_id,
        block,
        ethereum_tx_registry::<BaseEvmTypes>(spec_id),
        base_db.clone(),
        Precompiles::base(spec_id),
    );
    let mut acc = BlockStateAccumulator::new();
    let mut results = Vec::with_capacity(txs.len());
    for tx in txs {
        let executed = evm.transact(tx).expect("sequential tx failed");
        results.push(executed.commit_to(&mut acc));
    }
    (results, acc)
}

fn assert_bit_exact(
    seq_results: &[TxResult<BaseEvmTypes>],
    seq_acc: &BlockStateAccumulator,
    par: &ParallelBlockOutput<BaseEvmTypes>,
) {
    assert_eq!(par.results.len(), seq_results.len(), "tx result count mismatch");
    for (i, (p, s)) in par.results.iter().zip(seq_results.iter()).enumerate() {
        assert_eq!(p, s, "tx {i} result mismatch");
    }
    assert_eq!(
        par.state.accounts_sorted(),
        seq_acc.accounts_sorted(),
        "account state diff mismatch"
    );
    assert_eq!(
        par.state.storage_wipes_sorted(),
        seq_acc.storage_wipes_sorted(),
        "storage wipes mismatch"
    );
    assert_eq!(par.state.storage_sorted(), seq_acc.storage_sorted(), "storage diff mismatch");
    assert_eq!(par.state.code_sorted(), seq_acc.code_sorted(), "code diff mismatch");
    assert_eq!(&par.state, seq_acc, "full BlockStateAccumulator mismatch");
}

/// Builds a rich multi-selector contract that exercises SLOAD, SSTORE, LOG1, REVERT,
/// COINBASE/BALANCE, and tight arithmetic loops (which activate `sx` superinstructions):
///
/// - Selector `0x11111111` (args: 32-byte slot at offset 4):
///   Reads slot, increments by 1 (+ runs an 8-iter arithmetic loop), stores back,
///   emits LOG1(slot, new_val), returns new_val.
/// - Selector `0x22222222` (args: 32-byte slot at offset 4):
///   Writes `0xbad` to slot, then REVERTs with 32 bytes.
/// - Selector `0x33333333` (args: 32-byte slot at offset 4):
///   Reads `BALANCE(COINBASE)`, adds 1, stores into slot, emits LOG1(slot, val), returns val.
fn rich_counter_bytecode() -> Bytecode {
    let mut code = Vec::new();
    // Load selector: CALLDATALOAD(0) >> 224
    code.extend_from_slice(&[op::PUSH1, 0x00, op::CALLDATALOAD, op::PUSH1, 0xe0, op::SHR]);

    // Check 0x11111111 -> jump to inc_block
    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0x11, 0x11, 0x11, 0x11]);
    code.push(op::EQ);
    let j_inc_patch = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    // Check 0x22222222 -> jump to revert_block
    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0x22, 0x22, 0x22, 0x22]);
    code.push(op::EQ);
    let j_rev_patch = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    // Check 0x33333333 -> jump to coinbase_block
    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0x33, 0x33, 0x33, 0x33]);
    code.push(op::EQ);
    let j_cb_patch = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    // Default: STOP
    code.push(op::STOP);

    // inc_block:
    let inc_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        // slot = calldataload(4)
        op::PUSH1,
        0x04,
        op::CALLDATALOAD,
        op::DUP1,
        op::SLOAD,
        // Small loop (4 iterations) that adds 1 each time -> exercises sx patterns
        op::PUSH1,
        0x04,
    ]);
    let loop_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        // stack: [slot, val, iter]
        op::SWAP1,
        op::PUSH1,
        0x01,
        op::ADD,
        op::SWAP1,
        op::PUSH1,
        0x01,
        op::SWAP1,
        op::SUB,
        op::DUP1,
        op::PUSH2,
        (loop_dest >> 8) as u8,
        loop_dest as u8,
        op::JUMPI,
        op::POP,
        // stack: [slot, new_val]
        op::DUP1,
        op::DUP3,
        op::SSTORE,
        // mstore(0, new_val), log1(0, 32, slot), return(0, 32)
        op::PUSH1,
        0x00,
        op::MSTORE,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::LOG1,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::RETURN,
    ]);

    // revert_block:
    let rev_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        op::PUSH1,
        0x04,
        op::CALLDATALOAD,
        op::PUSH2,
        0x0b,
        0xad,
        op::DUP1,
        op::PUSH1,
        0x00,
        op::MSTORE,
        op::SWAP1,
        op::SSTORE,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::REVERT,
    ]);

    // coinbase_block:
    let cb_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        op::PUSH1,
        0x04,
        op::CALLDATALOAD,
        op::COINBASE,
        op::BALANCE,
        op::PUSH1,
        0x01,
        op::ADD,
        // stack: [slot, val]
        op::DUP1,
        op::DUP3,
        op::SSTORE,
        op::PUSH1,
        0x00,
        op::MSTORE,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::LOG1,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::RETURN,
    ]);

    code[j_inc_patch..j_inc_patch + 2].copy_from_slice(&inc_dest.to_be_bytes());
    code[j_rev_patch..j_rev_patch + 2].copy_from_slice(&rev_dest.to_be_bytes());
    code[j_cb_patch..j_cb_patch + 2].copy_from_slice(&cb_dest.to_be_bytes());

    Bytecode::new_legacy(Bytes::from(code))
}

/// Contract supporting:
/// - `0x11111111`: slot 0 += 1, slot 1 += 2, return slot 0
/// - `0x22222222`: return slot 0
/// - `0xdeadbeef` (32-byte beneficiary address at offset 4): slot 0 = 0x777, SELFDESTRUCT(beneficiary)
fn selfdestruct_bytecode() -> Bytecode {
    let mut code = Vec::new();
    code.extend_from_slice(&[op::PUSH1, 0x00, op::CALLDATALOAD, op::PUSH1, 0xe0, op::SHR]);

    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0x11, 0x11, 0x11, 0x11]);
    code.push(op::EQ);
    let j_write = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0x22, 0x22, 0x22, 0x22]);
    code.push(op::EQ);
    let j_read = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    code.push(op::EQ);
    let j_sd = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    code.push(op::STOP);

    let write_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        op::PUSH1,
        0x00,
        op::SLOAD,
        op::PUSH1,
        0x01,
        op::ADD,
        op::DUP1,
        op::PUSH1,
        0x00,
        op::SSTORE,
        op::PUSH1,
        0x01,
        op::SLOAD,
        op::PUSH1,
        0x02,
        op::ADD,
        op::PUSH1,
        0x01,
        op::SSTORE,
        op::PUSH1,
        0x00,
        op::MSTORE,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::RETURN,
    ]);

    let read_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        op::PUSH1,
        0x00,
        op::SLOAD,
        op::PUSH1,
        0x00,
        op::MSTORE,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::RETURN,
    ]);

    let sd_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        op::PUSH2,
        0x07,
        0x77,
        op::PUSH1,
        0x00,
        op::SSTORE,
        op::PUSH1,
        0x04,
        op::CALLDATALOAD,
        op::SELFDESTRUCT,
    ]);

    code[j_write..j_write + 2].copy_from_slice(&write_dest.to_be_bytes());
    code[j_read..j_read + 2].copy_from_slice(&read_dest.to_be_bytes());
    code[j_sd..j_sd + 2].copy_from_slice(&sd_dest.to_be_bytes());
    Bytecode::new_legacy(Bytes::from(code))
}

/// Router contract that forwards calldata[36..] to target = address(calldataload(4)) using:
/// - `0xaaaaaaaa`: CALL(target), stores return success flag + 100 into slot 0, returns child output
/// - `0xbbbbbbbb`: DELEGATECALL(target), stores return success flag + 200 into slot 99
/// - `0xcccccccc`: STATICCALL(target), copies first returned word into slot 77
fn router_bytecode() -> Bytecode {
    let mut code = Vec::new();
    // Copy calldata[36..] to memory[0..]
    code.extend_from_slice(&[
        op::PUSH1,
        36,
        op::CALLDATASIZE,
        op::SUB, // sub_len
        op::DUP1,
        op::PUSH1,
        36,
        op::PUSH1,
        0x00,
        op::CALLDATACOPY, // stack: [sub_len]
        op::PUSH1,
        0x00,
        op::CALLDATALOAD,
        op::PUSH1,
        0xe0,
        op::SHR, // stack: [sub_len, sel]
    ]);

    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0xaa, 0xaa, 0xaa, 0xaa]);
    code.push(op::EQ);
    let j_call = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0xbb, 0xbb, 0xbb, 0xbb]);
    code.push(op::EQ);
    let j_del = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    code.push(op::DUP1);
    code.push(op::PUSH4);
    code.extend_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    code.push(op::EQ);
    let j_stat = code.len() + 1;
    code.extend_from_slice(&[op::PUSH2, 0x00, 0x00, op::JUMPI]);

    code.push(op::STOP);

    // CALL block: stack = [sub_len, sel]
    let call_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP, // [sub_len]
        op::PUSH1,
        0x20, // retSize
        op::PUSH1,
        0x80,      // retOffset
        op::SWAP2, // [0x20, 0x80, sub_len] -> fix order:
    ]);
    // Rebuild cleanly: pop everything and reload sub_len from calldatasize - 36
    code.truncate(call_dest as usize);
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        op::POP,
        op::PUSH1,
        0x20, // retSize
        op::PUSH1,
        0x80, // retOffset
        op::PUSH1,
        36,
        op::CALLDATASIZE,
        op::SUB, // argsSize
        op::PUSH1,
        0x00, // argsOffset
        op::PUSH1,
        0x00, // value
        op::PUSH1,
        0x04,
        op::CALLDATALOAD, // target
        op::GAS,
        op::CALL,
        // stack: [success]
        op::DUP1,
        op::PUSH1,
        100,
        op::ADD,
        op::PUSH1,
        0x00,
        op::SLOAD,
        op::ADD,
        op::PUSH1,
        0x00,
        op::SSTORE,
        op::PUSH1,
        0x80,
        op::MLOAD,
        op::PUSH1,
        0x00,
        op::MSTORE,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::LOG1, // topic = success
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x00,
        op::RETURN,
    ]);

    // DELEGATECALL block
    let del_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        op::POP,
        op::PUSH1,
        0x20, // retSize
        op::PUSH1,
        0x80, // retOffset
        op::PUSH1,
        36,
        op::CALLDATASIZE,
        op::SUB, // argsSize
        op::PUSH1,
        0x00, // argsOffset
        op::PUSH1,
        0x04,
        op::CALLDATALOAD, // target
        op::GAS,
        op::DELEGATECALL,
        op::PUSH1,
        200,
        op::ADD,
        op::PUSH1,
        99,
        op::SSTORE,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x80,
        op::RETURN,
    ]);

    // STATICCALL block
    let stat_dest = code.len() as u16;
    code.extend_from_slice(&[
        op::JUMPDEST,
        op::POP,
        op::POP,
        op::PUSH1,
        0x20, // retSize
        op::PUSH1,
        0x80, // retOffset
        op::PUSH1,
        36,
        op::CALLDATASIZE,
        op::SUB, // argsSize
        op::PUSH1,
        0x00, // argsOffset
        op::PUSH1,
        0x04,
        op::CALLDATALOAD, // target
        op::GAS,
        op::STATICCALL,
        op::POP,
        op::PUSH1,
        0x80,
        op::MLOAD,
        op::PUSH1,
        77,
        op::SSTORE,
        op::PUSH1,
        0x20,
        op::PUSH1,
        0x80,
        op::RETURN,
    ]);

    code[j_call..j_call + 2].copy_from_slice(&call_dest.to_be_bytes());
    code[j_del..j_del + 2].copy_from_slice(&del_dest.to_be_bytes());
    code[j_stat..j_stat + 2].copy_from_slice(&stat_dest.to_be_bytes());
    Bytecode::new_legacy(Bytes::from(code))
}

fn encode_sel_u256(selector: [u8; 4], arg: U256) -> Bytes {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&arg.to_be_bytes::<32>());
    Bytes::from(out)
}

fn encode_sel_addr(selector: [u8; 4], addr: Address) -> Bytes {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(addr.as_slice());
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&word);
    Bytes::from(out)
}

fn encode_router_call(selector: [u8; 4], target: Address, inner: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(36 + inner.len());
    out.extend_from_slice(&selector);
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(target.as_slice());
    out.extend_from_slice(&word);
    out.extend_from_slice(inner);
    Bytes::from(out)
}

fn addr(id: u64) -> Address {
    let mut bytes = [0u8; 20];
    bytes[12..20].copy_from_slice(&id.to_be_bytes());
    Address::from(bytes)
}

#[test]
fn empty_and_single_tx_blocks() {
    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xfeed);
    let block = default_block(beneficiary);
    let mut db = InMemoryDB::default();
    let sender = addr(1);
    let recipient = addr(2);
    db.insert_account_info(
        &sender,
        AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000u64)),
    );

    let executor = ParallelExecutor::new(ParallelConfig::default().with_threads(4));

    // Empty block
    let empty_out = executor
        .execute_ethereum_block(spec_id, exec_config(spec_id, true), block, &db, &[], None)
        .unwrap();
    assert!(empty_out.results.is_empty());
    assert!(empty_out.state.is_empty());

    // Single tx
    let tx = make_eip1559_tx(
        sender,
        0,
        TxKind::Call(recipient),
        U256::from(12345u64),
        Bytes::new(),
        21_000,
        20,
        5,
        AccessList::default(),
    );
    let (seq_res, seq_acc) =
        run_sequential(spec_id, exec_config(spec_id, true), block, &db, core::slice::from_ref(&tx));
    let par_out = executor
        .execute_ethereum_block(spec_id, exec_config(spec_id, true), block, &db, &[tx], None)
        .unwrap();
    assert_bit_exact(&seq_res, &seq_acc, &par_out);
}

#[test]
fn conflict_rates_and_thread_counts_with_and_without_sx() {
    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xbeef);
    let contract = addr(0xc001);
    let block = default_block(beneficiary);

    let mut base_db = InMemoryDB::default();
    base_db
        .insert_account_info(&beneficiary, AccountInfo::default().with_balance(U256::from(1u64)));
    base_db
        .insert_account_info(&contract, AccountInfo::default().with_code(rich_counter_bytecode()));
    for i in 0..32u64 {
        base_db.insert_account_info(
            &addr(100 + i),
            AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
        );
    }

    // Test 0%, 25%, 75%, 100% conflict rates across 1, 4, 8, 16 threads and sx on/off!
    for &conflict_pct in &[0usize, 25, 75, 100] {
        let mut txs = Vec::with_capacity(32);
        for i in 0..32usize {
            let sender = addr(100 + i as u64);
            let slot = if (i * 100) / 32 < conflict_pct {
                // Conflicting hot slot 0
                U256::ZERO
            } else {
                // Disjoint per-tx slot
                U256::from(1000 + i as u64)
            };
            txs.push(make_eip1559_tx(
                sender,
                0,
                TxKind::Call(contract),
                U256::ZERO,
                encode_sel_u256([0x11, 0x11, 0x11, 0x11], slot),
                200_000,
                25,
                5,
                AccessList::default(),
            ));
        }

        // Sequential plain baseline (sx = false)
        let (seq_res, seq_acc) =
            run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

        for &enable_sx in &[false, true] {
            for &threads in &[1usize, 4, 8, 16] {
                let executor = ParallelExecutor::new(
                    ParallelConfig::default()
                        .with_threads(threads)
                        .with_lazy_beneficiary(true)
                        .with_predicted_lanes(false),
                );
                let par = executor
                    .execute_ethereum_block(
                        spec_id,
                        exec_config(spec_id, enable_sx),
                        block,
                        &base_db,
                        &txs,
                        None,
                    )
                    .unwrap();
                assert_bit_exact(&seq_res, &seq_acc, &par);
            }
        }
    }
}

#[test]
fn reverts_top_level_and_nested_child_reverts() {
    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xbeef);
    let counter = addr(0xc001);
    let router = addr(0xc002);
    let block = default_block(beneficiary);

    let mut base_db = InMemoryDB::default();
    base_db
        .insert_account_info(&counter, AccountInfo::default().with_code(rich_counter_bytecode()));
    base_db.insert_account_info(&router, AccountInfo::default().with_code(router_bytecode()));
    for i in 0..24u64 {
        base_db.insert_account_info(
            &addr(200 + i),
            AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
        );
    }

    let mut txs = Vec::new();
    for i in 0..24u64 {
        let sender = addr(200 + i);
        let slot = U256::from(i % 4);
        match i % 4 {
            0 => {
                // Direct increment on shared slot
                txs.push(make_eip1559_tx(
                    sender,
                    0,
                    TxKind::Call(counter),
                    U256::ZERO,
                    encode_sel_u256([0x11, 0x11, 0x11, 0x11], slot),
                    200_000,
                    20,
                    3,
                    AccessList::default(),
                ));
            }
            1 => {
                // Top-level revert after writing slot
                txs.push(make_eip1559_tx(
                    sender,
                    0,
                    TxKind::Call(counter),
                    U256::ZERO,
                    encode_sel_u256([0x22, 0x22, 0x22, 0x22], slot),
                    200_000,
                    20,
                    3,
                    AccessList::default(),
                ));
            }
            2 => {
                // Router CALL -> counter REVERT (router catches failure and updates its own slot 0)
                let inner = encode_sel_u256([0x22, 0x22, 0x22, 0x22], slot);
                txs.push(make_eip1559_tx(
                    sender,
                    0,
                    TxKind::Call(router),
                    U256::ZERO,
                    encode_router_call([0xaa, 0xaa, 0xaa, 0xaa], counter, &inner),
                    300_000,
                    20,
                    3,
                    AccessList::default(),
                ));
            }
            _ => {
                // Router CALL -> counter increment (succeeds, both router & counter mutate state)
                let inner = encode_sel_u256([0x11, 0x11, 0x11, 0x11], slot);
                txs.push(make_eip1559_tx(
                    sender,
                    0,
                    TxKind::Call(router),
                    U256::ZERO,
                    encode_router_call([0xaa, 0xaa, 0xaa, 0xaa], counter, &inner),
                    300_000,
                    20,
                    3,
                    AccessList::default(),
                ));
            }
        }
    }

    let (seq_res, seq_acc) =
        run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

    for &enable_sx in &[false, true] {
        for &threads in &[1, 4, 8] {
            let par = ParallelExecutor::new(
                ParallelConfig::default().with_threads(threads).with_predicted_lanes(false),
            )
            .execute_ethereum_block(
                spec_id,
                exec_config(spec_id, enable_sx),
                block,
                &base_db,
                &txs,
                None,
            )
            .unwrap();
            assert_bit_exact(&seq_res, &seq_acc, &par);
        }
    }
}

#[test]
fn selfdestruct_pre_cancun_shanghai_and_post_cancun_osaka() {
    for &spec_id in &[SpecId::SHANGHAI, SpecId::OSAKA] {
        let beneficiary = addr(0xbeef);
        let target = addr(0xd00d);
        let sink = addr(0xd00e);
        let block = default_block(beneficiary);

        let mut base_db = InMemoryDB::default();
        base_db.insert_account_info(
            &target,
            AccountInfo::default()
                .with_balance(U256::from(50_000u64))
                .with_code(selfdestruct_bytecode()),
        );
        base_db.insert_account_storage(&target, &Word::ZERO, &Word::from(10u64));
        base_db.insert_account_storage(&target, &Word::from(1u64), &Word::from(20u64));
        for i in 0..8u64 {
            base_db.insert_account_info(
                &addr(300 + i),
                AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
            );
        }

        // Same-tx CREATE + SELFDESTRUCT initcode: writes slot 0 = 42 then SELFDESTRUCT(sink)
        let mut init_sd = Vec::new();
        init_sd.extend_from_slice(&[op::PUSH1, 42, op::PUSH1, 0, op::SSTORE, op::PUSH20]);
        init_sd.extend_from_slice(sink.as_slice());
        init_sd.push(op::SELFDESTRUCT);

        let txs = vec![
            // tx 0: mutate target slots 0 and 1
            make_eip1559_tx(
                addr(300),
                0,
                TxKind::Call(target),
                U256::ZERO,
                encode_sel_u256([0x11, 0x11, 0x11, 0x11], U256::ZERO),
                200_000,
                20,
                2,
                AccessList::default(),
            ),
            // tx 1: read target slot 0
            make_eip1559_tx(
                addr(301),
                0,
                TxKind::Call(target),
                U256::ZERO,
                encode_sel_u256([0x22, 0x22, 0x22, 0x22], U256::ZERO),
                200_000,
                20,
                2,
                AccessList::default(),
            ),
            // tx 2: SELFDESTRUCT(sink) on target (pre-Cancun deletes account + wipes storage;
            // post-Cancun transfers balance only)
            make_eip1559_tx(
                addr(302),
                0,
                TxKind::Call(target),
                U256::ZERO,
                encode_sel_addr([0xde, 0xad, 0xbe, 0xef], sink),
                200_000,
                20,
                2,
                AccessList::default(),
            ),
            // tx 3: call target after selfdestruct (pre-Cancun: empty account, post-Cancun: still runs)
            make_eip1559_tx(
                addr(303),
                0,
                TxKind::Call(target),
                U256::from(777u64),
                encode_sel_u256([0x22, 0x22, 0x22, 0x22], U256::ZERO),
                200_000,
                20,
                2,
                AccessList::default(),
            ),
            // tx 4: same-tx CREATE + SELFDESTRUCT (deletes in both SHANGHAI and OSAKA)
            make_eip1559_tx(
                addr(304),
                0,
                TxKind::Create,
                U256::from(1000u64),
                Bytes::from(init_sd),
                300_000,
                20,
                2,
                AccessList::default(),
            ),
            // tx 5: send ETH to sink after selfdestructs
            make_eip1559_tx(
                addr(305),
                0,
                TxKind::Call(sink),
                U256::from(555u64),
                Bytes::new(),
                21_000,
                20,
                2,
                AccessList::default(),
            ),
        ];

        let (seq_res, seq_acc) =
            run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

        for &enable_sx in &[false, true] {
            for &threads in &[1, 4, 8] {
                let par = ParallelExecutor::new(
                    ParallelConfig::default().with_threads(threads).with_predicted_lanes(false),
                )
                .execute_ethereum_block(
                    spec_id,
                    exec_config(spec_id, enable_sx),
                    block,
                    &base_db,
                    &txs,
                    None,
                )
                .unwrap();
                assert_bit_exact(&seq_res, &seq_acc, &par);
            }
        }
    }
}

#[test]
fn empty_accounts_and_beneficiary_interactions() {
    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xbeef);
    let counter = addr(0xc001);
    let empty_target = addr(0xe000);
    let block = default_block(beneficiary);

    // Case 1: beneficiary starts as an existing EMPTY account, tx 0 has 0 priority fee (EIP-161
    // deletes beneficiary!), tx 1 has priority fee (re-creates beneficiary), tx 2 reads
    // BALANCE(COINBASE), tx 3 sends ETH to beneficiary, tx 4 reads BALANCE(COINBASE) again,
    // tx 5 touches an existing empty account with 0 value (EIP-161 deletes it).
    let mut base_db = InMemoryDB::default();
    base_db.insert_account_info(&beneficiary, AccountInfo::empty());
    base_db.insert_account_info(&empty_target, AccountInfo::empty());
    base_db
        .insert_account_info(&counter, AccountInfo::default().with_code(rich_counter_bytecode()));
    for i in 0..8u64 {
        base_db.insert_account_info(
            &addr(400 + i),
            AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
        );
    }

    let txs = vec![
        // tx 0: 0 priority fee -> touches empty beneficiary with 0 reward (EIP-161 deletes it)
        make_eip1559_tx(
            addr(400),
            0,
            TxKind::Call(addr(499)),
            U256::from(10u64),
            Bytes::new(),
            21_000,
            10,
            0,
            AccessList::default(),
        ),
        // tx 1: priority fee 5 -> credits beneficiary
        make_eip1559_tx(
            addr(401),
            0,
            TxKind::Call(addr(498)),
            U256::from(10u64),
            Bytes::new(),
            21_000,
            15,
            5,
            AccessList::default(),
        ),
        // tx 2: calls BALANCE(COINBASE) inside EVM!
        make_eip1559_tx(
            addr(402),
            0,
            TxKind::Call(counter),
            U256::ZERO,
            encode_sel_u256([0x33, 0x33, 0x33, 0x33], U256::from(1u64)),
            200_000,
            18,
            8,
            AccessList::default(),
        ),
        // tx 3: sends ETH directly to beneficiary
        make_eip1559_tx(
            addr(403),
            0,
            TxKind::Call(beneficiary),
            U256::from(999_999u64),
            Bytes::new(),
            21_000,
            15,
            5,
            AccessList::default(),
        ),
        // tx 4: calls BALANCE(COINBASE) again after direct transfer + prior tips!
        make_eip1559_tx(
            addr(404),
            0,
            TxKind::Call(counter),
            U256::ZERO,
            encode_sel_u256([0x33, 0x33, 0x33, 0x33], U256::from(2u64)),
            200_000,
            15,
            5,
            AccessList::default(),
        ),
        // tx 5: 0-value call to existing empty account (EIP-161 clears it)
        make_eip1559_tx(
            addr(405),
            0,
            TxKind::Call(empty_target),
            U256::ZERO,
            Bytes::new(),
            21_000,
            12,
            2,
            AccessList::default(),
        ),
        // tx 6: beneficiary itself sends a transaction!
        make_eip1559_tx(
            beneficiary,
            0,
            TxKind::Call(addr(497)),
            U256::from(500u64),
            Bytes::new(),
            21_000,
            12,
            2,
            AccessList::default(),
        ),
    ];

    let (seq_res, seq_acc) =
        run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

    for &lazy in &[false, true] {
        for &threads in &[1, 4, 8] {
            let par = ParallelExecutor::new(
                ParallelConfig::default()
                    .with_threads(threads)
                    .with_lazy_beneficiary(lazy)
                    .with_predicted_lanes(false),
            )
            .execute_ethereum_block(
                spec_id,
                exec_config(spec_id, true),
                block,
                &base_db,
                &txs,
                None,
            )
            .unwrap();
            assert_bit_exact(&seq_res, &seq_acc, &par);
        }
    }
}

#[test]
fn speculative_nonce_and_balance_dependency_chains() {
    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xbeef);
    let block = default_block(beneficiary);

    let mut base_db = InMemoryDB::default();
    let alice = addr(500);
    let hop0 = addr(510);
    base_db.insert_account_info(
        &alice,
        AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
    );
    base_db.insert_account_info(
        &hop0,
        AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
    );

    let mut txs = Vec::new();
    // 8 same-sender sequential nonces (0..8)
    for nonce in 0..8u64 {
        txs.push(make_eip1559_tx(
            alice,
            nonce,
            TxKind::Call(addr(600 + nonce)),
            U256::from(1000u64),
            Bytes::new(),
            21_000,
            20,
            5,
            AccessList::default(),
        ));
    }
    // 6-hop funding chain: hop0 -> hop1 -> hop2 -> hop3 -> hop4 -> hop5 -> hop6
    // where hop1..hop5 start with 0 ETH in base DB!
    let mut amount = 50_000_000_000u64;
    for h in 0..6u64 {
        let from = addr(510 + h);
        let to = addr(510 + h + 1);
        amount -= 1_000_000;
        txs.push(make_eip1559_tx(
            from,
            0,
            TxKind::Call(to),
            U256::from(amount),
            Bytes::new(),
            21_000,
            20,
            5,
            AccessList::default(),
        ));
    }

    let (seq_res, seq_acc) =
        run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

    // Run with predicted lanes OFF to stress speculative NonceTooHigh & LackOfFundForMaxFee retries,
    // and with predicted lanes ON to verify zero-abort lane chaining.
    for &use_lanes in &[false, true] {
        for &threads in &[4, 8] {
            let par = ParallelExecutor::new(
                ParallelConfig::default().with_threads(threads).with_predicted_lanes(use_lanes),
            )
            .execute_ethereum_block(
                spec_id,
                exec_config(spec_id, true),
                block,
                &base_db,
                &txs,
                None,
            )
            .unwrap();
            assert_bit_exact(&seq_res, &seq_acc, &par);
            if use_lanes {
                assert_eq!(par.stats.conflict_aborts, 0, "predicted lanes should eliminate aborts");
            }
        }
    }
}

#[test]
fn multi_call_delegatecall_staticcall_chains() {
    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xbeef);
    let counter = addr(0xc001);
    let router_a = addr(0xc002);
    let router_b = addr(0xc003);
    let block = default_block(beneficiary);

    let mut base_db = InMemoryDB::default();
    base_db
        .insert_account_info(&counter, AccountInfo::default().with_code(rich_counter_bytecode()));
    base_db.insert_account_info(&router_a, AccountInfo::default().with_code(router_bytecode()));
    base_db.insert_account_info(&router_b, AccountInfo::default().with_code(router_bytecode()));
    for i in 0..16u64 {
        base_db.insert_account_info(
            &addr(700 + i),
            AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
        );
    }

    let mut txs = Vec::new();
    for i in 0..16u64 {
        let sender = addr(700 + i);
        let slot = U256::from(i % 3);
        let inner = encode_sel_u256([0x11, 0x11, 0x11, 0x11], slot);
        match i % 3 {
            0 => {
                // router_a --CALL--> router_b --CALL--> counter
                let hop1 = encode_router_call([0xaa, 0xaa, 0xaa, 0xaa], counter, &inner);
                txs.push(make_eip1559_tx(
                    sender,
                    0,
                    TxKind::Call(router_a),
                    U256::ZERO,
                    encode_router_call([0xaa, 0xaa, 0xaa, 0xaa], router_b, &hop1),
                    400_000,
                    20,
                    4,
                    AccessList::default(),
                ));
            }
            1 => {
                // router_a --DELEGATECALL--> counter (mutates router_a's storage!)
                txs.push(make_eip1559_tx(
                    sender,
                    0,
                    TxKind::Call(router_a),
                    U256::ZERO,
                    encode_router_call([0xbb, 0xbb, 0xbb, 0xbb], counter, &inner),
                    300_000,
                    20,
                    4,
                    AccessList::default(),
                ));
            }
            _ => {
                // router_b --STATICCALL--> counter (reads via selfdestruct_bytecode or reverts on write)
                let read_call = encode_sel_u256([0x22, 0x22, 0x22, 0x22], slot);
                txs.push(make_eip1559_tx(
                    sender,
                    0,
                    TxKind::Call(router_b),
                    U256::ZERO,
                    encode_router_call([0xcc, 0xcc, 0xcc, 0xcc], counter, &read_call),
                    300_000,
                    20,
                    4,
                    AccessList::default(),
                ));
            }
        }
    }

    let (seq_res, seq_acc) =
        run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

    for &enable_sx in &[false, true] {
        for &threads in &[1, 4, 8, 16] {
            let par = ParallelExecutor::new(
                ParallelConfig::default().with_threads(threads).with_predicted_lanes(false),
            )
            .execute_ethereum_block(
                spec_id,
                exec_config(spec_id, enable_sx),
                block,
                &base_db,
                &txs,
                None,
            )
            .unwrap();
            assert_bit_exact(&seq_res, &seq_acc, &par);
        }
    }
}

#[test]
fn access_predictor_stats_learning_eliminates_aborts_and_builds_prefetch_plan() {
    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xbeef);
    let dex_pool = addr(0xde00);
    let block = default_block(beneficiary);

    let mut base_db = InMemoryDB::default();
    base_db
        .insert_account_info(&dex_pool, AccountInfo::default().with_code(rich_counter_bytecode()));
    for i in 0..32u64 {
        base_db.insert_account_info(
            &addr(800 + i),
            AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
        );
    }

    let selector = [0x11, 0x11, 0x11, 0x11];
    let hot_slot = U256::from(7u64);

    // Block 1: 16 distinct senders all call (dex_pool, 0x11111111) mutating hot_slot.
    let block1_txs: Vec<_> = (0..16u64)
        .map(|i| {
            make_eip1559_tx(
                addr(800 + i),
                0,
                TxKind::Call(dex_pool),
                U256::ZERO,
                encode_sel_u256(selector, hot_slot),
                200_000,
                20,
                4,
                AccessList::default(),
            )
        })
        .collect();

    let mut predictor = AccessPredictor::default();
    let executor =
        ParallelExecutor::new(ParallelConfig::default().with_threads(8).with_predicted_lanes(true));

    let out1 = executor
        .execute_ethereum_block(
            spec_id,
            exec_config(spec_id, true),
            block,
            &base_db,
            &block1_txs,
            Some(&predictor),
        )
        .unwrap();
    let (seq1, acc1) =
        run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &block1_txs);
    assert_bit_exact(&seq1, &acc1, &out1);

    // Record block 1 feedback into the predictor.
    predictor.record_block_feedback(&out1.feedback);

    let sig = CallSignature { target: dex_pool, selector };
    let stats = predictor.signature_stats(&sig).expect("predictor must track (dex_pool, selector)");
    assert_eq!(stats.executions, 16);
    assert_eq!(stats.storage_writes.get(&StorageKey::new(dex_pool, hot_slot)), Some(&16));

    // Block 2: 16 fresh senders call the exact same (dex_pool, selector).
    let block2_txs: Vec<_> = (16..32u64)
        .map(|i| {
            make_eip1559_tx(
                addr(800 + i),
                0,
                TxKind::Call(dex_pool),
                U256::ZERO,
                encode_sel_u256(selector, hot_slot),
                200_000,
                20,
                4,
                AccessList::default(),
            )
        })
        .collect();

    let plan2 = predictor.plan_block(&block2_txs, &EthereumStaticInferrer);
    assert_eq!(plan2.lanes.len(), 1, "all 16 conflicting pool calls should chain into 1 lane");
    assert_eq!(plan2.lanes[0].len(), 16);
    assert!(plan2.prefetch.accounts.contains(&dex_pool));
    assert!(plan2.prefetch.storage.contains(&StorageKey::new(dex_pool, hot_slot)));
    for i in 16..32u64 {
        assert!(plan2.prefetch.accounts.contains(&addr(800 + i)));
    }

    let out2 = executor
        .execute_ethereum_block(
            spec_id,
            exec_config(spec_id, true),
            block,
            &base_db,
            &block2_txs,
            Some(&predictor),
        )
        .unwrap();
    let (seq2, acc2) =
        run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &block2_txs);
    assert_bit_exact(&seq2, &acc2, &out2);
    assert_eq!(
        out2.stats.conflict_aborts, 0,
        "trained AccessPredictor should drive conflict aborts to zero"
    );
    assert_eq!(out2.stats.total_executions, 16);
}

#[test]
fn custom_static_inferrer_tip20_slots_and_prefetch() {
    struct Tip20Inferrer {
        token: Address,
        balance_slot: Word,
    }

    impl StaticAccessInferrer<TxEnvelope> for Tip20Inferrer {
        fn infer(&self, tx: &Recovered<TxEnvelope>) -> TxAccessHint {
            let mut hint = EthereumStaticInferrer.infer(tx);
            if tx.kind() == TxKind::Call(self.token) && tx.input().len() >= 36 {
                let sender_slot = erc20_mapping_slot(tx.signer(), self.balance_slot);
                let mut recip_bytes = [0u8; 20];
                recip_bytes.copy_from_slice(&tx.input()[16..36]);
                let recipient = Address::from(recip_bytes);
                let recip_slot = erc20_mapping_slot(recipient, self.balance_slot);
                hint.write_storage.push(StorageKey::new(self.token, sender_slot));
                hint.write_storage.push(StorageKey::new(self.token, recip_slot));
            }
            hint
        }
    }

    let token = addr(0x20c0);
    let inferrer = Tip20Inferrer { token, balance_slot: Word::from(1u64) };
    let alice = addr(901);
    let bob = addr(902);
    let carol = addr(903);
    let dave = addr(904);

    // tx 0: alice -> bob, tx 1: carol -> dave (disjoint!), tx 2: bob -> carol (depends on tx 0 & tx 1!)
    let txs = vec![
        make_eip2930_tx(
            alice,
            0,
            TxKind::Call(token),
            U256::ZERO,
            encode_sel_addr([0xa9, 0x05, 0x9c, 0xbb], bob),
            100_000,
            10,
            AccessList(vec![AccessListItem {
                address: token,
                storage_keys: vec![B256::from(Word::from(99u64))],
            }]),
        ),
        make_legacy_tx(
            carol,
            0,
            TxKind::Call(token),
            U256::ZERO,
            encode_sel_addr([0xa9, 0x05, 0x9c, 0xbb], dave),
            100_000,
            10,
        ),
        make_legacy_tx(
            bob,
            0,
            TxKind::Call(token),
            U256::ZERO,
            encode_sel_addr([0xa9, 0x05, 0x9c, 0xbb], carol),
            100_000,
            10,
        ),
    ];

    let predictor = AccessPredictor::default();
    let plan = predictor.plan_block(&txs, &inferrer);
    assert!(plan.lane_predecessors[0].is_empty());
    assert!(plan.lane_predecessors[1].is_empty(), "disjoint TIP-20 transfer must run in parallel");
    assert_eq!(plan.lane_predecessors[2], vec![0, 1], "bob->carol depends on both tx 0 and tx 1");
    assert!(plan.prefetch.storage.contains(&StorageKey::new(token, Word::from(99u64))));
    assert!(
        plan.prefetch
            .storage
            .contains(&StorageKey::new(token, erc20_mapping_slot(alice, Word::from(1u64))))
    );
    assert!(
        plan.prefetch
            .storage
            .contains(&StorageKey::new(token, erc20_mapping_slot(dave, Word::from(1u64))))
    );
}

#[test]
fn randomized_differential_fuzz_matrix() {
    let specs = [SpecId::SHANGHAI, SpecId::CANCUN, SpecId::PRAGUE, SpecId::OSAKA];

    for (seed_idx, &spec_id) in specs.iter().enumerate() {
        let mut rng = StdRng::seed_from_u64(0x5eed_cafe_0000 + seed_idx as u64);
        let beneficiary = addr(0xbeef);
        let counter = addr(0xc100);
        let router = addr(0xc101);
        let sd_contract = addr(0xc102);
        let block = default_block(beneficiary);

        let mut base_db = InMemoryDB::default();
        base_db.insert_account_info(
            &beneficiary,
            AccountInfo::default().with_balance(U256::from(1_000_000u64)),
        );
        base_db.insert_account_info(
            &counter,
            AccountInfo::default().with_code(rich_counter_bytecode()),
        );
        base_db.insert_account_info(&router, AccountInfo::default().with_code(router_bytecode()));
        base_db.insert_account_info(
            &sd_contract,
            AccountInfo::default()
                .with_balance(U256::from(5_000u64))
                .with_code(selfdestruct_bytecode()),
        );
        base_db.insert_account_storage(&sd_contract, &Word::ZERO, &Word::from(77u64));

        const NUM_SENDERS: usize = 16;
        let mut nonces = [0u64; NUM_SENDERS];
        for i in 0..NUM_SENDERS {
            base_db.insert_account_info(
                &addr(1000 + i as u64),
                AccountInfo::default().with_balance(U256::from(500_000_000_000u64)),
            );
        }

        let mut txs = Vec::with_capacity(40);
        for _ in 0..40 {
            let s_idx = rng.random_range(0..NUM_SENDERS);
            let sender = addr(1000 + s_idx as u64);
            let nonce = nonces[s_idx];
            nonces[s_idx] += 1;

            let kind = rng.random_range(0..8u8);
            let priority = rng.random_range(0..=5u128);
            let max_fee = 10 + priority;

            let tx = match kind {
                0 => {
                    // Value transfer between accounts (possibly beneficiary or another sender)
                    let target = match rng.random_range(0..5u8) {
                        0 => beneficiary,
                        1 => addr(1000 + rng.random_range(0..NUM_SENDERS) as u64),
                        _ => addr(2000 + rng.random_range(0..8u64)),
                    };
                    make_eip1559_tx(
                        sender,
                        nonce,
                        TxKind::Call(target),
                        U256::from(rng.random_range(0..=10_000u64)),
                        Bytes::new(),
                        21_000,
                        max_fee,
                        priority,
                        AccessList::default(),
                    )
                }
                1 | 2 => {
                    // Hot or cold counter increment
                    let slot = U256::from(rng.random_range(0..4u64));
                    make_eip1559_tx(
                        sender,
                        nonce,
                        TxKind::Call(counter),
                        U256::ZERO,
                        encode_sel_u256([0x11, 0x11, 0x11, 0x11], slot),
                        200_000,
                        max_fee,
                        priority,
                        AccessList::default(),
                    )
                }
                3 => {
                    // Reverting call
                    let slot = U256::from(rng.random_range(0..4u64));
                    make_eip1559_tx(
                        sender,
                        nonce,
                        TxKind::Call(counter),
                        U256::ZERO,
                        encode_sel_u256([0x22, 0x22, 0x22, 0x22], slot),
                        200_000,
                        max_fee,
                        priority,
                        AccessList::default(),
                    )
                }
                4 => {
                    // Read COINBASE balance
                    let slot = U256::from(rng.random_range(10..14u64));
                    make_eip1559_tx(
                        sender,
                        nonce,
                        TxKind::Call(counter),
                        U256::ZERO,
                        encode_sel_u256([0x33, 0x33, 0x33, 0x33], slot),
                        200_000,
                        max_fee,
                        priority,
                        AccessList::default(),
                    )
                }
                5 => {
                    // Nested router CALL -> counter (succeed or revert)
                    let slot = U256::from(rng.random_range(0..4u64));
                    let sel = if rng.random_bool(0.5) {
                        [0x11, 0x11, 0x11, 0x11]
                    } else {
                        [0x22, 0x22, 0x22, 0x22]
                    };
                    let inner = encode_sel_u256(sel, slot);
                    make_eip1559_tx(
                        sender,
                        nonce,
                        TxKind::Call(router),
                        U256::ZERO,
                        encode_router_call([0xaa, 0xaa, 0xaa, 0xaa], counter, &inner),
                        300_000,
                        max_fee,
                        priority,
                        AccessList::default(),
                    )
                }
                6 => {
                    // Router DELEGATECALL -> counter
                    let slot = U256::from(rng.random_range(0..4u64));
                    let inner = encode_sel_u256([0x11, 0x11, 0x11, 0x11], slot);
                    make_eip1559_tx(
                        sender,
                        nonce,
                        TxKind::Call(router),
                        U256::ZERO,
                        encode_router_call([0xbb, 0xbb, 0xbb, 0xbb], counter, &inner),
                        300_000,
                        max_fee,
                        priority,
                        AccessList::default(),
                    )
                }
                _ => {
                    // Interact with selfdestructable contract
                    let input = match rng.random_range(0..3u8) {
                        0 => encode_sel_u256([0x11, 0x11, 0x11, 0x11], U256::ZERO),
                        1 => encode_sel_u256([0x22, 0x22, 0x22, 0x22], U256::ZERO),
                        _ => encode_sel_addr([0xde, 0xad, 0xbe, 0xef], beneficiary),
                    };
                    make_eip1559_tx(
                        sender,
                        nonce,
                        TxKind::Call(sd_contract),
                        U256::ZERO,
                        input,
                        200_000,
                        max_fee,
                        priority,
                        AccessList::default(),
                    )
                }
            };
            txs.push(tx);
        }

        let (seq_res, seq_acc) =
            run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

        for &enable_sx in &[false, true] {
            for &lazy in &[false, true] {
                for &threads in &[1, 4, 8, 16] {
                    let par = ParallelExecutor::new(
                        ParallelConfig::default()
                            .with_threads(threads)
                            .with_lazy_beneficiary(lazy)
                            .with_predicted_lanes(threads == 8),
                    )
                    .execute_ethereum_block(
                        spec_id,
                        exec_config(spec_id, enable_sx),
                        block,
                        &base_db,
                        &txs,
                        None,
                    )
                    .unwrap();
                    assert_bit_exact(&seq_res, &seq_acc, &par);
                }
            }
        }
    }
}

#[test]
fn blockhash_create2_generic_execute_block_and_deterministic_tx_error() {
    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xbeef);
    let block = default_block(beneficiary);

    // Contract that reads BLOCKHASH(99) and stores it in slot 0, then deploys a tiny child via
    // CREATE2 (salt = calldataload(0)) whose runtime bytecode is 0x6001600055 (slot 0 = 1).
    let mut factory_code = Vec::new();
    // BLOCKHASH(99) -> slot 0
    factory_code.extend_from_slice(&[
        op::PUSH1,
        99,
        op::BLOCKHASH,
        op::PUSH1,
        0,
        op::SSTORE,
        // Initcode in memory[0..12]: deploys 5-byte runtime (PUSH1 1, PUSH1 0, SSTORE)
        // Initcode: PUSH5 6001600055 PUSH1 0 MSTORE PUSH1 5 PUSH1 27 RETURN
        // Bytes: 64 6001600055 60 00 52 60 05 60 1b f3 (14 bytes)
        op::PUSH14,
        0x64,
        0x60,
        0x01,
        0x60,
        0x00,
        0x55,
        0x60,
        0x00,
        0x52,
        0x60,
        0x05,
        0x60,
        0x1b,
        0xf3,
        op::PUSH1,
        0,
        op::MSTORE,
        // CREATE2(value=0, offset=18, size=14, salt=calldataload(0))
        op::PUSH1,
        0,
        op::CALLDATALOAD,
        op::PUSH1,
        14,
        op::PUSH1,
        18,
        op::PUSH1,
        0,
        op::CREATE2,
        op::PUSH1,
        1,
        op::SSTORE,
        op::STOP,
    ]);

    let factory = addr(0xfac0);
    let mut base_db = InMemoryDB::default();
    base_db.insert_block_hash(&Word::from(99u64), &B256::repeat_byte(0x42));
    base_db.insert_account_info(
        &factory,
        AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(factory_code))),
    );
    for i in 0..4u64 {
        base_db.insert_account_info(
            &addr(1500 + i),
            AccountInfo::default().with_balance(U256::from(100_000_000_000u64)),
        );
    }

    let txs: Vec<_> = (0..4u64)
        .map(|i| {
            make_eip1559_tx(
                addr(1500 + i),
                0,
                TxKind::Call(factory),
                U256::ZERO,
                Bytes::copy_from_slice(&U256::from(i + 1).to_be_bytes::<32>()),
                300_000,
                20,
                3,
                AccessList::default(),
            )
        })
        .collect();

    let (seq_res, seq_acc) =
        run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

    // Exercise the generic execute_block entrypoint directly.
    let cfg = exec_config(spec_id, true);
    let par = ParallelExecutor::new(ParallelConfig::default().with_threads(4))
        .execute_block(&base_db, &txs, &EthereumStaticInferrer, None, |view| {
            Evm::new_with_execution_config(
                cfg.clone(),
                spec_id,
                block,
                ethereum_tx_registry::<BaseEvmTypes>(spec_id),
                view,
                Precompiles::base(spec_id),
            )
        })
        .unwrap();
    assert_bit_exact(&seq_res, &seq_acc, &par);

    // Genuine invalid transaction (bad nonce) must deterministically return ParallelError::Transaction.
    let bad_tx = make_eip1559_tx(
        addr(1500),
        99,
        TxKind::Call(addr(1501)),
        U256::from(1u64),
        Bytes::new(),
        21_000,
        20,
        3,
        AccessList::default(),
    );
    let err = ParallelExecutor::new(ParallelConfig::default().with_threads(4))
        .execute_ethereum_block(
            spec_id,
            exec_config(spec_id, true),
            block,
            &base_db,
            &[bad_tx],
            None,
        )
        .unwrap_err();
    assert!(matches!(err, ParallelError::Transaction { tx_idx: 0, .. }));
}

#[test]
fn scheduler_critical_path_longest_lane_first_and_handoff() {
    use super::scheduler::{Scheduler, Task, WorkerLocalQueue};

    // DAG of 18 txs:
    // - 0, 1: independent (chain_depth = 1)
    // - 2 -> 3 (chain_depth = 2)
    // - 4 -> 5 (branch depth 1) and 4 -> 6 -> 7 -> 8 (branch depth 3 => root 4 depth 4)
    // - 9 -> 10 -> 11 -> 12 (root 9 depth 4; tie-break Reverse(i) places root 4 before root 9)
    // - 13 -> 14 -> 15 -> 16 -> 17 (root 13 depth 5 => highest priority)
    let mut lane_preds = vec![Vec::new(); 18];
    lane_preds[3] = vec![2];
    lane_preds[5] = vec![4];
    lane_preds[6] = vec![4];
    lane_preds[7] = vec![6];
    lane_preds[8] = vec![7];
    lane_preds[10] = vec![9];
    lane_preds[11] = vec![10];
    lane_preds[12] = vec![11];
    lane_preds[14] = vec![13];
    lane_preds[15] = vec![14];
    lane_preds[16] = vec![15];
    lane_preds[17] = vec![16];

    let sched = Scheduler::new(18, 1, &lane_preds);

    // Priority roots must be sorted descending by (chain_depth, Reverse(tx_idx)) and omit depth-1 txs.
    assert_eq!(sched.priority_roots(), &[13, 4, 9, 2]);
    // Deepest successor of tx 4 (tx 6, depth 3) must precede shallow successor (tx 5, depth 1).
    assert_eq!(sched.lane_successors(4), &[6, 5]);

    let mut q0 = WorkerLocalQueue::default();
    let mut q1 = WorkerLocalQueue::default();
    let mut q2 = WorkerLocalQueue::default();
    let mut q3 = WorkerLocalQueue::default();

    // Workers claim priority_roots 1-by-1 BEFORE touching independent txs via execution_idx.
    assert_eq!(sched.next_task(&mut q0), Task::Execute { tx_idx: 13, incarnation: 0 });
    assert_eq!(sched.next_task(&mut q1), Task::Execute { tx_idx: 4, incarnation: 0 });
    assert_eq!(sched.next_task(&mut q2), Task::Execute { tx_idx: 9, incarnation: 0 });
    assert_eq!(sched.next_task(&mut q3), Task::Execute { tx_idx: 2, incarnation: 0 });

    // Once priority_roots are claimed, execution_idx claims independent txs in batches of 2.
    assert_eq!(sched.next_task(&mut q3), Task::Execute { tx_idx: 0, incarnation: 0 });
    assert_eq!(sched.next_task(&mut q3), Task::Execute { tx_idx: 1, incarnation: 0 });

    // Finishing tx 4 must directly hand off its deepest critical-path successor (6, NOT 5) to q1.
    sched.finish_execution(4, 0, true, &mut q1);
    assert_eq!(sched.next_task(&mut q1), Task::Execute { tx_idx: 6, incarnation: 0 });

    // Finishing tx 13 directly hands off 14 to q0.
    sched.finish_execution(13, 0, true, &mut q0);
    assert_eq!(sched.next_task(&mut q0), Task::Execute { tx_idx: 14, incarnation: 0 });

    let mut exec_counts = [0usize; 18];
    for idx in [13, 4, 9, 2, 0, 1, 6, 14] {
        exec_counts[idx] += 1;
    }

    // Complete remaining in-flight txs and drain scheduler to Task::Done, verifying execution_idx
    // skips all already-claimed priority roots and every tx runs exactly once.
    for idx in [0, 1, 2, 6, 9, 14] {
        sched.finish_execution(idx, 0, true, &mut q0);
    }

    loop {
        match sched.next_task(&mut q0) {
            Task::Done => break,
            Task::Execute { tx_idx, incarnation } => {
                exec_counts[tx_idx] += 1;
                sched.finish_execution(tx_idx, incarnation, true, &mut q0);
            }
            Task::Validate { tx_idx, incarnation, epoch } => {
                assert!(!sched.finish_validation(tx_idx, incarnation, epoch, true));
            }
        }
    }

    assert_eq!(exec_counts, [1usize; 18], "every tx must execute exactly once");
}

#[test]
fn mv_memory_write_seq_fast_path_and_storage_wipe_linearizability() {
    use super::mv_memory::{MvReadTracker, fast_shard_index};
    use crate::evm::DynDatabase;

    let a = addr(0xaa);
    let b = addr(0xbb);
    let code = rich_counter_bytecode();
    let code_hash = code.hash_slow();

    // Pick a storage slot whose shard differs from StorageWipe(a)'s shard so we directly test
    // cross-shard StorageWipe linearizability via wipe_seq.
    let wipe_loc = MemoryLocation::StorageWipe(a);
    let wipe_shard = fast_shard_index(&wipe_loc);
    let mut slot = Word::from(1u64);
    while fast_shard_index(&MemoryLocation::Storage(a, slot)) == wipe_shard {
        slot += Word::from(1u64);
    }
    let slot_loc = MemoryLocation::Storage(a, slot);
    assert_ne!(fast_shard_index(&wipe_loc), fast_shard_index(&slot_loc));

    let mut base_db = InMemoryDB::default();
    base_db.insert_account_info(
        &a,
        AccountInfo::default().with_balance(U256::from(1_000u64)).with_code(code.clone()),
    );
    base_db.insert_account_storage(&a, &slot, &Word::from(42u64));
    base_db.insert_block_hash(&Word::from(99u64), &B256::repeat_byte(0x77));

    let mv = MvMemory::new(&base_db, 8);
    assert_eq!(mv.wipe_seq(), 0);
    assert_eq!(mv.shard_write_seq(&MemoryLocation::Account(a)), 0);
    assert_eq!(mv.shard_write_seq(&slot_loc), 0);
    assert_eq!(mv.shard_write_seq(&wipe_loc), 0);

    // 1. Lock-free write_seq == 0 reads and lock-free validation fast path.
    let mut tracker = MvReadTracker::default();
    {
        let mut view = MvView::new(2, &mv, &mut tracker);
        assert_eq!(view.get_account(&a).unwrap().unwrap().balance, U256::from(1_000u64));
        assert_eq!(view.get_storage(&a, &slot).unwrap(), Word::from(42u64));
        assert_eq!(view.get_code_by_hash(&code_hash).unwrap(), code);
        assert_eq!(view.get_block_hash(&Word::from(99u64)).unwrap(), B256::repeat_byte(0x77));
    }
    assert_eq!(mv.validate_read_set(2, &tracker.read_set), Ok(()));

    // 2. tx 1 writes ONLY StorageWipe(a) on a DIFFERENT shard than Storage(a, slot).
    // Even though Storage(a, slot)'s own shard still has write_seq == 0, wipe_seq increments and
    // validation MUST detect the StorageWipe conflict!
    let wipe_ws = WriteSet { writes: vec![(wipe_loc, MemoryValue::StorageWipe)] };
    assert!(mv.write_tx(1, 0, &wipe_ws, None));
    assert_eq!(mv.wipe_seq(), 1);
    assert_eq!(mv.shard_write_seq(&slot_loc), 0);
    assert_eq!(mv.validate_read_set(2, &tracker.read_set), Err(Some(wipe_loc)));

    // 3. Delta base checks also remain 100% linearizable under cross-shard StorageWipe.
    let mv2 = MvMemory::new(&base_db, 8);
    let mut tracker2 = MvReadTracker::default();
    {
        let mut view = MvView::new(2, &mv2, &mut tracker2);
        assert_eq!(view.get_storage(&a, &slot).unwrap(), Word::from(42u64));
    }
    let sk = StorageKey::new(a, slot);
    assert!(tracker2.read_set.convert_to_delta_check(sk));
    // Strip StorageWipe from reads so we directly exercise the delta_base_checks fast-path guard.
    tracker2.read_set.reads.clear();
    assert_eq!(mv2.validate_read_set(2, &tracker2.read_set), Ok(()));
    assert!(mv2.write_tx(1, 0, &wipe_ws, None));
    assert_eq!(mv2.shard_write_seq(&slot_loc), 0);
    assert_eq!(mv2.validate_read_set(2, &tracker2.read_set), Err(Some(wipe_loc)));

    // 4. mark_estimate increments both shard write_seq and wipe_seq, invalidating downstream reads.
    let ws_both = WriteSet {
        writes: vec![
            (wipe_loc, MemoryValue::StorageWipe),
            (slot_loc, MemoryValue::Storage(Word::from(777u64))),
        ],
    };
    assert!(mv.write_tx(1, 1, &ws_both, None));
    let mut tracker3 = MvReadTracker::default();
    {
        let mut view = MvView::new(3, &mv, &mut tracker3);
        assert_eq!(view.get_storage(&a, &slot).unwrap(), Word::from(777u64));
    }
    assert_eq!(mv.validate_read_set(3, &tracker3.read_set), Ok(()));

    let slot_seq_before = mv.shard_write_seq(&slot_loc);
    let wipe_seq_before = mv.wipe_seq();
    mv.mark_estimate(1);
    assert!(mv.shard_write_seq(&slot_loc) > slot_seq_before);
    assert!(mv.wipe_seq() > wipe_seq_before);
    assert!(mv.validate_read_set(3, &tracker3.read_set).is_err());

    // 5. Stale-key removal in write_tx increments write_seq/wipe_seq and invalidates reads.
    let ws_other = WriteSet {
        writes: vec![(MemoryLocation::Account(b), MemoryValue::Account(Some(AccountInfo::empty())))],
    };
    let wipe_seq_pre_clear = mv.wipe_seq();
    assert!(mv.write_tx(1, 2, &ws_other, None));
    assert!(mv.wipe_seq() > wipe_seq_pre_clear);
    let mut tracker4 = MvReadTracker::default();
    {
        let mut view = MvView::new(3, &mv, &mut tracker4);
        assert_eq!(view.get_storage(&a, &slot).unwrap(), Word::from(42u64));
    }
    assert_eq!(mv.validate_read_set(3, &tracker4.read_set), Ok(()));

    // 6. MvMemoryScratch reuse resets write_seq & wipe_seq cleanly across varying block sizes.
    let scratch = mv.into_scratch();
    let mv_small = MvMemory::with_scratch(&base_db, 2, scratch);
    assert_eq!(mv_small.wipe_seq(), 0);
    assert_eq!(mv_small.shard_write_seq(&slot_loc), 0);
    assert_eq!(mv_small.shard_write_seq(&wipe_loc), 0);
    let scratch2 = mv_small.into_scratch();
    let mv_large = MvMemory::with_scratch(&base_db, 16, scratch2);
    assert_eq!(mv_large.wipe_seq(), 0);
    assert_eq!(mv_large.shard_write_seq(&slot_loc), 0);
}

#[test]
fn parallel_worker_pool_bit_exact_determinism_across_blocks() {
    use crate::evm::StateChangeSource;

    let spec_id = SpecId::OSAKA;
    let beneficiary = addr(0xbeef);
    let counter = addr(0xc200);
    let sd_contract = addr(0xc201);
    let block = default_block(beneficiary);

    let mut base_db = InMemoryDB::default();
    base_db
        .insert_account_info(&counter, AccountInfo::default().with_code(rich_counter_bytecode()));
    base_db.insert_account_info(
        &sd_contract,
        AccountInfo::default()
            .with_balance(U256::from(5_000u64))
            .with_code(selfdestruct_bytecode()),
    );
    base_db.insert_account_storage(&sd_contract, &Word::ZERO, &Word::from(88u64));
    for i in 0..32u64 {
        base_db.insert_account_info(
            &addr(2000 + i),
            AccountInfo::default().with_balance(U256::from(500_000_000_000u64)),
        );
    }

    let pool = ParallelWorkerPool::<BaseEvmTypes>::new(4);
    let predictor = AccessPredictor::default();
    let cfg = exec_config(spec_id, true);

    for &(block_idx, tx_count) in &[(0u64, 32usize), (1u64, 8usize), (2u64, 24usize)] {
        let mut txs = Vec::with_capacity(tx_count);
        let mut nonces = [0u64; 32];
        for i in 0..tx_count {
            let s_idx = (i + block_idx as usize * 3) % 12;
            let sender = addr(2000 + s_idx as u64);
            let nonce = nonces[s_idx];
            nonces[s_idx] += 1;
            let tx = if i == tx_count / 2 {
                make_eip1559_tx(
                    sender,
                    nonce,
                    TxKind::Call(sd_contract),
                    U256::ZERO,
                    encode_sel_addr([0xde, 0xad, 0xbe, 0xef], beneficiary),
                    200_000,
                    20,
                    3,
                    AccessList::default(),
                )
            } else if i % 3 == 0 {
                let slot = U256::from((i % 4) as u64);
                make_eip1559_tx(
                    sender,
                    nonce,
                    TxKind::Call(counter),
                    U256::ZERO,
                    encode_sel_u256([0x11, 0x11, 0x11, 0x11], slot),
                    200_000,
                    20,
                    3,
                    AccessList::default(),
                )
            } else {
                make_eip1559_tx(
                    sender,
                    nonce,
                    TxKind::Call(addr(3000 + (i as u64 % 8))),
                    U256::from(100u64),
                    Bytes::new(),
                    21_000,
                    20,
                    3,
                    AccessList::default(),
                )
            };
            txs.push(tx);
        }

        let (seq_res, seq_acc) =
            run_sequential(spec_id, exec_config(spec_id, false), block, &base_db, &txs);

        let plan = predictor.plan_block(&txs, &EthereumStaticInferrer);
        let raw = pool
            .execute_block_with_hooks(
                &base_db,
                &txs,
                plan,
                true,
                |db| {
                    Evm::new_with_execution_config(
                        cfg.clone(),
                        spec_id,
                        block,
                        ethereum_tx_registry::<BaseEvmTypes>(spec_id),
                        db,
                        Precompiles::base(spec_id),
                    )
                },
                |_evm| {},
                |_evm| {},
                |_tx_idx, _tx, _res, _pending, _evm, _read_set| PostExecResult {
                    storage_deltas: Vec::new(),
                    meta: (),
                },
            )
            .unwrap();

        let mut par_acc = BlockStateAccumulator::new();
        let mut par_results = Vec::with_capacity(tx_count);
        for outcome in raw.outcomes {
            let Ok(()) = outcome.pending_state.visit(&mut par_acc);
            par_results.push(outcome.result);
        }
        assert_eq!(par_results, seq_res, "pool block {block_idx} tx results mismatch");
        assert_eq!(par_acc, seq_acc, "pool block {block_idx} state diff mismatch");
    }
}
