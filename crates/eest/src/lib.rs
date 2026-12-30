//! Ethereum Execution Spec Tests for evm2.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]

mod additional;
mod binary;
pub mod blockchaintest;
#[cfg(feature = "jit")]
mod compiled;
mod discover;
mod dump;
mod env;
mod error;
mod execute;
mod execution;
mod filter;
mod fixture_io;
mod fixture_kind;
mod fixtures;
mod forks;
mod harness;
#[cfg(feature = "jit")]
mod jit;
mod runner;
mod state;
mod trace;
mod tx;
mod types;

pub use blockchaintest::{
    BlockFailed as BlockchainTestBlockFailed, BlockFinished as BlockchainTestBlockFinished,
    BlockStarted as BlockchainTestBlockStarted, CaseStarted as BlockchainTestCaseStarted,
    ExecuteConfig as BlockchainTestExecuteConfig, ExecuteSummary as BlockchainTestExecuteSummary,
    ExecutionMode as BlockchainTestExecutionMode, ForkSpec as BlockchainTestForkSpec,
    Hook as BlockchainTestHook, NoopHook as BlockchainTestNoopHook,
    TestError as BlockchainTestError, TransactionFailed as BlockchainTestTransactionFailed,
    TransactionFinished as BlockchainTestTransactionFinished,
    TransactionStarted as BlockchainTestTransactionStarted,
    execute_case_on as execute_blockchain_test_case_on,
    execute_str as execute_blockchain_tests_str, execute_suite as execute_blockchain_tests_suite,
    mainnet_blob_params, pre_state as blockchain_test_pre_state, run as run_blockchaintests,
};
pub use error::TestError as StateTestError;
pub use execute::{
    ExecuteConfig as StateTestExecuteConfig, ExecuteSummary as StateTestExecuteSummary,
    ExecutionMode as StateTestExecutionMode, execute_str_with_config as execute_state_tests_str,
    execute_str_with_filter as execute_state_tests_str_with_filter, state_root_from_database,
};
pub use filter::NameFilter;
pub use fixture_io::{
    FixtureReadError, FixtureWriteError, read_blockchain as read_blockchain_fixture,
    read_to_string as read_fixture_text, write_blockchain as write_blockchain_fixture,
};
pub use fixture_kind::FixtureKind;
pub use runner::run as run_statetests;
pub use state::{insert_account_with_storage, storage_for_root, system_contract_has_code};
pub use tx::{
    AccessListItem, TestAuthorization, TxBuildError, TxFields, consensus_tx, recover_address,
    recovered_envelope, signed_authorizations,
};
pub use types::{
    AccountInfo as StateTestAccountInfo, Env as StateTestEnv, Test as StateTestPost,
    TestSuite as StateTestSuite, TestUnit as StateTestUnit,
    TransactionParts as StateTestTransactionParts, TxPartIndices as StateTestTxPartIndices,
};

/// Runs all EEST harnesses.
///
/// When `EVM2_ADDITIONAL_TESTS` is set, only that folder (or file) runs, as a
/// single suite that detects each fixture's kind, so no test-name filter is
/// required.
pub fn run() -> std::process::ExitCode {
    if let Some(path) = fixtures::additional_tests_path() {
        return harness::run_json_harnesses(vec![additional::suite(path)]);
    }

    let mut suites = runner::suites();
    suites.extend(blockchaintest::suites());
    harness::run_json_harnesses(suites)
}
