//! Utility functions for evm2 related ops.
use crate::tracing::{TransactionContext, config::TraceStyle};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use alloy_primitives::{B256, Bytes, hex};
use alloy_rpc_types_eth::TransactionInfo;
use alloy_sol_types::{ContractError, GenericRevertReason};
use evm2::{
    AccountInfo, EvmTypesHost,
    env::BlockEnv,
    evm::{DbResult, DynDatabase},
    interpreter::{InstrStop, Result},
};

/// Converts a non successful [`InstrStop`] to an error message.
///
/// Returns `None` if [`InstrStop::is_success`].
///
/// See also <https://github.com/ethereum/go-ethereum/blob/34d507215951fb3f4a5983b65e127577989a6db8/eth/tracers/native/call_flat.go#L39-L55>
pub(crate) fn fmt_error_msg(res: InstrStop, kind: TraceStyle) -> Option<String> {
    if res.is_success() {
        return None;
    }
    let msg = match res {
        InstrStop::Revert => {
            if kind.is_parity() { "Reverted" } else { "execution reverted" }.to_string()
        }
        InstrStop::OutOfGas | InstrStop::PrecompileOOG => {
            if kind.is_parity() { "Out of gas" } else { "out of gas" }.to_string()
        }
        InstrStop::OutOfFunds => if kind.is_parity() {
            "Insufficient balance for transfer"
        } else {
            "insufficient balance for transfer"
        }
        .to_string(),
        InstrStop::MemoryOOG => {
            if kind.is_parity() { "Out of gas" } else { "out of gas" }.to_string()
        }
        InstrStop::MemoryLimitOOG => {
            if kind.is_parity() { "Out of gas" } else { "out of gas: reach memory limit" }
                .to_string()
        }
        InstrStop::InvalidOperandOOG => {
            if kind.is_parity() { "Out of gas" } else { "out of gas: invalid operand" }.to_string()
        }
        InstrStop::InvalidFEOpcode => {
            if kind.is_parity() { "Bad instruction" } else { "invalid opcode: INVALID" }.to_string()
        }
        InstrStop::OpcodeNotFound
        | InstrStop::NotActivated
        | InstrStop::InvalidImmediateEncoding => {
            if kind.is_parity() { "Bad instruction" } else { "invalid opcode" }.to_string()
        }
        InstrStop::StackUnderflow => {
            if kind.is_parity() { "Stack underflow" } else { "stack underflow" }.to_string()
        }
        InstrStop::StackOverflow => {
            if kind.is_parity() { "Out of stack" } else { "stack limit reached 1024 (1023)" }
                .to_string()
        }
        InstrStop::StateChangeDuringStaticCall | InstrStop::CallNotAllowedInsideStatic => {
            if kind.is_parity() { "Mutable Call In Static Context" } else { "write protection" }
                .to_string()
        }
        InstrStop::OutOfOffset => {
            if kind.is_parity() { "Out of bounds" } else { "return data out of bounds" }.to_string()
        }
        InstrStop::CreateContractSizeLimit => {
            if kind.is_parity() { "Out of gas" } else { "max code size exceeded" }.to_string()
        }
        InstrStop::CreateInitCodeSizeLimit => {
            if kind.is_parity() { "Out of gas" } else { "max initcode size exceeded" }.to_string()
        }
        InstrStop::CreateContractStartingWithEF => {
            if kind.is_parity() { "Invalid code" } else { "invalid code: must not begin with 0xef" }
                .to_string()
        }
        InstrStop::CreateCollision => if kind.is_parity() {
            "Contract address collision"
        } else {
            "contract address collision"
        }
        .to_string(),
        InstrStop::NonceOverflow => {
            if kind.is_parity() { "Nonce overflow" } else { "nonce uint64 overflow" }.to_string()
        }
        InstrStop::CallTooDeep => {
            if kind.is_parity() { "Max call depth exceeded" } else { "max call depth exceeded" }
                .to_string()
        }
        InstrStop::InvalidJump => {
            if kind.is_parity() { "Bad jump destination" } else { "invalid jump destination" }
                .to_string()
        }
        InstrStop::PrecompileError => {
            if kind.is_parity() { "Built-in failed" } else { "precompiled failed" }.to_string()
        }
        InstrStop::ReentrancySentryOOG => if kind.is_parity() {
            "Out of gas"
        } else {
            "out of gas: not enough gas for reentrancy sentry"
        }
        .to_string(),
        InstrStop::FatalExternalError => {
            if kind.is_parity() { "Fatal external error" } else { "fatal external error" }
                .to_string()
        }
        InstrStop::Reload => {
            if kind.is_parity() { "Reload" } else { "reload requested" }.to_string()
        }
        status => format!("{status:?}"),
    };

    Some(msg)
}

/// Formats memory data into a list of 32-byte hex-encoded chunks.
///
/// See: <https://github.com/ethereum/go-ethereum/blob/366d2169fbc0e0f803b68c042b77b6b480836dbc/eth/tracers/logger/logger.go#L450-L452>
pub(crate) fn convert_memory(data: &[u8]) -> Vec<String> {
    let mut memory = Vec::with_capacity(data.len().div_ceil(32));
    let (chunks, remainder) = data.as_chunks::<32>();
    for chunk in chunks {
        memory.push(hex::encode_prefixed(chunk));
    }
    if !remainder.is_empty() {
        memory.push(hex::encode_prefixed(B256::right_padding_from(remainder)));
    }
    memory
}

/// Loads the code for the given account from the account itself or the database
///
/// Returns None if the code hash is the KECCAK_EMPTY hash
#[inline]
pub(crate) fn load_account_code(
    db: &mut dyn DynDatabase,
    account: &AccountInfo,
) -> DbResult<Option<Bytes>> {
    if account.is_empty_code_hash() {
        return Ok(None);
    }
    if let Some(code) = &account.code {
        return Ok(Some(code.original_bytes()));
    }
    db.get_code_by_hash(&account.code_hash).map(|code| Some(code.original_bytes()))
}

/// Returns a non-empty revert reason if the output is a revert/error.
/// Follows Geth's UnpackRevert logic
/// <https://github.com/ethereum/go-ethereum/blob/4414e2833f92f437d0a68b53ed95ac5756a90a16/accounts/abi/abi.go#L278>.
#[inline]
pub(crate) fn maybe_revert_reason(output: &[u8]) -> Option<String> {
    match GenericRevertReason::decode(output)? {
        GenericRevertReason::ContractError(err) => {
            let reason = match err {
                // return the raw revert reason and don't use the revert's display message
                ContractError::Revert(revert) => revert.reason,
                // return as geth panic error string
                ContractError::Panic(panic) => panic.as_geth_str().to_string(),
                err => err.to_string(),
            };

            if reason.is_empty() || reason.trim_matches('\0').is_empty() {
                None
            } else {
                Some(reason)
            }
        }
        _ => None,
    }
}

/// Returns the [`TransactionInfo`] of a traced transaction.
pub(crate) fn transaction_info<T: EvmTypesHost>(
    tx_context: Option<&TransactionContext>,
    block_env: &BlockEnv<T>,
) -> TransactionInfo {
    #[allow(clippy::needless_update)]
    TransactionInfo {
        hash: tx_context.and_then(|c| c.tx_hash),
        index: tx_context.and_then(|c| c.tx_index.map(|i| i as u64)),
        block_hash: tx_context.and_then(|c| c.block_hash),
        block_number: Some(block_env.number.saturating_to()),
        base_fee: Some(block_env.basefee.saturating_to()),
        ..Default::default()
    }
}

/// Returns the gas cost of a step that stopped with `result`.
///
/// A step that ran out of gas costs the whole `gas_remaining` it started with, except the
/// reentrancy sentry, which rejects SSTORE before charging any gas and costs 0. Any other step
/// costs what it `charged`.
pub(crate) const fn step_cost(result: Result, gas_remaining: u64, charged: u64) -> u64 {
    match result {
        Err(InstrStop::ReentrancySentryOOG) => 0,
        Err(stop) if stop.is_out_of_gas() => gas_remaining,
        _ => charged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloy_sol_types::{GenericContractError, SolInterface};

    #[test]
    fn invalid_instruction_errors() {
        for (stop, geth, parity) in [
            (InstrStop::InvalidFEOpcode, "invalid opcode: INVALID", "Bad instruction"),
            (InstrStop::OpcodeNotFound, "invalid opcode", "Bad instruction"),
            (InstrStop::NotActivated, "invalid opcode", "Bad instruction"),
            (InstrStop::InvalidImmediateEncoding, "invalid opcode", "Bad instruction"),
        ] {
            assert_eq!(fmt_error_msg(stop, TraceStyle::Geth).as_deref(), Some(geth));
            assert_eq!(fmt_error_msg(stop, TraceStyle::Parity).as_deref(), Some(parity));
        }
    }

    #[test]
    fn memory_and_stack_errors() {
        for (stop, geth, parity) in [
            (InstrStop::MemoryOOG, "out of gas", "Out of gas"),
            (InstrStop::StackOverflow, "stack limit reached 1024 (1023)", "Out of stack"),
        ] {
            assert_eq!(fmt_error_msg(stop, TraceStyle::Geth).as_deref(), Some(geth));
            assert_eq!(fmt_error_msg(stop, TraceStyle::Parity).as_deref(), Some(parity));
        }
    }

    #[test]
    fn decode_revert_reason() {
        let err = GenericContractError::Revert("my revert".into());
        let encoded = err.abi_encode();
        let reason = maybe_revert_reason(&encoded).unwrap();
        assert_eq!(reason, "my revert");
    }

    // <https://etherscan.io/tx/0x105707c8e3b3675a8424a7b0820b271cbe394eaf4d5065b03c273298e3a81314>
    #[test]
    fn decode_revert_reason_with_error() {
        let err = hex!(
            "08c379a000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000024556e697377617056323a20494e53554646494349454e545f494e5055545f414d4f554e5400000000000000000000000000000000000000000000000000000080"
        );
        let reason = maybe_revert_reason(&err[..]).unwrap();
        assert_eq!(reason, "UniswapV2: INSUFFICIENT_INPUT_AMOUNT");
    }

    #[test]
    fn decode_revert_reason_with_null_bytes() {
        let empty_err = GenericContractError::Revert("".into());
        let encoded = empty_err.abi_encode();
        assert!(maybe_revert_reason(&encoded).is_none());

        let null_bytes_err =
            GenericContractError::Revert(String::from_utf8(vec![0u8; 32]).unwrap().into());
        let encoded = null_bytes_err.abi_encode();
        assert!(maybe_revert_reason(&encoded).is_none());
    }

    #[test]
    fn decode_revert_reason_with_invalid_selector() {
        // Test data that doesn't start with revert or panic selector
        let invalid_data = vec![0x12, 0x34, 0x56, 0x78]; // Invalid selector
        assert_eq!(
            maybe_revert_reason(&invalid_data),
            None,
            "Should return None for invalid selector"
        );

        // Test data too short
        let short_data = vec![0x08, 0xc3]; // Only 2 bytes
        assert_eq!(maybe_revert_reason(&short_data), None, "Should return None for data too short");

        // Test valid string but with proper selector validation
        let control_char_err = GenericContractError::Revert("\u{000f}.[l".into());
        let encoded = control_char_err.abi_encode();
        // This should now return the string since we're using Geth's validation logic
        assert_eq!(maybe_revert_reason(&encoded), Some("\u{000f}.[l".to_string()));

        // Test normal readable string
        let readable_err = GenericContractError::Revert("Normal error message".into());
        let encoded = readable_err.abi_encode();
        assert_eq!(maybe_revert_reason(&encoded), Some("Normal error message".to_string()));
    }

    #[test]
    fn decode_revert_reason_with_raw_string() {
        let non_readable_data = "\u{9a62}\u{0002}".as_bytes();
        assert_eq!(
            maybe_revert_reason(non_readable_data),
            None,
            "Should return None for raw strings"
        );
    }

    // <https://github.com/paradigmxyz/revm-inspectors/pull/353#issuecomment-36146608124>
    #[test]
    fn decode_string_revert() {
        let err = hex!(
            "0x08c379a0000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000214661696c656420746f2076657269667920424950333232207369676e617475726500000000000000000000000000000000000000000000000000000000000000"
        );
        let reason = maybe_revert_reason(&err[..]).unwrap();
        assert_eq!(reason, "Failed to verify BIP322 signature");
    }

    #[test]
    fn convert_memory_prefixes_and_zero_pads_chunks() {
        let data = (0u8..33).collect::<Vec<_>>();

        assert_eq!(
            convert_memory(&data),
            vec![
                "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_string(),
                "0x2000000000000000000000000000000000000000000000000000000000000000".to_string(),
            ]
        );
    }
}
