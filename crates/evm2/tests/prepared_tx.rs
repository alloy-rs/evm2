//! Prepared transaction state is accessible to external handlers.

use alloy_primitives::{Address, U256};
use evm2::ethereum::PreparedTx;

#[test]
fn construct_and_destructure_prepared_tx() {
    let prepared = PreparedTx {
        caller: Address::repeat_byte(0x11),
        gas_price: U256::from(7),
        intrinsic: 21_000,
        initial_state_gas: 2_400,
        floor_gas: 22_000,
        sender_nonce: 3,
    };

    let PreparedTx { caller, gas_price, intrinsic, initial_state_gas, floor_gas, sender_nonce } =
        prepared;

    assert_eq!(caller, Address::repeat_byte(0x11));
    assert_eq!(gas_price, U256::from(7));
    assert_eq!(intrinsic, 21_000);
    assert_eq!(initial_state_gas, 2_400);
    assert_eq!(floor_gas, 22_000);
    assert_eq!(sender_nonce, 3);
}
