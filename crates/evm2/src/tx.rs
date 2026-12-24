//! Conversions from consensus transactions into the transaction type an EVM executes.

use crate::ethereum::TxEnvelope;
use alloy_consensus::{
    TxEip2930, TxEip4844, TxLegacy,
    transaction::{Recovered, Transaction},
};
use alloy_eips::{eip2718::WithEncoded, eip2930::AccessList};

/// Converts a recovered transaction into the configured transaction environment.
pub trait FromRecoveredTx<T> {
    /// Converts a recovered transaction into the configured transaction environment.
    fn from_recovered_tx(tx: Recovered<T>) -> Self;
}

impl<T> FromRecoveredTx<T> for TxEnvelope
where
    Self: From<T>,
{
    fn from_recovered_tx(tx: Recovered<T>) -> Self {
        tx.into_inner().into()
    }
}

impl<T, TxEnv> FromRecoveredTx<T> for Recovered<TxEnv>
where
    TxEnv: FromRecoveredTx<T>,
{
    fn from_recovered_tx(tx: Recovered<T>) -> Self {
        let signer = tx.signer();
        Self::new_unchecked(TxEnv::from_recovered_tx(tx), signer)
    }
}

/// Converts a recovered transaction with its encoded bytes into the configured transaction
/// environment.
pub trait FromTxWithEncoded<T>: FromRecoveredTx<T> {
    /// Converts a recovered transaction with its encoded bytes into the configured transaction
    /// environment.
    fn from_tx_with_encoded(tx: WithEncoded<Recovered<T>>) -> Self
    where
        Self: Sized,
    {
        Self::from_recovered_tx(tx.1)
    }
}

impl<T> FromTxWithEncoded<T> for TxEnvelope where Self: From<T> {}

impl<T, TxEnv> FromTxWithEncoded<T> for Recovered<TxEnv>
where
    TxEnv: FromTxWithEncoded<T>,
{
    fn from_tx_with_encoded(tx: WithEncoded<Recovered<T>>) -> Self {
        let signer = tx.1.signer();
        Self::new_unchecked(TxEnv::from_tx_with_encoded(tx), signer)
    }
}

/// Converts transaction wrappers into the configured transaction environment.
pub trait IntoTxEnv<TxEnv> {
    /// Converts this transaction wrapper into the configured transaction environment.
    fn into_tx_env(self) -> TxEnv;
}

impl<T, TxEnv> IntoTxEnv<TxEnv> for Recovered<T>
where
    TxEnv: FromRecoveredTx<T>,
{
    fn into_tx_env(self) -> TxEnv {
        TxEnv::from_recovered_tx(self)
    }
}

impl<T, TxEnv> IntoTxEnv<TxEnv> for WithEncoded<Recovered<T>>
where
    TxEnv: FromTxWithEncoded<T>,
{
    fn into_tx_env(self) -> TxEnv {
        TxEnv::from_tx_with_encoded(self)
    }
}

/// Transaction environment that can be adjusted in place, e.g. by RPC simulations that re-execute
/// a prepared transaction with a different gas limit or access list.
///
/// Implementations update the transaction fields only: values derived when the environment was
/// created (sender, recovered authorities, or other cached metadata) are preserved.
pub trait TransactionEnvMut: Transaction + Clone {
    /// Sets the gas limit.
    fn set_gas_limit(&mut self, gas_limit: u64);

    /// Sets the access list.
    fn set_access_list(&mut self, access_list: AccessList);
}

impl TransactionEnvMut for TxEnvelope {
    fn set_gas_limit(&mut self, gas_limit: u64) {
        match self {
            Self::Legacy(tx) => tx.gas_limit = gas_limit,
            Self::Eip2930(tx) => tx.gas_limit = gas_limit,
            Self::Eip1559(tx) => tx.gas_limit = gas_limit,
            Self::Eip4844(tx) => AsMut::<TxEip4844>::as_mut(tx).gas_limit = gas_limit,
            Self::Eip7702(tx) => tx.gas_limit = gas_limit,
        }
    }

    fn set_access_list(&mut self, access_list: AccessList) {
        match self {
            // Legacy transactions cannot carry an access list, so upgrade them to EIP-2930 like an
            // RPC request with an access list would be.
            Self::Legacy(tx) => {
                let TxLegacy { chain_id, nonce, gas_price, gas_limit, to, value, input } =
                    core::mem::take(tx);
                *self = Self::Eip2930(TxEip2930 {
                    chain_id: chain_id.unwrap_or_default(),
                    nonce,
                    gas_price,
                    gas_limit,
                    to,
                    value,
                    access_list,
                    input,
                });
            }
            Self::Eip2930(tx) => tx.access_list = access_list,
            Self::Eip1559(tx) => tx.access_list = access_list,
            Self::Eip4844(tx) => AsMut::<TxEip4844>::as_mut(tx).access_list = access_list,
            Self::Eip7702(tx) => tx.access_list = access_list,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloy_eips::eip2930::AccessListItem;
    use alloy_primitives::{Address, B256, Bytes, TxKind, U256};

    #[test]
    fn transaction_env_mut_upgrades_legacy_with_access_list() {
        let mut tx = TxEnvelope::Legacy(TxLegacy {
            chain_id: Some(1),
            nonce: 2,
            gas_price: 3,
            gas_limit: 4,
            to: TxKind::Call(Address::with_last_byte(5)),
            value: U256::from(6),
            input: Bytes::from_static(&[7]),
        });
        let access_list = AccessList(vec![AccessListItem {
            address: Address::with_last_byte(8),
            storage_keys: vec![B256::with_last_byte(9)],
        }]);

        tx.set_gas_limit(10);
        tx.set_access_list(access_list.clone());

        assert_eq!(
            tx,
            TxEnvelope::Eip2930(TxEip2930 {
                chain_id: 1,
                nonce: 2,
                gas_price: 3,
                gas_limit: 10,
                to: TxKind::Call(Address::with_last_byte(5)),
                value: U256::from(6),
                access_list,
                input: Bytes::from_static(&[7]),
            })
        );
    }
}
