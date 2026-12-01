use alloc::collections::BTreeSet;
use alloy_consensus::Transaction;
use alloy_eip2930::{AccessList, AccessListItem};
use alloy_primitives::{
    Address, B256, U256,
    map::{HashMap, HashSet},
};
use evm2::{
    Evm, EvmTypes, Inspector, InspectorConfig,
    evm::PrewarmSet,
    interpreter::{Interpreter, Message, MessageResult, op},
    utils::WordExt,
};

/// An [Inspector] that collects touched accounts and storage slots.
///
/// This can be used to construct an [AccessList] for a transaction via `eth_createAccessList`
#[derive(Debug, Default)]
pub struct AccessListInspector {
    /// Addresses that should be excluded from the final accesslist, other than precompiles
    excluded: HashSet<Address>,
    /// The warm precompile addresses, which are also excluded. After a precompile move these are
    /// the addresses from before the move, as in geth.
    precompiles: PrewarmSet,
    /// All addresses and touched slots
    touched_slots: HashMap<Address, BTreeSet<B256>>,
    /// Whether the seeded entries of excluded addresses were removed, which happens once, before
    /// the first top-level call.
    seeds_pruned: bool,
}

impl From<AccessList> for AccessListInspector {
    fn from(access_list: AccessList) -> Self {
        Self::new(access_list)
    }
}

impl AccessListInspector {
    /// Creates a new inspector instance
    ///
    /// The `access_list` is the provided access list from the call request
    pub fn new(access_list: AccessList) -> Self {
        let mut touched_slots = HashMap::<Address, BTreeSet<B256>>::default();
        for item in access_list.0 {
            touched_slots.entry(item.address).or_default().extend(item.storage_keys);
        }
        Self { touched_slots, ..Default::default() }
    }

    /// Excludes additional addresses from the final access list.
    ///
    /// The caller, callee and precompiles are excluded automatically; see
    /// [`Self::with_excluded_from_tx`] for the transaction-derived exclusions.
    pub fn with_excluded(mut self, addresses: impl IntoIterator<Item = Address>) -> Self {
        self.excluded.extend(addresses);
        self
    }

    /// Excludes the transaction's addresses from the final access list.
    ///
    /// 7702 authorities should be excluded because those get loaded anyway.
    /// `chain_id` is the configured execution chain ID used to validate those authorizations.
    pub fn with_excluded_from_tx(self, tx: &impl Transaction, chain_id: u64) -> Self {
        let Some(authorization_list) = tx.authorization_list() else { return self };
        let chain_id = U256::from(chain_id);
        let authorities = authorization_list.iter().filter_map(|authorization| {
            let auth_chain_id = authorization.chain_id();
            if !auth_chain_id.is_zero() && auth_chain_id != &chain_id {
                return None;
            }
            if authorization.nonce() == u64::MAX {
                return None;
            }
            authorization.recover_authority().ok()
        });
        self.with_excluded(authorities)
    }

    /// Returns the excluded addresses other than precompiles, which are excluded through
    /// [`PrecompileProvider::warm_addresses`](evm2::precompile::PrecompileProvider::warm_addresses).
    pub const fn excluded(&self) -> &HashSet<Address> {
        &self.excluded
    }

    /// Returns a reference to the map of addresses and their corresponding touched storage slots.
    pub const fn touched_slots(&self) -> &HashMap<Address, BTreeSet<B256>> {
        &self.touched_slots
    }

    /// Consumes the inspector and returns the map of addresses and their corresponding touched
    /// storage slots.
    pub fn into_touched_slots(self) -> HashMap<Address, BTreeSet<B256>> {
        self.touched_slots
    }

    /// Returns list of addresses and storage keys used by the transaction. It gives you the list of
    /// addresses and storage keys that were touched during execution.
    pub fn into_access_list(self) -> AccessList {
        let items = self.touched_slots.into_iter().map(|(address, slots)| AccessListItem {
            address,
            storage_keys: slots.into_iter().collect(),
        });
        let mut access_list = AccessList(items.collect());
        access_list.sort();
        access_list
    }

    /// Returns list of addresses and storage keys used by the transaction. It gives you the list of
    /// addresses and storage keys that were touched during execution.
    pub fn access_list(&self) -> AccessList {
        let items = self.touched_slots.iter().map(|(address, slots)| AccessListItem {
            address: *address,
            storage_keys: slots.iter().copied().collect(),
        });
        let mut access_list = AccessList(items.collect());
        access_list.sort();
        access_list
    }

    /// Collects addresses which should be excluded from the access list. Must be called before
    /// each top-level call.
    ///
    /// Those include caller, callee and precompiles. In a transaction with several top-level
    /// calls, such as an account-abstraction batch, entries touched by earlier calls are kept even
    /// if a later call targets their address.
    fn collect_excluded_addresses<T: EvmTypes>(&mut self, message: &Message<T>, host: &Evm<'_, T>) {
        self.excluded.extend([message.caller, message.destination]);
        self.precompiles.clear();
        host.precompiles().warm_addresses(&mut self.precompiles);
        if !self.seeds_pruned {
            self.seeds_pruned = true;
            // Remove seeded excluded entries; SLOAD/SSTORE can re-add slots accessed during
            // execution.
            let Self { excluded, precompiles, touched_slots, .. } = self;
            touched_slots
                .retain(|address, _| !excluded.contains(address) && !precompiles.is_warm(address));
        }
    }

    /// Returns whether `address` is excluded from the access list.
    fn is_excluded(&self, address: &Address) -> bool {
        self.excluded.contains(address) || self.precompiles.is_warm(address)
    }
}

impl<T: EvmTypes> Inspector<T> for AccessListInspector {
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::new().with_steps(
            [
                op::SLOAD,
                op::SSTORE,
                op::EXTCODECOPY,
                op::EXTCODEHASH,
                op::EXTCODESIZE,
                op::BALANCE,
                op::SELFDESTRUCT,
                op::DELEGATECALL,
                op::CALL,
                op::STATICCALL,
                op::CALLCODE,
            ]
            .into_iter()
            .collect(),
        )
    }

    fn step(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        match interp.opcode() {
            op::SLOAD | op::SSTORE => {
                if let Some([slot]) = interp.stack().peekn() {
                    let cur_contract = interp.message().destination;
                    self.touched_slots.entry(cur_contract).or_default().insert(B256::from(slot));
                }
            }
            op::EXTCODECOPY
            | op::EXTCODEHASH
            | op::EXTCODESIZE
            | op::BALANCE
            | op::SELFDESTRUCT => {
                if let Some([slot]) = interp.stack().peekn() {
                    let addr = slot.to_address();
                    if !self.is_excluded(&addr) {
                        self.touched_slots.entry(addr).or_default();
                    }
                }
            }
            op::DELEGATECALL | op::CALL | op::STATICCALL | op::CALLCODE => {
                // `go-ethereum` reads the target once five items are on the stack, even if the call
                // then underflows.
                if let Some([_, slot, _, _, _]) = interp.stack().peekn() {
                    let addr = slot.to_address();
                    if !self.is_excluded(&addr) {
                        self.touched_slots.entry(addr).or_default();
                    }
                }
            }
            _ => (),
        }
    }

    fn call(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        // At the top-level frame, fill the excluded addresses.
        if message.depth == 0 {
            self.collect_excluded_addresses(message, interp.host());
        }
        None
    }

    fn create(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        // At the top-level frame, fill the excluded addresses.
        if message.depth == 0 {
            self.collect_excluded_addresses(message, interp.host());
        }
        None
    }
}
