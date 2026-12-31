//! EVM configuration.

use crate::{
    Evm, EvmFeatures, ExecutionError, OpcodeConfig, OpcodeView, SpecId,
    ethereum::TxEnvelope,
    evm::StateCheckpoint,
    interpreter::{
        Host, InstrStop, Message, MessageResult,
        dispatch::{ConfigInstrTables, InstrTable, SelectorInstrTables, SxTable},
    },
    tier::{Policy, TierConfig},
    version::Version,
};
use alloy_primitives::{Address, Bytes};
use core::fmt::Debug;
use derive_where::derive_where;

#[cfg(dispatch_match)]
use crate::interpreter::dispatch::{BaseMatchLoops, BaseSxMatchLoops, MatchLoop};

/// Runtime EVM type family.
///
/// Defines the concrete host, transaction, runtime spec-id, and config selector types used by an
/// EVM instance. The runtime spec-id can be a custom type, but each value must map to the base
/// `SpecId` whose rules it inherits.
// TODO: Custom hosts aren't that well supported yet.
#[doc(hidden)]
pub trait EvmTypesHost: Sized + 'static {
    /// Configuration selector used by this EVM.
    type ConfigSelector: EvmConfigSelector<Self>;

    /// Runtime specification ID accepted by this EVM.
    ///
    /// Custom EVMs may use their own ID type, but every value must map to a base `SpecId`.
    type SpecId: Copy + Into<SpecId>;

    /// Transaction type handled by this EVM.
    type Tx;

    /// EVM instance-specific extension state.
    type EvmExt;

    /// Extra data stored in frame messages.
    type MessageExt: Clone + Debug + Default;

    /// Extra data stored in message execution results.
    type MessageResultExt: Clone + Debug + Default;

    /// Extra data stored in transaction environments.
    type TxEnvExt: Clone + Debug + Default;

    /// Extra data stored in transaction execution results.
    type TxResultExt: Clone + Debug + Default;

    /// Extra data stored in block environments.
    type BlockEnvExt: Copy + Debug + Default;

    /// Host type used by this EVM.
    type Host<'a>: Host<Self> + ?Sized;

    /// The match loops of the base configs, built once in the crate that defines the types.
    ///
    /// Not public API: only `evm2` sets it, for `BaseEvmTypes`, so that the crates that use those
    /// types link to its loops. Implementors must not override it.
    #[cfg(dispatch_match)]
    #[doc(hidden)]
    const BASE_MATCH_LOOPS: Option<[MatchLoop<Self>; SpecId::COUNT]> = None;

    /// The match loops with superinstructions of the base configs, as [`Self::BASE_MATCH_LOOPS`].
    #[cfg(dispatch_match)]
    #[doc(hidden)]
    const BASE_SX_MATCH_LOOPS: Option<[MatchLoop<Self>; SpecId::COUNT]> = None;

    /// Enables [`Self::before_message`], [`Self::message_start`] and [`Self::message_end`].
    const MESSAGE_HOOKS: bool = false;

    /// Checks a dispatched message after inspector edits, before frame setup.
    /// Opcode-level checks, such as EIP-8037 create prechecks, run first.
    ///
    /// Halted messages and inspector replacements skip this hook. Returning `Some(data)`
    /// reverts with that data and all forwarded gas, skipping setup and both start/end hooks.
    /// The inspector still sees the revert. An execution error aborts the transaction.
    ///
    /// This runs outside the message checkpoint. Accesses belong to the caller; do not write
    /// state here expecting it to roll back with the message.
    #[inline(always)]
    fn before_message(
        _host: &mut Self::Host<'_>,
        _message: &Message<Self>,
    ) -> Result<Option<Bytes>, ExecutionError> {
        Ok(None)
    }

    /// Called once a message's value transfer or account creation is done, right before its code
    /// or precompile runs. Journal entries before `checkpoint` belong to the caller.
    ///
    /// Returning `Some(stop)` fails the message without running it and rolls its state back to
    /// `checkpoint`; [`Self::message_end`] still runs. `stop` must be a revert or a halt other
    /// than [`InstrStop::FatalExternalError`]; return an [`ExecutionError`] to abort instead.
    ///
    /// Called by [`Evm`] only, when [`Self::MESSAGE_HOOKS`] is set. Not called for a message that
    /// fails before or during setup, is replaced by a halted result, or is replaced by an
    /// inspector's `call` or `create`.
    #[inline(always)]
    fn message_start(
        _host: &mut Self::Host<'_>,
        _message: &Message<Self>,
        _checkpoint: &StateCheckpoint,
    ) -> Result<Option<InstrStop>, ExecutionError> {
        Ok(None)
    }

    /// Called with the final result of a message that ran [`Self::message_start`], before the
    /// inspector's `call_end` or `create_end`. Not called if executing the message, or
    /// [`Self::message_start`], returns an [`ExecutionError`].
    ///
    /// Returning `Some(stop)` fails a successful message, rolling its state back to `checkpoint`
    /// and clearing its output. `stop` follows the rules of [`Self::message_start`]. Must return
    /// `None` for a message that already failed. State changes made by either hook are rolled back
    /// via [`State::rollback`](crate::evm::State::rollback) when the message fails (before any
    /// inspector override in `call_end` or `create_end`).
    #[inline(always)]
    fn message_end(
        _host: &mut Self::Host<'_>,
        _message: &Message<Self>,
        _checkpoint: &StateCheckpoint,
        _result: &MessageResult<Self>,
    ) -> Result<Option<InstrStop>, ExecutionError> {
        Ok(None)
    }

    /// Tells whether an EIP-7702 delegation to `target` resolves to empty code.
    ///
    /// The EVM calls this wherever it replaces a delegated account's code with the code of its
    /// delegation target: the transaction's top-level call and the `CALL`, `CALLCODE`,
    /// `DELEGATECALL` and `STATICCALL` opcodes, only while [`EvmFeatures::EIP7702`] is active.
    /// `true` makes the frame run empty code instead of the code of `target`. The access of
    /// `target`, with its warm or cold gas, is charged either way, and opcodes that read the raw
    /// code of the delegated account, such as `EXTCODESIZE`, are unaffected.
    ///
    /// The default returns `false`: the frame runs the code of `target`. A chain overrides this
    /// when delegating to some addresses, such as its precompiles, must not run their code.
    #[inline]
    fn delegation_resolves_to_empty_code(_evm: &Evm<'_, Self>, _target: &Address) -> bool {
        false
    }

    /// Validates the code that a create message returns, before the EVM deploys it.
    ///
    /// The EVM calls this for each create message whose initcode returns successfully, after the
    /// code size check of [`EvmFeatures::CODE_SIZE_CHECK`] and before charging the code deposit.
    /// `Ok(())` lets the creation go on. `Err(stop)` fails it with `stop`: the creation reverts its
    /// state changes and deploys nothing, and as for every exceptional halt, a halting `stop`
    /// consumes the message's gas. A fatal `stop`, such as [`InstrStop::FatalExternalError`], is
    /// not a failed creation: it ends the create message with that stop, and a create opcode
    /// propagates it to its own frame instead of pushing 0, as for a fatal stop from an
    /// instruction.
    ///
    /// The default implements EIP-3541: while [`EvmFeatures::EIP3541`] is active, code starting
    /// with `0xEF` fails with [`InstrStop::CreateContractStartingWithEF`]. A chain that deploys
    /// other `0xEF` code, such as the programs of another VM, overrides this; an override that
    /// keeps rejecting the rest must check [`EvmFeatures::EIP3541`] itself.
    #[inline]
    fn validate_deployed_code(evm: &Evm<'_, Self>, code: &[u8]) -> Result<(), InstrStop> {
        if evm.features.contains(EvmFeatures::EIP3541) && code.first() == Some(&0xef) {
            return Err(InstrStop::CreateContractStartingWithEF);
        }
        Ok(())
    }

    /// Tells whether `SELFDESTRUCT` reverts in a frame acting for `contract`.
    ///
    /// The EVM calls this from `SELFDESTRUCT` after the opcode is charged, including its cold
    /// access and new account gas. `true` reverts the frame without return data, keeping its gas
    /// left, so the self-destruction and the balance transfer are undone. An error fails the
    /// execution.
    ///
    /// The default returns `false`: the opcode self-destructs. A chain overrides this when some
    /// accounts, such as the programs of another VM, must not self-destruct.
    #[inline]
    fn selfdestruct_reverts(
        _evm: &mut Evm<'_, Self>,
        _contract: &Address,
    ) -> Result<bool, crate::DatabaseError> {
        Ok(false)
    }
}

/// Runtime EVM type family whose host is [`Evm`] for every stored-object lifetime.
pub trait EvmTypes: for<'a> EvmTypesHost<Host<'a> = Evm<'a, Self>> {}

impl<T> EvmTypes for T where for<'a> T: EvmTypesHost<Host<'a> = Evm<'a, T>> {}

/// Compile-time EVM table configuration.
///
/// Names the inherited base `SpecId` and the type-specific `OpcodeConfig` needed to build a
/// dispatch table. Custom configs are modeled as overlays on a base spec, not as new base specs.
pub trait EvmConfig<T: EvmTypesHost> {
    /// Inherited base specification ID.
    const BASE_SPEC_ID: SpecId;

    /// Active type-specific opcode config.
    const OPCODE_CONFIG: &'static OpcodeConfig<T>;
}

/// Runtime EVM config selector.
///
/// Maps a runtime spec-id value accepted by `EvmTypesHost` to the `ExecutionConfig` that the EVM
/// and interpreter use. Custom selectors can choose different configs for runtime IDs that share
/// the same inherited base `SpecId`, while base selectors use `u32::MAX` as the custom-spec
/// sentinel.
pub trait EvmConfigSelector<T: EvmTypesHost>: Sized {
    /// Concrete EVM configuration for a base specification ID and custom specification ID.
    ///
    /// `BASE_SPEC_ID` is always a `crate::SpecId` discriminant, even when `T::SpecId` is a custom
    /// runtime ID type. `CUSTOM_SPEC_ID` is a selector-specific `u32` discriminant; `u32::MAX`
    /// represents the base table inherited from `BASE_SPEC_ID`.
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32>: EvmConfig<T>;

    /// Returns the selected execution config for `spec_id`.
    fn execution_config(spec_id: T::SpecId) -> ExecutionConfig<T>;
}

pub(crate) struct SelectorOpcodeConfig<T, F, const CUSTOM_SPEC_ID: u32>(
    core::marker::PhantomData<fn() -> (T, F)>,
);

impl<T, F, const CUSTOM_SPEC_ID: u32> SelectorOpcodeConfig<T, F, CUSTOM_SPEC_ID>
where
    T: EvmTypesHost,
    F: EvmConfigSelector<T>,
{
    pub(crate) const OPCODE_CONFIG: &'static [&'static OpcodeConfig<T>; SpecId::COUNT] =
        &selector_opcode_config::<T, F, CUSTOM_SPEC_ID>();
}

const fn selector_opcode_config<T, F, const CUSTOM_SPEC_ID: u32>()
-> [&'static OpcodeConfig<T>; SpecId::COUNT]
where
    T: EvmTypesHost,
    F: EvmConfigSelector<T>,
{
    macro_rules! opcode_config {
        ([$evm_types:ty, $selector:ty] $($spec:ident $name:ident,)*) => {
            [
                $(
                    <<$selector as EvmConfigSelector<$evm_types>>::Config<
                        { SpecId::$spec as u32 },
                        CUSTOM_SPEC_ID,
                    > as EvmConfig<$evm_types>>::OPCODE_CONFIG,
                )*
            ]
        };
    }

    crate::for_each_spec!([T, F] opcode_config)
}

/// Selected execution configuration.
///
/// Bundles the active runtime `Version` with the finalized instruction dispatch table selected for
/// an EVM instance. The interpreter reads it from the host when it runs.
#[derive_where(Clone, Debug)]
pub struct ExecutionConfig<T: EvmTypesHost> {
    base_spec_id: SpecId,
    pub(crate) version: Version,
    #[derive_where(skip)]
    opcode_config: &'static OpcodeConfig<T>,
    #[derive_where(skip)]
    pub(crate) instructions: &'static InstrTable<T>,
    #[cfg(tco)]
    #[derive_where(skip)]
    pub(crate) inspect_instructions: &'static InstrTable<T>,
    #[cfg(dispatch_match)]
    #[derive_where(skip)]
    pub(crate) match_loop: MatchLoop<T>,
    /// The match loop of frames that run superinstructions.
    #[cfg(dispatch_match)]
    #[derive_where(skip)]
    pub(crate) sx_match_loop: MatchLoop<T>,
    pub(crate) tier: Policy,
    /// The dispatch table with superinstructions, if any apply to this config.
    #[derive_where(skip)]
    sx: Option<&'static SxTable<T>>,
}

impl<T: EvmTypesHost> ExecutionConfig<T> {
    /// Creates an execution config for a base `SpecId` through selector `F`.
    ///
    /// This uses the selector's base inherited tables by passing `u32::MAX` as the custom-spec
    /// sentinel.
    #[cfg(test)]
    #[inline]
    pub(crate) const fn for_base_spec<F: EvmConfigSelector<T>>(base_spec_id: SpecId) -> Self {
        Self::for_custom_spec::<F, { u32::MAX }>(base_spec_id)
    }

    /// Creates an execution config for selector custom spec `CUSTOM_SPEC_ID` and base `SpecId`.
    #[cfg(test)]
    #[inline]
    pub(crate) const fn for_custom_spec<F: EvmConfigSelector<T>, const CUSTOM_SPEC_ID: u32>(
        base_spec_id: SpecId,
    ) -> Self {
        Self::for_selector::<F, CUSTOM_SPEC_ID>(
            base_spec_id,
            #[cfg(dispatch_match)]
            SelectorInstrTables::<T, F, CUSTOM_SPEC_ID>::MATCH_LOOPS[base_spec_id as usize],
            #[cfg(dispatch_match)]
            SelectorInstrTables::<T, F, CUSTOM_SPEC_ID>::SX_MATCH_LOOPS[base_spec_id as usize],
        )
    }

    /// Creates an execution config for a base `SpecId` through [`BaseEvmConfigSelector`].
    ///
    /// Only this selector uses the shared match loops of [`BaseMatchLoops`].
    #[inline]
    pub(crate) const fn for_base_selector(base_spec_id: SpecId) -> Self {
        Self::for_selector::<BaseEvmConfigSelector, { u32::MAX }>(
            base_spec_id,
            #[cfg(dispatch_match)]
            BaseMatchLoops::<T>::LOOPS[base_spec_id as usize],
            #[cfg(dispatch_match)]
            BaseSxMatchLoops::<T>::LOOPS[base_spec_id as usize],
        )
    }

    #[inline]
    const fn for_selector<F: EvmConfigSelector<T>, const CUSTOM_SPEC_ID: u32>(
        base_spec_id: SpecId,
        #[cfg(dispatch_match)] match_loop: MatchLoop<T>,
        #[cfg(dispatch_match)] sx_match_loop: MatchLoop<T>,
    ) -> Self {
        let i = base_spec_id as usize;
        let opcode_config = SelectorOpcodeConfig::<T, F, CUSTOM_SPEC_ID>::OPCODE_CONFIG[i];
        Self {
            base_spec_id,
            version: Version::new(base_spec_id),
            opcode_config,
            instructions: SelectorInstrTables::<T, F, CUSTOM_SPEC_ID>::INSTRUCTIONS[i],
            #[cfg(tco)]
            inspect_instructions: SelectorInstrTables::<T, F, CUSTOM_SPEC_ID>::INSPECT_INSTRUCTIONS
                [i],
            #[cfg(dispatch_match)]
            match_loop,
            #[cfg(dispatch_match)]
            sx_match_loop,
            tier: Policy::new(TierConfig::reth(), opcode_config),
            sx: SelectorInstrTables::<T, F, CUSTOM_SPEC_ID>::SX[i],
        }
    }

    /// Creates an execution config for concrete EVM configuration `C`.
    #[inline]
    pub const fn for_config<C: EvmConfig<T>>() -> Self {
        let base_spec_id = C::BASE_SPEC_ID;
        Self {
            base_spec_id,
            version: Version::new(base_spec_id),
            opcode_config: C::OPCODE_CONFIG,
            instructions: ConfigInstrTables::<T, C>::INSTRUCTIONS,
            #[cfg(tco)]
            inspect_instructions: ConfigInstrTables::<T, C>::INSPECT_INSTRUCTIONS,
            #[cfg(dispatch_match)]
            match_loop: ConfigInstrTables::<T, C>::MATCH_LOOP,
            #[cfg(dispatch_match)]
            sx_match_loop: ConfigInstrTables::<T, C>::SX_MATCH_LOOP,
            tier: Policy::new(TierConfig::reth(), C::OPCODE_CONFIG),
            sx: ConfigInstrTables::<T, C>::SX,
        }
    }

    /// Creates an execution config for `spec_id` with dynamic runtime version data.
    #[inline]
    pub fn for_spec_and_version(spec_id: T::SpecId, version: Version) -> Self {
        let config = <T::ConfigSelector as EvmConfigSelector<T>>::execution_config(spec_id);
        assert_eq!(spec_id.into(), config.base_spec_id, "execution config spec mismatch");
        config.with_version(version)
    }

    /// Replaces the runtime version data while keeping the same dispatch table.
    ///
    /// Clamps [`Version::memory_limit`] to [`u32::MAX`].
    ///
    /// # Panics
    ///
    /// Panics if `version` is invalid; see [`Version::assert_valid`].
    #[inline]
    pub const fn with_version(mut self, mut version: Version) -> Self {
        version.assert_valid();
        if version.memory_limit > u32::MAX as u64 {
            version.memory_limit = u32::MAX as u64;
        }
        self.version = version;
        self
    }

    /// Sets the [`TierConfig`] that decides when bytecode moves up the tiers.
    ///
    /// The default is [`TierConfig::default`]. A JIT runner set on the [`Evm`] replaces it with
    /// the config the runner was built with.
    #[inline]
    pub const fn with_tier(mut self, tier: TierConfig) -> Self {
        self.tier = Policy::new(tier, self.opcode_config);
        self
    }

    /// Returns the thresholds at which bytecode moves up the tiers.
    #[inline]
    pub const fn tier_config(&self) -> &TierConfig {
        &self.tier.config
    }

    /// Returns the table with superinstructions, if frames of this config run them.
    #[inline]
    pub(crate) const fn sx_table(&self) -> Option<&'static SxTable<T>> {
        if self.tier.superinstructions() { self.sx } else { None }
    }

    /// Returns the active base specification ID.
    #[inline]
    pub const fn base_spec_id(&self) -> SpecId {
        self.base_spec_id
    }

    /// Returns the active EVM version.
    #[inline]
    pub const fn version(&self) -> &Version {
        &self.version
    }

    /// Returns the active opcode config.
    #[inline]
    pub const fn opcode_config(&self) -> &'static OpcodeConfig<T> {
        self.opcode_config
    }

    /// Returns whether the opcode config matches the base table for
    /// [`base_spec_id`](Self::base_spec_id).
    pub fn has_base_opcode_table(&self) -> bool {
        self.opcode_config.same_table(OpcodeConfig::base_for_spec(self.base_spec_id))
    }

    /// Returns a type-independent view of the opcode config, compared with the base table of the
    /// spec it started from.
    ///
    /// A config that started from another spec than [`base_spec_id`](Self::base_spec_id) cannot be
    /// compared opcode by opcode, so every defined opcode counts as changed.
    pub fn opcode_view(&self) -> OpcodeView {
        let origin = self.opcode_config.origin_spec();
        self.opcode_config
            .view((origin == self.base_spec_id).then(|| OpcodeConfig::base_for_spec(origin)))
    }
}

/// Base EVM types.
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub struct BaseEvmTypes(());

impl EvmTypesHost for BaseEvmTypes {
    type ConfigSelector = BaseEvmConfigSelector;
    type SpecId = SpecId;
    type Tx = TxEnvelope;
    type EvmExt = ();
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = ();
    type BlockEnvExt = ();
    type Host<'a> = Evm<'a, Self>;

    #[cfg(dispatch_match)]
    const BASE_MATCH_LOOPS: Option<[MatchLoop<Self>; SpecId::COUNT]> =
        Some(crate::interpreter::dispatch::base_match_loops::all());

    #[cfg(dispatch_match)]
    const BASE_SX_MATCH_LOOPS: Option<[MatchLoop<Self>; SpecId::COUNT]> =
        Some(crate::interpreter::dispatch::base_sx_match_loops::all());
}

/// Base EVM configuration for an inherited base specification ID.
///
/// `BASE_SPEC_ID` is the raw discriminant of `crate::SpecId`, not a custom runtime spec-id value.
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub struct BaseEvmConfig<const BASE_SPEC_ID: u32>(());

impl<T: EvmTypesHost, const BASE_SPEC_ID: u32> EvmConfig<T> for BaseEvmConfig<BASE_SPEC_ID> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(BASE_SPEC_ID).expect("invalid spec id");
    const OPCODE_CONFIG: &'static OpcodeConfig<T> = &OpcodeConfig::<T>::base::<Self>();
}

/// Base EVM config selector.
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub struct BaseEvmConfigSelector(());

impl<T: EvmTypesHost> EvmConfigSelector<T> for BaseEvmConfigSelector {
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = BaseEvmConfig<BASE_SPEC_ID>;

    fn execution_config(spec_id: T::SpecId) -> ExecutionConfig<T> {
        ExecutionConfig::for_base_selector(spec_id.into())
    }
}
