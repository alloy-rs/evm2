//! Instruction dispatch tables.

use crate::{
    BaseEvmConfigSelector, EvmConfig, EvmConfigSelector, EvmTypesHost, OpcodeConfig,
    evm::config::SelectorOpcodeConfig,
    interpreter::{Interpreter, InterpreterState, Pc, RawStack, op},
    trustme,
};

#[cfg(dispatch_match)]
use crate::{BaseEvmConfig, BaseEvmTypes, interpreter::InstrStop};

macro_rules! for_each_opcode_value {
    ($m:ident) => {
        $m! {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
            0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
            0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
            0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
            0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
            0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
            0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
            0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
            0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
            0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
            0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
            0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
            0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
            0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
            0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
            0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
            0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
            0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7,
            0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
            0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7,
            0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
            0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7,
            0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF,
        }
    };
}

use crate::interpreter::sx::{self, SxConfig};

core::cfg_select! {
    tco => {
        mod tco;
        use tco as imp;
    }
    _ => {
        mod table;
        use table as imp;
    }
}

#[cfg(dispatch_match)]
pub(crate) use imp::MatchLoop;
pub(in crate::interpreter) use imp::run;

#[inline(always)]
fn run_state<'a, 'frame, 'host, T: EvmTypesHost>(
    interpreter: &'a mut Interpreter<'frame, 'host, T>,
) -> (&'a mut InterpreterState<'frame, 'host, T>, Pc, RawStack<'a>) {
    let pc = Pc::new(interpreter.pc);
    let stack = RawStack::new(&raw mut *interpreter.stack, interpreter.stack_len);
    // SAFETY: Only the active interpreter lifetime is erased; this stays as a raw pointer so
    // the dispatch loop does not create an extra `&mut` alias for `interpreter`.
    let raw =
        unsafe { trustme::decouple_lt_mut_ptr(interpreter as *mut Interpreter<'frame, 'host, T>) };
    // SAFETY: Instruction methods must not access the stack through `InterpreterState` while
    // the separate stack view is live.
    let state = InterpreterState::wrap_mut(unsafe { &mut *raw });
    (state, pc, stack)
}

#[inline(always)]
const fn inc_pc(pc: &mut Pc, op: u8) {
    unsafe { pc.advance_unchecked(instruction_len(op)) };
}

#[inline(always)]
pub(crate) const fn instruction_len(op: u8) -> usize {
    match op {
        op::JUMP | op::JUMPI => 0, // Set inside.
        op::PUSH1..=op::PUSH32 => (op - op::PUSH1 + 2) as usize,
        op::DUPN | op::SWAPN | op::EXCHANGE => 2,
        _ => 1,
    }
}

/// Instruction dispatch table.
pub(crate) type InstrTable<T> = imp::RawInstrTable<T>;

/// Returns the handler of opcode `OP`. Only the tail-call handlers run the step hooks, so only
/// they depend on the inspect mode.
const fn handler<T, C, M, const OP: u8>() -> imp::RawInstrFn<T>
where
    T: EvmTypesHost,
    C: EvmConfig<T>,
    M: InspectMode<T>,
{
    core::cfg_select! {
        tco => imp::dispatch::<T, C, M, OP> as imp::RawInstrFn<T>,
        _ => imp::dispatch::<T, C, OP> as imp::RawInstrFn<T>,
    }
}

const fn make_table<T, C, M>(
    previous: Option<&InstrTable<T>>,
    previous_opcode_config: Option<&OpcodeConfig<T>>,
) -> InstrTable<T>
where
    T: EvmTypesHost,
    C: EvmConfig<T>,
    M: InspectMode<T>,
{
    let mut table = match previous {
        Some(previous) => *previous,
        None => [handler::<T, C, M, { op::INVALID }>(); 256],
    };
    let vt = C::OPCODE_CONFIG;

    macro_rules! assign_instruction_table_entries {
        ($($op:literal,)*) => {
            $(
                if instruction_changed(vt, previous_opcode_config, $op) && !vt.is_unknown_opcode($op) {
                    table[$op] = handler::<T, C, M, $op>();
                }
            )*
        };
    }

    for_each_opcode_value!(assign_instruction_table_entries);

    table
}

/// The dispatch table of each spec of selector `F` in mode `M`.
///
/// A spec whose opcode revisions equal its predecessor's reuses the predecessor's table: the
/// table would copy every entry of it.
struct SelectorSpecTables<T, F, M, const CUSTOM_SPEC_ID: u32>(
    core::marker::PhantomData<fn() -> (T, F)>,
    core::marker::PhantomData<fn() -> M>,
);

macro_rules! selector_spec_tables {
    ([$($extra:tt)*] $($spec:ident $name:ident,)*) => {
        #[allow(non_upper_case_globals)]
        impl<T, F, M, const CUSTOM_SPEC_ID: u32> SelectorSpecTables<T, F, M, CUSTOM_SPEC_ID>
        where
            T: EvmTypesHost,
            F: EvmConfigSelector<T>,
            M: InspectMode<T>,
        {
            selector_spec_tables!(@first $($spec $name,)*);

            const TABLES: [&'static InstrTable<T>; crate::SpecId::COUNT] = [$(Self::$name,)*];
        }
    };
    (@first $spec:ident $name:ident, $($rest:ident $rest_name:ident,)*) => {
        const $name: &'static InstrTable<T> = &make_table::<
            T,
            F::Config<{ crate::SpecId::$spec as u32 }, CUSTOM_SPEC_ID>,
            M,
        >(None, None);
        selector_spec_tables!(@next $name; $($rest $rest_name,)*);
    };
    (@next $previous:ident;) => {};
    (@next $previous:ident; $spec:ident $name:ident, $($rest:ident $rest_name:ident,)*) => {
        const $name: &'static InstrTable<T> = {
            let configs = SelectorOpcodeConfig::<T, F, CUSTOM_SPEC_ID>::OPCODE_CONFIG;
            let (config, previous_config) = (
                configs[crate::SpecId::$spec as usize],
                configs[crate::SpecId::$spec as usize - 1],
            );
            if config.same_revisions(previous_config) {
                Self::$previous
            } else {
                &make_table::<
                    T,
                    F::Config<{ crate::SpecId::$spec as u32 }, CUSTOM_SPEC_ID>,
                    M,
                >(Some(Self::$previous), Some(previous_config))
            }
        };
        selector_spec_tables!(@next $name; $($rest $rest_name,)*);
    };
}

crate::for_each_spec!([] selector_spec_tables);

/// Returns the match loop of each spec of selector `F`, one per spec.
#[cfg(dispatch_match)]
const fn make_selector_match_loops<T, F, const CUSTOM_SPEC_ID: u32>()
-> [MatchLoop<T>; crate::SpecId::COUNT]
where
    T: EvmTypesHost,
    F: EvmConfigSelector<T>,
{
    macro_rules! make_selector_match_loops {
        ([$($extra:tt)*] $($spec:ident $name:ident,)*) => {
            [$(
                imp::loops::$name::run::<T, F::Config<{ crate::SpecId::$spec as u32 }, CUSTOM_SPEC_ID>>
                    as MatchLoop<T>,
            )*]
        };
    }

    crate::for_each_spec!([] make_selector_match_loops)
}

/// Returns the match loop with superinstructions of each spec of selector `F`.
#[cfg(dispatch_match)]
const fn make_selector_sx_match_loops<T, F, const CUSTOM_SPEC_ID: u32>()
-> [MatchLoop<T>; crate::SpecId::COUNT]
where
    T: EvmTypesHost,
    F: EvmConfigSelector<T>,
{
    macro_rules! make_selector_sx_match_loops {
        ([$($extra:tt)*] $($spec:ident $name:ident,)*) => {
            [$(
                imp::loops::$name::run::<
                    T,
                    SxConfig<F::Config<{ crate::SpecId::$spec as u32 }, CUSTOM_SPEC_ID>>,
                > as MatchLoop<T>,
            )*]
        };
    }

    crate::for_each_spec!([] make_selector_sx_match_loops)
}

/// The match loops of the base configs for [`BaseEvmTypes`].
///
/// The loops are instantiated here, inside non-generic functions, so that the crates that use the
/// base types link to these copies instead of instantiating the loops themselves. The functions
/// need not be public: the `evm2-cli` binary holds no copy of the loops with either visibility.
#[cfg(dispatch_match)]
pub(crate) mod base_match_loops {
    use super::*;

    macro_rules! base_match_loops {
        ([$($extra:tt)*] $($spec:ident $name:ident,)*) => {
            $(
                /// Runs a frame without opcode step hooks to its stop or config reload.
                ///
                /// # Safety
                ///
                /// The interpreter must be prepared for a run, with its host and bytecode set, and
                /// its message must use this spec.
                #[inline(never)]
                pub(crate) unsafe fn $name(
                    interpreter: &mut Interpreter<'_, '_, BaseEvmTypes>,
                ) -> InstrStop {
                    // A spec that shares its predecessor's loop never uses its own.
                    if const { shares_loop(crate::SpecId::$spec as usize) } {
                        unreachable!()
                    }
                    // SAFETY: The caller upholds the contract of this function.
                    unsafe {
                        imp::loops::$name::run::<
                            BaseEvmTypes,
                            BaseEvmConfig<{ crate::SpecId::$spec as u32 }>,
                        >(interpreter)
                    }
                }
            )*

            /// Returns the loop of each base spec.
            pub(crate) const fn all() -> [MatchLoop<BaseEvmTypes>; crate::SpecId::COUNT] {
                share_equal_loops(
                    SelectorOpcodeConfig::<BaseEvmTypes, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG,
                    [$($name as MatchLoop<BaseEvmTypes>,)*],
                )
            }
        };
    }

    crate::for_each_spec!([] base_match_loops);
}

/// The match loops with superinstructions of the base configs for [`BaseEvmTypes`], instantiated
/// here for the reason of [`base_match_loops`].
#[cfg(dispatch_match)]
pub(crate) mod base_sx_match_loops {
    use super::*;

    macro_rules! base_sx_match_loops {
        ([$($extra:tt)*] $($spec:ident $name:ident,)*) => {
            $(
                /// Runs a frame without an inspector to its stop.
                ///
                /// # Safety
                ///
                /// The interpreter must be prepared for a run, with its host and bytecode set, and
                /// its message must use this spec.
                #[inline(never)]
                pub(crate) unsafe fn $name(
                    interpreter: &mut Interpreter<'_, '_, BaseEvmTypes>,
                ) -> InstrStop {
                    // A spec that shares its predecessor's loop never uses its own.
                    if const { shares_loop(crate::SpecId::$spec as usize) } {
                        unreachable!()
                    }
                    // SAFETY: The caller upholds the contract of this function.
                    unsafe {
                        imp::loops::$name::run::<
                            BaseEvmTypes,
                            SxConfig<BaseEvmConfig<{ crate::SpecId::$spec as u32 }>>,
                        >(interpreter)
                    }
                }
            )*

            /// Returns the loop with superinstructions of each base spec.
            pub(crate) const fn all() -> [MatchLoop<BaseEvmTypes>; crate::SpecId::COUNT] {
                share_equal_loops(
                    SelectorOpcodeConfig::<BaseEvmTypes, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG,
                    [$($name as MatchLoop<BaseEvmTypes>,)*],
                )
            }
        };
    }

    crate::for_each_spec!([] base_sx_match_loops);
}

/// Returns whether the base spec `i` shares the loop of spec `i - 1`.
#[cfg(dispatch_match)]
const fn shares_loop(i: usize) -> bool {
    let configs =
        SelectorOpcodeConfig::<BaseEvmTypes, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG;
    i > 0 && configs[i].same_revisions(configs[i - 1])
}

/// Makes each spec whose opcode config equals its predecessor's use the predecessor's loop.
#[cfg(dispatch_match)]
const fn share_equal_loops<T: EvmTypesHost>(
    configs: &[&OpcodeConfig<T>; crate::SpecId::COUNT],
    mut loops: [MatchLoop<T>; crate::SpecId::COUNT],
) -> [MatchLoop<T>; crate::SpecId::COUNT] {
    let mut i = 1;
    while i < crate::SpecId::COUNT {
        if configs[i].same_revisions(configs[i - 1]) {
            loops[i] = loops[i - 1];
        }
        i += 1;
    }
    loops
}

/// The match loops of [`BaseEvmConfigSelector`], shared by the specs whose opcode configs are
/// equal.
///
/// Only this selector shares loops: its configs are the base configs, which are equal when their
/// revisions are. The revisions of another selector's configs do not tell whether they are.
#[cfg(dispatch_match)]
pub(crate) struct BaseMatchLoops<T>(core::marker::PhantomData<fn() -> T>);

#[cfg(dispatch_match)]
impl<T: EvmTypesHost> BaseMatchLoops<T> {
    pub(crate) const LOOPS: [MatchLoop<T>; crate::SpecId::COUNT] = match T::BASE_MATCH_LOOPS {
        Some(loops) => loops,
        None => share_equal_loops(
            SelectorOpcodeConfig::<T, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG,
            SelectorInstrTables::<T, BaseEvmConfigSelector, { u32::MAX }>::MATCH_LOOPS,
        ),
    };
}

/// The match loops with superinstructions of [`BaseEvmConfigSelector`], shared like
/// [`BaseMatchLoops`].
#[cfg(dispatch_match)]
pub(crate) struct BaseSxMatchLoops<T>(core::marker::PhantomData<fn() -> T>);

#[cfg(dispatch_match)]
impl<T: EvmTypesHost> BaseSxMatchLoops<T> {
    pub(crate) const LOOPS: [MatchLoop<T>; crate::SpecId::COUNT] = match T::BASE_SX_MATCH_LOOPS {
        Some(loops) => loops,
        None => share_equal_loops(
            SelectorOpcodeConfig::<T, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG,
            SelectorInstrTables::<T, BaseEvmConfigSelector, { u32::MAX }>::SX_MATCH_LOOPS,
        ),
    };
}

pub(crate) struct ConfigInstrTables<T, C>(core::marker::PhantomData<fn() -> (T, C)>);

impl<T, C> ConfigInstrTables<T, C>
where
    T: EvmTypesHost,
    C: EvmConfig<T>,
{
    pub(crate) const INSTRUCTIONS: &'static InstrTable<T> = &make_table::<T, C, NoInspector>(
        Self::base_table(
            SelectorInstrTables::<T, BaseEvmConfigSelector, { u32::MAX }>::INSTRUCTIONS,
        ),
        Self::base_opcode_config(),
    );
    #[cfg(dispatch_match)]
    pub(crate) const MATCH_LOOP: MatchLoop<T> = imp::loops::custom::run::<T, C>;
    #[cfg(dispatch_match)]
    pub(crate) const SX_MATCH_LOOP: MatchLoop<T> = imp::loops::custom::run::<T, SxConfig<C>>;
    #[cfg(tco)]
    pub(crate) const INSPECT_INSTRUCTIONS: &'static InstrTable<T> = &make_table::<T, C, DynInspector>(
        Self::base_table(
            SelectorInstrTables::<T, BaseEvmConfigSelector, { u32::MAX }>::INSPECT_INSTRUCTIONS,
        ),
        Self::base_opcode_config(),
    );

    /// Returns the table of `C`'s base spec, if `C`'s opcode config started from that spec.
    ///
    /// Otherwise the entries of the base table say nothing about the config's opcodes.
    const fn base_table(
        tables: [&'static InstrTable<T>; crate::SpecId::COUNT],
    ) -> Option<&'static InstrTable<T>> {
        if Self::starts_from_base_spec() { Some(tables[C::BASE_SPEC_ID as usize]) } else { None }
    }

    /// Returns the opcode config of `C`'s base spec, if `C`'s opcode config started from it.
    const fn base_opcode_config() -> Option<&'static OpcodeConfig<T>> {
        if Self::starts_from_base_spec() {
            Some(
                SelectorOpcodeConfig::<T, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG
                    [C::BASE_SPEC_ID as usize],
            )
        } else {
            None
        }
    }

    const fn starts_from_base_spec() -> bool {
        C::OPCODE_CONFIG.origin_spec() as u32 == C::BASE_SPEC_ID as u32
    }
}

/// Dispatch table with superinstructions, and the matcher that translates code for it.
pub(crate) struct SxTable<T: EvmTypesHost> {
    /// The table that the table loops run; the match loops are those of the execution config.
    #[cfg(not(dispatch_match))]
    pub(crate) instructions: InstrTable<T>,
    pub(crate) matcher: sx::Matcher,
    marker: core::marker::PhantomData<fn() -> T>,
}

/// Returns `C`'s table `base` with the superinstructions that apply to `C`, if any do.
const fn sx_table<T: EvmTypesHost, C: EvmConfig<T>>(
    #[cfg_attr(dispatch_match, allow(unused_variables))] base: &'static InstrTable<T>,
) -> SxTable<T> {
    SxTable {
        #[cfg(not(dispatch_match))]
        instructions: make_table::<T, SxConfig<C>, NoInspector>(Some(base), Some(C::OPCODE_CONFIG)),
        matcher: sx::Matcher::new(sx::ops::<T, C>()),
        marker: core::marker::PhantomData,
    }
}

impl<T, C> ConfigInstrTables<T, C>
where
    T: EvmTypesHost,
    C: EvmConfig<T>,
{
    const SX_TABLE: &'static SxTable<T> = &sx_table::<T, C>(Self::INSTRUCTIONS);

    /// The superinstruction table of `C`, if any superinstruction applies to it.
    pub(crate) const SX: Option<&'static SxTable<T>> =
        if Self::SX_TABLE.matcher.is_active() { Some(Self::SX_TABLE) } else { None };
}

struct SelectorSxTable<T, F, const CUSTOM_SPEC_ID: u32, const SPEC_ID: u32>(
    core::marker::PhantomData<fn() -> (T, F)>,
);

impl<T, F, const CUSTOM_SPEC_ID: u32, const SPEC_ID: u32>
    SelectorSxTable<T, F, CUSTOM_SPEC_ID, SPEC_ID>
where
    T: EvmTypesHost,
    F: EvmConfigSelector<T>,
{
    const TABLE: &'static SxTable<T> = &sx_table::<T, F::Config<SPEC_ID, CUSTOM_SPEC_ID>>(
        &SelectorInstrTables::<T, F, CUSTOM_SPEC_ID>::INSTRUCTIONS[SPEC_ID as usize],
    );
    const SX: Option<&'static SxTable<T>> =
        if Self::TABLE.matcher.is_active() { Some(Self::TABLE) } else { None };
}

const fn selector_sx_tables<T, F, const CUSTOM_SPEC_ID: u32>()
-> [Option<&'static SxTable<T>>; crate::SpecId::COUNT]
where
    T: EvmTypesHost,
    F: EvmConfigSelector<T>,
{
    macro_rules! tables {
        ([$t:ty, $f:ty] $($spec:ident $name:ident,)*) => {
            [$(SelectorSxTable::<$t, $f, CUSTOM_SPEC_ID, { crate::SpecId::$spec as u32 }>::SX,)*]
        };
    }
    crate::for_each_spec!([T, F] tables)
}

pub(crate) struct SelectorInstrTables<T, F, const CUSTOM_SPEC_ID: u32>(
    core::marker::PhantomData<fn() -> (T, F)>,
);

impl<T, F, const CUSTOM_SPEC_ID: u32> SelectorInstrTables<T, F, CUSTOM_SPEC_ID>
where
    T: EvmTypesHost,
    F: EvmConfigSelector<T>,
{
    pub(crate) const INSTRUCTIONS: [&'static InstrTable<T>; crate::SpecId::COUNT] =
        SelectorSpecTables::<T, F, NoInspector, CUSTOM_SPEC_ID>::TABLES;
    #[cfg(tco)]
    pub(crate) const INSPECT_INSTRUCTIONS: [&'static InstrTable<T>; crate::SpecId::COUNT] =
        SelectorSpecTables::<T, F, DynInspector, CUSTOM_SPEC_ID>::TABLES;
    #[cfg(dispatch_match)]
    pub(crate) const MATCH_LOOPS: [MatchLoop<T>; crate::SpecId::COUNT] =
        make_selector_match_loops::<T, F, CUSTOM_SPEC_ID>();
    #[cfg(dispatch_match)]
    pub(crate) const SX_MATCH_LOOPS: [MatchLoop<T>; crate::SpecId::COUNT] =
        make_selector_sx_match_loops::<T, F, CUSTOM_SPEC_ID>();
    pub(crate) const SX: &'static [Option<&'static SxTable<T>>; crate::SpecId::COUNT] =
        &selector_sx_tables::<T, F, CUSTOM_SPEC_ID>();
}

const fn instruction_changed<T: EvmTypesHost>(
    opcode_config: &OpcodeConfig<T>,
    previous_opcode_config: Option<&OpcodeConfig<T>>,
    op: u8,
) -> bool {
    let Some(previous_opcode_config) = previous_opcode_config else {
        return true;
    };
    opcode_config.revision(op) != previous_opcode_config.revision(op)
}

trait InspectMode<T: EvmTypesHost> {
    /// Whether the dispatch calls the inspector's step hooks: from the handlers on the tail-call
    /// backend, and from the loop on the others, where a hook must not run while a handler holds
    /// the stack borrow.
    const INSPECT: bool;

    /// Whether the inspector steps every opcode, so the dispatch loop need not look at the set.
    #[cfg(not(tco))]
    const ALL_STEPS: bool = false;

    fn step(state: &mut InterpreterState<'_, '_, T>, pc: Pc, stack_len: usize);

    fn step_end(state: &mut InterpreterState<'_, '_, T>, pc: Pc, stack_len: usize);
}

struct NoInspector;

impl<T: EvmTypesHost> InspectMode<T> for NoInspector {
    const INSPECT: bool = false;

    #[inline(always)]
    fn step(_state: &mut InterpreterState<'_, '_, T>, _pc: Pc, _stack_len: usize) {}

    #[inline(always)]
    fn step_end(_state: &mut InterpreterState<'_, '_, T>, _pc: Pc, _stack_len: usize) {}
}

/// Mode of the inspect table's handlers on the tail-call backend, and of the loop of an inspector
/// that steps some opcodes on the others. `ALL` is the loop mode of one that steps every opcode.
struct DynInspector<const ALL: bool = false>;

impl<T: EvmTypesHost, const ALL: bool> InspectMode<T> for DynInspector<ALL> {
    const INSPECT: bool = true;
    #[cfg(not(tco))]
    const ALL_STEPS: bool = ALL;

    #[inline(always)]
    fn step(state: &mut InterpreterState<'_, '_, T>, pc: Pc, stack_len: usize) {
        state.inspect_step(pc, stack_len);
    }

    #[inline(always)]
    fn step_end(state: &mut InterpreterState<'_, '_, T>, pc: Pc, stack_len: usize) {
        state.inspect_step_end(pc, stack_len);
    }
}

#[cfg(all(test, dispatch_match))]
mod tests {
    use super::*;
    use crate::{
        BaseEvmConfig, ExecutionConfig, SpecId,
        interpreter::{Interpreter, Message, Word},
        test_utils::{TestHost, TestInterpreter, TestTypes, legacy_bytecode},
    };
    use evm2_macros::instruction;

    const SPEC_OPCODE: u8 = 0x0c;

    /// Pushes the base spec its config was built for.
    #[instruction(no_stack_preamble, EvmTypes = TestTypes)]
    fn push_spec<const SPEC: u32>() -> Result {
        stack.push(Word::from(SPEC))
    }

    /// A config that sets one opcode to an instruction of its own spec, whatever the spec.
    struct PushSpecConfig<const SPEC: u32>;

    impl<const SPEC: u32> EvmConfig<TestTypes> for PushSpecConfig<SPEC> {
        const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).unwrap();
        const OPCODE_CONFIG: &'static OpcodeConfig<TestTypes> = &{
            let mut config = OpcodeConfig::<TestTypes>::base::<BaseEvmConfig<SPEC>>();
            config.set_instruction::<push_spec<SPEC>>(SPEC_OPCODE, 0);
            config
        };
    }

    struct PushSpecSelector;

    impl EvmConfigSelector<TestTypes> for PushSpecSelector {
        type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> =
            PushSpecConfig<BASE_SPEC_ID>;

        fn execution_config(spec_id: SpecId) -> ExecutionConfig<TestTypes> {
            ExecutionConfig::for_base_spec::<Self>(spec_id)
        }
    }

    /// Every spec of a selector runs its own config's loop, even where consecutive configs have
    /// equal revisions.
    #[test]
    fn selector_runs_the_instruction_of_its_own_spec() {
        for spec in SpecId::FRONTIER as u32..=SpecId::AMSTERDAM as u32 {
            let spec_id = SpecId::try_from_u32(spec).unwrap();
            let message = Message::<TestTypes> {
                code: legacy_bytecode([SPEC_OPCODE, op::STOP]),
                gas_limit: 1_000,
                ..Default::default()
            };
            let mut interpreter = Interpreter::<TestTypes>::new(&message);
            let mut host = TestHost {
                spec_id,
                execution_config: ExecutionConfig::for_base_spec::<PushSpecSelector>(spec_id),
                ..TestHost::default()
            };
            let err = interpreter.run(&mut host).unwrap();
            let (stack, stack_len, gas, memory, output) = interpreter.into_parts();
            let result = TestInterpreter {
                stack,
                stack_len,
                gas,
                memory,
                output,
                err,
                execution_error: None,
            };
            assert_eq!(result.stack(), [Word::from(spec)], "{spec_id:?}");
        }
    }
}
