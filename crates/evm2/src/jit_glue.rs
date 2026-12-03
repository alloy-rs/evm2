//! Glue for `evm2-jit-runtime` only.
//!
//! The JIT runtime installs and reads tier-2 state in [`Bytecode`] and reads the thresholds of
//! [`TierConfig`]. Nothing here is a public API: it has no stability promise, and an integrator
//! configures tiering with [`TierConfig`] and
//! [`ExecutionConfig::with_tier`](crate::ExecutionConfig::with_tier) only.

use crate::{SpecId, bytecode::Bytecode, tier::TierConfig};
use alloc::sync::Arc;
use core::{any::Any, fmt};

/// Where one bytecode is on its way to tier 2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Tier2State {
    /// No frame has asked for compiled code.
    #[default]
    Idle = 0,
    /// A frame asked for compiled code, which the bytecode awaits.
    Requested = 1,
    /// The bytecode never runs compiled code: it cannot be compiled, or compiling failed.
    Failed = 2,
}

/// Compiled code that a bytecode runs as tier 2.
///
/// The type erased function belongs to the runner that created the entry, which tells it apart
/// from the entries of other runners by [`owner`](Self::owner).
pub struct CompiledEntry {
    owner: usize,
    spec: SpecId,
    func: *const (),
    keepalive: Arc<dyn Any + Send + Sync>,
}

// SAFETY: `func` is an address of code that `keepalive` keeps alive, and no other field has
// interior mutability.
unsafe impl Send for CompiledEntry {}
// SAFETY: See above.
unsafe impl Sync for CompiledEntry {}

impl CompiledEntry {
    /// Creates an entry that runs `func`, which stays valid while `keepalive` lives, for frames of
    /// `spec`.
    ///
    /// `owner` identifies what compiled `func`, such as the address of a backend, and `func` is the
    /// address of a function that only that owner may call.
    #[inline]
    pub fn new(
        owner: usize,
        spec: SpecId,
        func: *const (),
        keepalive: Arc<dyn Any + Send + Sync>,
    ) -> Self {
        Self { owner, spec, func, keepalive }
    }

    /// Returns what compiled the function.
    #[inline]
    pub const fn owner(&self) -> usize {
        self.owner
    }

    /// Returns the spec the function was compiled for.
    #[inline]
    pub const fn spec(&self) -> SpecId {
        self.spec
    }

    /// Returns what keeps the function alive, which only the owner knows the type of.
    #[inline]
    pub fn keepalive(&self) -> &(dyn Any + Send + Sync) {
        &*self.keepalive
    }

    /// Returns the address of the function, valid while this entry lives.
    #[inline]
    pub const fn func(&self) -> *const () {
        self.func
    }
}

impl fmt::Debug for CompiledEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledEntry")
            .field("owner", &self.owner)
            .field("spec", &self.spec)
            .field("func", &self.func)
            .field("keepalive_refs", &Arc::strong_count(&self.keepalive))
            .finish()
    }
}

/// Tier-2 state of a [`Bytecode`].
pub trait BytecodeGlue {
    /// Returns the work that frames of this bytecode did.
    fn hotness(&self) -> u32;

    /// Returns where this bytecode is on its way to tier 2. Empty and EIP-7702 bytecode are always
    /// [`Tier2State::Failed`], since they never run compiled code.
    fn tier2_state(&self) -> Tier2State;

    /// Moves this bytecode from [`Tier2State::Idle`] to [`Tier2State::Requested`], and returns
    /// whether this call did, so that one caller asks for the compiled code.
    fn request_tier2(&self) -> bool;

    /// Sets where this bytecode is on its way to tier 2. Does nothing for empty and EIP-7702
    /// bytecode.
    fn set_tier2_state(&self, state: Tier2State);

    /// Returns the compiled code of this bytecode, if a runner installed it.
    fn compiled(&self) -> Option<&CompiledEntry>;

    /// Installs compiled code in this bytecode and returns it. Returns `entry` in the error if the
    /// bytecode has compiled code already, or never tiers up.
    fn set_compiled(&self, entry: CompiledEntry) -> Result<&CompiledEntry, CompiledEntry>;
}

impl BytecodeGlue for Bytecode {
    #[inline]
    fn hotness(&self) -> u32 {
        Self::hotness(self)
    }

    #[inline]
    fn tier2_state(&self) -> Tier2State {
        Self::tier2_state(self)
    }

    #[inline]
    fn request_tier2(&self) -> bool {
        Self::request_tier2(self)
    }

    #[inline]
    fn set_tier2_state(&self, state: Tier2State) {
        Self::set_tier2_state(self, state)
    }

    #[inline]
    fn compiled(&self) -> Option<&CompiledEntry> {
        Self::compiled(self)
    }

    #[inline]
    fn set_compiled(&self, entry: CompiledEntry) -> Result<&CompiledEntry, CompiledEntry> {
        Self::set_compiled(self, entry)
    }
}

/// Thresholds of a [`TierConfig`].
pub trait TierConfigGlue {
    /// Returns whether a frame that asks for tier 2 waits for it.
    fn is_blocking(&self) -> bool;

    /// Returns the hotness at which bytecode of `len` bytes is compiled.
    fn tier2_threshold(&self, len: usize) -> u32;

    /// Returns whether bytecode of `len` bytes is within the length limit of tier 2, which empty
    /// bytecode never is.
    fn tier2_fits(&self, len: usize) -> bool;

    /// Returns whether tier 2 is on and compiles bytecode of `len` bytes.
    fn tier2_applies(&self, len: usize) -> bool;
}

impl TierConfigGlue for TierConfig {
    #[inline]
    fn is_blocking(&self) -> bool {
        Self::is_blocking(self)
    }

    #[inline]
    fn tier2_threshold(&self, len: usize) -> u32 {
        Self::tier2_threshold(self, len)
    }

    #[inline]
    fn tier2_fits(&self, len: usize) -> bool {
        Self::tier2_fits(self, len)
    }

    #[inline]
    fn tier2_applies(&self, len: usize) -> bool {
        Self::tier2_applies(self, len)
    }
}
