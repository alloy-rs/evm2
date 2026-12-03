//! Public types and handle methods.

use crate::{
    EvmCompilerFn,
    runtime::{storage::RuntimeCacheKey, worker::JitCodeBacking},
};
use std::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64, Ordering},
};

#[cfg(test)]
use alloy_primitives::{B256, Bytes};
#[cfg(test)]
use evm2::SpecId;

/// Where the compilation of one program is.
#[derive(Clone, Debug)]
pub(crate) enum CompileStatus {
    /// A compiled program is resident.
    Ready(Arc<CompiledProgram>),
    /// A request awaits a worker, or a worker compiles the program.
    Pending,
    /// Compiling the program failed, and the backend does not retry it until it forgets the
    /// failure.
    Failed,
    /// The backend knows nothing of the program: nobody asked for it, the backend dropped the
    /// request because of the pending-job cap or the length limit, or it evicted the program or
    /// forgot the request since.
    Absent,
}

/// A compiled EVM program kept alive in the resident map.
pub(crate) struct CompiledProgram {
    /// The callable compiled function.
    pub func: EvmCompilerFn,
    /// The cache key this program was compiled for.
    pub key: RuntimeCacheKey,
    /// Whether this is an AOT or JIT program.
    pub kind: ProgramKind,
    /// The eviction epoch in which a frame last ran this program, which runners update. Coarse by
    /// design: the backend advances the epoch once per eviction sweep.
    pub last_used: AtomicU32,
    /// The order in which programs were created, which breaks ties between programs that were
    /// last used in the same epoch.
    pub(crate) serial: u64,
    /// Keeps the linked machine code alive.
    _backing: Arc<JitCodeBacking>,
}

impl std::fmt::Debug for CompiledProgram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledProgram")
            .field("key", &self.key)
            .field("kind", &self.kind)
            .field("func", &self.func)
            .finish_non_exhaustive()
    }
}

impl CompiledProgram {
    /// Creates a new compiled program backed by a linked AOT object.
    pub(crate) fn new_aot(
        key: RuntimeCacheKey,
        func: EvmCompilerFn,
        backing: Arc<JitCodeBacking>,
        epoch: u32,
    ) -> Self {
        Self {
            key,
            kind: ProgramKind::Aot,
            func,
            last_used: AtomicU32::new(epoch),
            serial: next_serial(),
            _backing: backing,
        }
    }

    /// Creates a new compiled program backed by a JIT module's
    /// [`ResourceTracker`](crate::llvm::orc::ResourceTracker).
    pub(crate) fn new_jit(
        key: RuntimeCacheKey,
        func: EvmCompilerFn,
        backing: Arc<JitCodeBacking>,
        epoch: u32,
    ) -> Self {
        Self {
            key,
            kind: ProgramKind::Jit,
            func,
            last_used: AtomicU32::new(epoch),
            serial: next_serial(),
            _backing: backing,
        }
    }
}

/// Returns the serial of the next program.
fn next_serial() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Request to prepare an AOT artifact.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct AotRequest {
    /// The code hash of the contract bytecode.
    pub code_hash: B256,
    /// The raw contract bytecode.
    pub code: Bytes,
    /// The EVM spec (hardfork) for compilation.
    pub spec_id: SpecId,
}

/// Whether this program was compiled AOT or JIT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProgramKind {
    /// Loaded from a pre-compiled artifact at startup.
    Aot,
    /// Compiled at runtime by the JIT.
    Jit,
}
