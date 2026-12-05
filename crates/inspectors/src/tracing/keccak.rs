//! Keccak256 preimage tracing inspector
//!
//! The keccak256PreimageTracer collects the preimage of every `KECCAK256` operation executed in
//! the lifetime of a transaction. The result is a map of hash to preimage.
//!
//! Like geth, it records an operation that goes on to fail. [`MEMORY_PAD_LIMIT`] bounds the work
//! per operation, and the [`TraceLimits`] of the inspector bound the bytes it retains, which geth
//! does not. The limits also count the zero padding of every operation, retained or not, because
//! an operation that runs out of gas does not pay for it.
//!
//! See also <https://geth.ethereum.org/docs/developers/evm-tracing/built-in-tracers>

use crate::tracing::{TraceLimits, limits::TraceBudget};
use alloc::{borrow::Cow, vec::Vec};
use alloy_primitives::{
    Bytes, hex, keccak256,
    map::{B256Map, HashMap},
};
use evm2::{
    EvmTypes, Inspector, InspectorConfig, OpcodeSet,
    interpreter::{Interpreter, opcode::op},
};
use serde_json::Value;
use thiserror::Error;

/// The name of the tracer in the `tracer` option of `debug_trace*` and in a mux tracer config.
pub const KECCAK256_PREIMAGE_TRACER: &str = "keccak256PreimageTracer";

/// The most zero padding, in bytes, a preimage that reaches past the end of memory may need. geth
/// records nothing for a preimage that needs more.
pub const MEMORY_PAD_LIMIT: u64 = 1024 * 1024;

/// The default limit on the bytes of all recorded preimages, 64 MiB. geth has no limit.
pub const DEFAULT_MAX_RECORDED_BYTES: usize = 64 * 1024 * 1024;

/// The result of a [`Keccak256PreimageInspector`] would miss preimages: it reached its byte limit.
#[derive(Clone, Copy, Debug, Error)]
#[error("keccak256PreimageTracer reached its limit of recorded preimage bytes")]
pub struct LimitExceeded;

/// Inspector that records the preimage of every `KECCAK256` operation.
#[derive(Clone, Debug)]
pub struct Keccak256PreimageInspector {
    /// The map of hash to preimage.
    inner: B256Map<Bytes>,
    /// The bytes of the recorded preimages.
    budget: TraceBudget,
}

impl Default for Keccak256PreimageInspector {
    fn default() -> Self {
        Self::new(TraceLimits::default().set_max_recorded_bytes(Some(DEFAULT_MAX_RECORDED_BYTES)))
    }
}

impl Keccak256PreimageInspector {
    /// Returns an inspector that records preimages up to the given limits.
    /// [`Default`] caps recorded bytes at [`DEFAULT_MAX_RECORDED_BYTES`].
    pub fn new(limits: TraceLimits) -> Self {
        Self { inner: HashMap::default(), budget: TraceBudget { limits, ..Default::default() } }
    }

    /// Returns whether the byte limit was reached, which may have omitted a preimage.
    pub const fn limit_exceeded(&self) -> bool {
        self.budget.exceeded()
    }

    /// Clears the recorded preimages.
    pub fn clear(&mut self) {
        self.inner.clear();
        self.budget.recorded = 0;
        self.budget.exceeded = false;
    }

    /// Returns the result of the tracer: a JSON object mapping each hash to its preimage.
    ///
    /// Fails if the byte limit was reached, because the object would miss preimages.
    pub fn json_result(&self) -> Result<Value, LimitExceeded> {
        if self.budget.exceeded() {
            return Err(LimitExceeded);
        }
        Ok(Value::Object(
            self.inner
                .iter()
                .map(|(hash, preimage)| {
                    (hex::encode_prefixed(hash), hex::encode_prefixed(preimage).into())
                })
                .collect(),
        ))
    }
}

impl<T: EvmTypes> Inspector<T> for Keccak256PreimageInspector {
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::new().with_steps([op::KECCAK256].into_iter().collect::<OpcodeSet>())
    }

    fn step(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        if interp.opcode() != op::KECCAK256 || self.budget.exceeded() {
            return;
        }
        // The stack can be too small if the operation is about to fail.
        let &[.., length, offset] = interp.stack().as_slice() else { return };
        // The operands are truncated to 64 bits.
        let (offset, length) = (offset.wrapping_to::<u64>(), length.wrapping_to::<u64>());
        let memory = interp.memory().as_slice();
        if let Some((preimage, copied)) =
            memory_copy_padded(&mut self.budget, memory, offset, length)
        {
            let hash = keccak256(&preimage);
            if !self.inner.contains_key(&hash) && self.budget.reserve(copied) {
                self.inner.insert(hash, preimage.into_owned().into());
            }
        }
        self.budget.halt(interp, true);
    }
}

/// Returns the `size` bytes of `memory` at `offset`, zero padded past its end, and the number of
/// them that come from `memory`.
///
/// Returns `None` if the range reaches more than [`MEMORY_PAD_LIMIT`] past the end of memory, or if
/// `budget` cannot take the zero padding. The padding is charged before it is built, on every call:
/// a `KECCAK256` that runs out of gas does not pay for it, so without the charge each such
/// operation could make the tracer build and hash 1 MiB again for a few hundred gas.
pub(crate) fn memory_copy_padded<'a>(
    budget: &mut TraceBudget,
    memory: &'a [u8],
    offset: u64,
    size: u64,
) -> Option<(Cow<'a, [u8]>, usize)> {
    let end = offset.saturating_add(size);
    if end.saturating_sub(memory.len() as u64) > MEMORY_PAD_LIMIT {
        return None;
    }
    if let Some(preimage) = memory.get(offset as usize..end as usize) {
        return Some((Cow::Borrowed(preimage), preimage.len()));
    }
    let copied = memory.get(offset as usize..).unwrap_or_default();
    if !budget.reserve(size as usize - copied.len()) {
        return None;
    }
    let mut preimage = Vec::with_capacity(size as usize);
    preimage.extend_from_slice(copied);
    preimage.resize(size as usize, 0);
    Some((Cow::Owned(preimage), copied.len()))
}
