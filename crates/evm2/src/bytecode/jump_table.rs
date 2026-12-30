use super::analysis::{analyze_from, covering_push, next_instruction};
use crate::interpreter::op;
use alloc::{borrow::Cow, boxed::Box, vec::Vec};
use alloy_primitives::hex;
use core::{
    cmp::Ordering,
    fmt, hash,
    sync::atomic::{
        AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
    },
};

/// Bits in a word of a [`LazyJumpTable`].
const WORD_BITS: usize = usize::BITS as usize;

/// How many PUSH opcodes [`LazyJumpTable::validate`] steps back over before it scans forward.
const MAX_STEPS: usize = 64;

/// A table of valid `jump` destinations.
///
/// It is immutable and memory efficient, with one bit per byte in the bytecode.
#[derive(Clone)]
pub struct JumpTable {
    table: Cow<'static, [u8]>,
    bit_len: usize,
}

impl fmt::Debug for JumpTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JumpTable").field("map", &hex::encode(self.as_slice())).finish()
    }
}

impl PartialEq for JumpTable {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice().eq(other.as_slice())
    }
}

impl Eq for JumpTable {}

impl PartialOrd for JumpTable {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for JumpTable {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl hash::Hash for JumpTable {
    #[inline]
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl Default for JumpTable {
    #[inline]
    fn default() -> Self {
        Self::from_vec(Vec::new(), 0)
    }
}

impl JumpTable {
    #[inline]
    pub(crate) fn new(bit_len: usize) -> Self {
        let bytes = bit_len.div_ceil(8);
        Self::from_vec(alloc::vec![0; bytes], bit_len)
    }

    /// Returns the raw bytes of the jump map for writing.
    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.table.to_mut()
    }

    /// Constructs a jump map from raw bytes and length.
    ///
    /// Bit length represents number of used bits inside slice.
    ///
    /// # Panics
    ///
    /// Panics if number of bits in slice is less than bit_len.
    #[inline]
    pub fn from_slice(slice: &[u8], bit_len: usize) -> Self {
        Self::size_assert(slice.len(), bit_len);
        Self::from_vec(slice.to_vec(), bit_len)
    }

    #[inline]
    fn from_vec(slice: Vec<u8>, bit_len: usize) -> Self {
        #[cfg(debug_assertions)]
        Self::size_assert(slice.len(), bit_len);
        Self { table: slice.into(), bit_len }
    }

    /// Constructs a jump map from raw bytes and length.
    ///
    /// Bit length represents number of used bits inside slice.
    ///
    /// # Panics
    ///
    /// Panics if number of bits in slice is less than bit_len.
    #[inline]
    pub const fn from_static_slice(slice: &'static [u8], bit_len: usize) -> Self {
        Self::size_assert(slice.len(), bit_len);
        Self { table: Cow::Borrowed(slice), bit_len }
    }

    #[inline]
    pub(crate) const fn size_assert(len: usize, bit_len: usize) {
        const BYTE_LEN: usize = 8;
        assert!(len * BYTE_LEN >= bit_len, "slice bit length is less than bit_len");
    }

    /// Gets the raw bytes of the jump map.
    #[inline]
    pub const fn as_slice(&self) -> &[u8] {
        let table = match &self.table {
            Cow::Borrowed(t) => t,
            Cow::Owned(t) => t.as_slice(),
        };
        table.split_at(self.bit_len.div_ceil(8)).0
    }

    /// Gets the bit length of the jump map.
    #[inline]
    pub const fn len(&self) -> usize {
        self.bit_len
    }

    /// Returns true if the jump map is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Checks if `pc` is a valid jump destination.
    #[inline]
    pub const fn is_valid(&self, pc: usize) -> bool {
        pc < self.bit_len && self.as_slice()[pc / 8] & (1 << (pc % 8)) != 0
    }
}

/// Jump destinations of legacy bytecode, each validated when a jump first lands on it.
///
/// Clones of a [`Bytecode`](super::Bytecode) share one table, so each destination is validated at
/// most once per bytecode. Bits are only ever set, so threads that run the same bytecode can update
/// the table at the same time.
pub(crate) struct LazyJumpTable {
    /// Proven jump destinations, one bit per byte of code.
    bits: Box<[AtomicUsize]>,
    /// The number of bits.
    len: usize,
    /// An instruction start before which every jump destination is in `bits`.
    scanned: AtomicUsize,
}

/// Borrowed [`LazyJumpTable`] that keeps what valid jumps read next to the code pointer.
#[derive(Clone, Copy)]
pub(crate) struct LazyJumpTableRef<'a> {
    bits: *const AtomicUsize,
    len: usize,
    table: &'a LazyJumpTable,
}

impl fmt::Debug for LazyJumpTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyJumpTable")
            .field("len", &self.len)
            .field("scanned", &self.scanned.load(Relaxed))
            .finish()
    }
}

impl fmt::Debug for LazyJumpTableRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.table.fmt(f)
    }
}

impl LazyJumpTable {
    /// Creates a table for `len` bytes of code with no proven destinations.
    pub(crate) fn new(len: usize) -> Self {
        let bits = (0..len.div_ceil(WORD_BITS)).map(|_| AtomicUsize::new(0)).collect();
        Self { bits, len, scanned: AtomicUsize::new(0) }
    }

    /// Creates a complete table from `table`.
    pub(crate) fn from_table(table: &JumpTable) -> Self {
        let mut bytes = table.as_slice().to_vec();
        bytes.resize(table.len().div_ceil(WORD_BITS) * size_of::<usize>(), 0);
        let bits = words(&bytes).map(AtomicUsize::new).collect();
        Self { bits, len: table.len(), scanned: AtomicUsize::new(table.len()) }
    }

    /// Analyzes the rest of `code` and returns the complete table.
    pub(crate) fn to_table(&self, code: &[u8]) -> JumpTable {
        self.scan(code, self.len);
        let bytes = self.bits.iter().flat_map(|word| word.load(Relaxed).to_le_bytes());
        JumpTable::from_vec(bytes.take(self.len.div_ceil(8)).collect(), self.len)
    }

    /// Returns the borrowed table.
    #[inline]
    pub(crate) fn as_ref(&self) -> LazyJumpTableRef<'_> {
        LazyJumpTableRef { bits: self.bits.as_ptr(), len: self.len, table: self }
    }

    /// Validates `pc` as a jump destination of `code`, the start of the code the table covers.
    ///
    /// A `JUMPDEST` starts an instruction unless an earlier PUSH covers it. Step back over the
    /// PUSH opcodes that could cover it until a position provably starts an instruction, then
    /// decode forward to `pc`. Scan forward instead when that takes too many steps.
    #[inline]
    pub(crate) fn validate(&self, code: *const u8, pc: usize) -> bool {
        if pc >= self.len {
            return false;
        }
        let scanned = self.scanned.load(Acquire);
        if pc < scanned {
            return self.as_ref().is_proven(pc);
        }
        // SAFETY: a table that is not complete covers the original code.
        let code = unsafe { core::slice::from_raw_parts(code, self.len) };
        if code[pc] != op::JUMPDEST {
            return false;
        }

        let start = 'found: {
            let mut start = pc;
            for _ in 0..MAX_STEPS {
                let distance = covering_push(code, start);
                if distance == 0 {
                    break 'found start;
                }
                if start - distance <= scanned {
                    break 'found scanned;
                }
                start -= distance;
            }
            self.scan(code, pc + 1);
            return self.as_ref().is_proven(pc);
        };
        let gap = &code[start..pc];
        let next = if gap.len() <= 32 {
            next_instruction(code, start, pc)
        } else {
            // The walk stops at most `MAX_STEPS` PUSHes back, each at most 32 bytes long.
            let mut found = [0; (MAX_STEPS + 1) * 32 / 8];
            start + analyze_from(gap, &mut found, 0)
        };
        let valid = next == pc;
        if valid {
            self.bits[pc / WORD_BITS].fetch_or(1 << (pc % WORD_BITS), Relaxed);
        }
        valid
    }

    /// Marks every jump destination of `code` before `end`.
    #[cold]
    fn scan(&self, code: &[u8], end: usize) {
        let start = self.scanned.load(Acquire);
        if end <= start {
            return;
        }
        // Analyze from the word that holds `start`, so the buffer lines up with `bits`.
        let base = start / WORD_BITS * WORD_BITS;
        let mut found = alloc::vec![0; (end - base).div_ceil(WORD_BITS) * size_of::<usize>()];
        let next = base + analyze_from(&code[base..end], &mut found, start - base);
        for (i, (word, found)) in
            self.bits[base / WORD_BITS..].iter().zip(words(&found)).enumerate()
        {
            if found == 0 {
                continue;
            }
            if base + (i + 1) * WORD_BITS > end {
                // Another thread may be marking the bits past `end`.
                word.fetch_or(found, Relaxed);
            } else {
                // Every destination of the word is in `found`, or before `start` and already
                // marked, so no thread can mark one that this store drops.
                word.store(word.load(Relaxed) | found, Relaxed);
            }
        }
        self.scanned.fetch_max(next, Release);
    }
}

impl<'a> LazyJumpTableRef<'a> {
    /// Returns the table.
    #[inline]
    pub(crate) const fn table(&self) -> &'a LazyJumpTable {
        self.table
    }

    /// Returns whether `pc` is a proven jump destination.
    #[inline]
    pub(crate) fn is_proven(&self, pc: usize) -> bool {
        // SAFETY: `pc` is checked to be within `self.len`, which `bits` covers.
        pc < self.len
            && unsafe { (*self.bits.add(pc / WORD_BITS)).load(Relaxed) } >> (pc % WORD_BITS) & 1
                != 0
    }
}

/// Reads `bytes` as little-endian words.
fn words(bytes: &[u8]) -> impl Iterator<Item = usize> {
    bytes.as_chunks().0.iter().map(|&chunk| usize::from_le_bytes(chunk))
}

#[cfg(test)]
pub(super) mod tests {
    #[cfg(not(feature = "std"))]
    extern crate std;

    use super::*;
    use crate::{
        bytecode::{
            Bytecode,
            analysis::tests::{random_code, reference},
        },
        constants::MAX_CODE_SIZE,
        interpreter::{BytecodeRef, Pc},
    };
    use alloc::{format, vec, vec::Vec};
    use alloy_primitives::Bytes;
    use rand::{RngExt, SeedableRng, rngs::StdRng, seq::SliceRandom};

    /// Jumps to `target` in `bytecode` and returns whether it is a valid destination.
    pub(in crate::bytecode) fn is_valid(bytecode: &Bytecode, target: usize) -> bool {
        let code = BytecodeRef::new(bytecode);
        let mut pc = Pc::new(code.as_ptr());
        let valid = code.jump(&mut pc, target).is_ok();
        assert_eq!(code.pc_offset(pc), if valid { target } else { 0 });
        valid
    }

    /// Checks lazy validation of every position of `code`, in an order chosen by `rng`, against
    /// the eager analysis, completing the analysis part way through.
    fn check_lazy(code: &[u8], rng: &mut StdRng) {
        let expected = JumpTable::from_vec(reference(code), code.len());
        let bytecode = Bytecode::new_legacy(Bytes::copy_from_slice(code));
        let mut targets = (0..code.len() + 2).chain([usize::MAX]).collect::<Vec<_>>();
        match rng.random_range(0..3) {
            0 => {}
            1 => targets.reverse(),
            _ => targets.shuffle(rng),
        }
        let complete_at = rng.random_range(0..targets.len() * 2);
        let hex = || alloy_primitives::hex::encode(code);
        for (i, &pc) in targets.iter().enumerate() {
            if i == complete_at {
                assert_eq!(bytecode.legacy_jump_table().unwrap(), expected, "{}", hex());
            }
            assert_eq!(is_valid(&bytecode, pc), expected.is_valid(pc), "{pc} {}", hex());
        }
        for &pc in &targets {
            assert_eq!(is_valid(&bytecode, pc), expected.is_valid(pc), "{pc} {}", hex());
        }
        assert_eq!(bytecode.legacy_jump_table().unwrap(), expected, "{}", hex());
    }

    /// Returns `len` bytes that defeat the backward search: runs of PUSH32 opcodes and other
    /// PUSH-like bytes, with JUMPDESTs both in PUSH data and at instruction starts.
    fn adversarial_code(rng: &mut StdRng, len: usize) -> Vec<u8> {
        let mut code = Vec::with_capacity(len);
        while code.len() < len {
            match rng.random_range(0..6) {
                0 => code.extend(core::iter::repeat_n(op::PUSH32, rng.random_range(1..200))),
                1 => code.extend(core::iter::repeat_n(op::JUMPDEST, rng.random_range(1..40))),
                2 => {
                    let push = rng.random_range(op::PUSH1..=op::PUSH32);
                    code.push(push);
                    code.extend(core::iter::repeat_n(op::JUMPDEST, (push - op::PUSH1 + 1).into()));
                }
                3 => code.push(rng.random_range(op::PUSH1 - 1..=op::PUSH32)),
                4 => code.extend([op::PUSH2, 0, 0, op::JUMP, op::JUMPDEST]),
                _ => code.push(rng.random()),
            }
        }
        code.truncate(len);
        code
    }

    #[test]
    fn lazy_matches_eager_analysis() {
        let mut rng = StdRng::seed_from_u64(0);
        // Every PUSH at every distance before a JUMPDEST, and a truncated trailing PUSH.
        for push in op::PUSH1 - 1..=op::PUSH32 {
            for gap in 0..40 {
                let mut code = vec![op::JUMPDEST; 40 + gap];
                code[40 - 1] = push;
                check_lazy(&code, &mut rng);
                code.truncate(40);
                check_lazy(&code, &mut rng);
            }
        }
        for i in 0..1500 {
            let len = if i < 600 { i % 300 + 1 } else { rng.random_range(300..3000) };
            check_lazy(&random_code(&mut rng, len), &mut rng);
            check_lazy(&adversarial_code(&mut rng, len), &mut rng);
        }
        for _ in 0..4 {
            check_lazy(&adversarial_code(&mut rng, MAX_CODE_SIZE), &mut rng);
            check_lazy(&random_code(&mut rng, MAX_CODE_SIZE), &mut rng);
        }
        check_lazy(&vec![op::PUSH32; MAX_CODE_SIZE], &mut rng);
        let mut code = vec![op::PUSH32; MAX_CODE_SIZE];
        code[MAX_CODE_SIZE - 1] = op::JUMPDEST;
        check_lazy(&code, &mut rng);
    }

    #[test]
    fn lazy_validation_is_shared_across_threads() {
        let mut rng = StdRng::seed_from_u64(1);
        for i in 0..40 {
            let code = if i % 2 == 0 {
                adversarial_code(&mut rng, MAX_CODE_SIZE)
            } else {
                random_code(&mut rng, MAX_CODE_SIZE)
            };
            let expected = JumpTable::from_vec(reference(&code), code.len());
            let bytecode = Bytecode::new_legacy(Bytes::copy_from_slice(&code));
            let mut targets =
                (0..code.len()).filter(|&pc| code[pc] == op::JUMPDEST).collect::<Vec<_>>();
            std::thread::scope(|scope| {
                for seed in 0..4 {
                    let mut rng = StdRng::seed_from_u64(seed);
                    targets.shuffle(&mut rng);
                    let (bytecode, targets, expected) = (&bytecode, targets.clone(), &expected);
                    scope.spawn(move || {
                        for pc in targets {
                            assert_eq!(is_valid(bytecode, pc), expected.is_valid(pc), "{pc}");
                        }
                    });
                }
            });
            assert_eq!(bytecode.legacy_jump_table().unwrap(), expected);
        }
    }

    #[test]
    fn lazy_validation_scans_only_when_needed() {
        // A JUMPDEST that no earlier byte could cover is proven without scanning.
        let mut code = vec![op::ADD; 1000];
        code[900] = op::JUMPDEST;
        let bytecode = Bytecode::new_legacy(code.into());
        assert!(is_valid(&bytecode, 900));
        assert_eq!(bytecode.jump_table().scanned.load(Relaxed), 0);
        assert!(bytecode.jump_table().as_ref().is_proven(900));

        // Too many PUSH-like bytes before it fall back to scanning up to the target.
        let mut code = vec![op::PUSH32; 1000];
        code[900] = op::JUMPDEST;
        let bytecode = Bytecode::new_legacy(code.into());
        assert!(!is_valid(&bytecode, 900));
        assert_eq!(bytecode.jump_table().scanned.load(Relaxed), 924);
    }

    #[test]
    #[should_panic(expected = "slice bit length is less than bit_len")]
    fn test_jump_table_from_slice_panic() {
        let _ = JumpTable::from_slice(&[0x00], 10);
    }

    #[test]
    fn test_jump_table_from_slice() {
        let jump_table = JumpTable::from_slice(&[0x00], 3);
        assert_eq!(jump_table.len(), 3);
    }

    #[test]
    fn test_jump_table_is_valid() {
        let jump_table = JumpTable::from_slice(&[0x0D, 0x06], 13);

        assert_eq!(jump_table.len(), 13);

        assert!(jump_table.is_valid(0));
        assert!(!jump_table.is_valid(1));
        assert!(jump_table.is_valid(2));
        assert!(jump_table.is_valid(3));
        assert!(!jump_table.is_valid(4));
        assert!(!jump_table.is_valid(5));
        assert!(!jump_table.is_valid(6));
        assert!(!jump_table.is_valid(7));
        assert!(!jump_table.is_valid(8));
        assert!(jump_table.is_valid(9));
        assert!(jump_table.is_valid(10));
        assert!(!jump_table.is_valid(11));
        assert!(!jump_table.is_valid(12));
    }

    #[test]
    fn test_jump_table_debug_prints_hex_map() {
        let jump_table = JumpTable::from_slice(&[0x0D, 0x06], 13);

        assert_eq!(format!("{jump_table:?}"), "JumpTable { map: \"0d06\" }");
    }
}
