//! Legacy bytecode padding and jump destination analysis.

use super::JumpTable;
use crate::interpreter::op;
use alloc::vec::Vec;
use alloy_primitives::Bytes;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

/// Analyzes the original, unpadded legacy bytecode to produce its jump table.
///
/// A `JUMPDEST` byte is a valid jump destination unless it is part of the data of a
/// `PUSH1..=PUSH32` instruction. This applies to every fork: the immediates of
/// `DUPN`/`SWAPN`/`EXCHANGE` are scanned as if they were opcodes.
#[inline]
pub fn analyze_legacy(bytecode: &[u8]) -> JumpTable {
    let mut jumps = JumpTable::new(bytecode.len());
    analyze_from(bytecode, jumps.as_mut_slice(), 0);
    jumps
}

/// Marks the jump destinations of `code` from the instruction at `start` on, and returns the
/// offset of the first instruction at or past the end of `code`.
///
/// `table` has a bit for each byte of `code`, at the same offset.
pub(super) fn analyze_from(code: &[u8], table: &mut [u8], start: usize) -> usize {
    // The SIMD kernels write whole table bytes, so they start at a block boundary.
    let aligned = start.next_multiple_of(16).min(code.len());
    let pc = analyze_scalar(&code[..aligned], table, start);
    let pc = analyze_simd(code, table, (aligned, pc - aligned));
    analyze_scalar(code, table, pc)
}

/// Marks the jump destinations of `code` from the instruction at `pc` on, and returns the offset
/// of the first instruction at or past the end of `code`.
#[inline]
fn analyze_scalar(code: &[u8], table: &mut [u8], pc: usize) -> usize {
    let range = code.as_ptr_range();
    let start = range.start;
    // A PUSH from the prefix can run past the end, so `wrapping_add` keeps this defined.
    let mut iterator = start.wrapping_add(pc);
    let end = range.end;

    while iterator < end {
        let last_byte = unsafe { *iterator };
        if last_byte == op::JUMPDEST {
            // SAFETY: Jumps are max length of the code.
            let offset = unsafe { iterator.offset_from_unsigned(start) };
            // SAFETY: `table` has a bit for each byte of `code`.
            unsafe { *table.get_unchecked_mut(offset / 8) |= 1 << (offset % 8) };
            iterator = unsafe { iterator.add(1) };
        } else {
            let push_offset = last_byte.wrapping_sub(op::PUSH1);
            if push_offset < 32 {
                // A trailing PUSH can advance past the bytecode allocation.
                // `wrapping_add` keeps that offset computation defined.
                iterator = iterator.wrapping_add(push_offset as usize + 2);
            } else {
                // SAFETY: Iterator access range is checked in the while loop.
                iterator = unsafe { iterator.add(1) };
            }
        }
    }
    iterator.addr() - start.addr()
}

/// Marks the jump destinations of the full SIMD blocks from the block at `pc`, entered at
/// `entry`, and returns the offset of the next instruction.
///
/// `pc` is a multiple of 16 and `entry` is at most 32.
#[inline]
fn analyze_simd(code: &[u8], table: &mut [u8], (pc, entry): (usize, usize)) -> usize {
    if code.len() < pc + 16 {
        return pc + entry;
    }
    core::cfg_select! {
        any(target_arch = "x86", target_arch = "x86_64") => x86::analyze(code, table, (pc, entry)),
        target_arch = "aarch64" => aarch64::analyze(code, table, (pc, entry)),
        _ => {
            let _ = table;
            pc + entry
        }
    }
}

/// Returns the distance from `pc` back to the nearest byte that could be a PUSH opcode whose
/// immediate covers `pc`, or zero if there is none, in which case `pc` starts an instruction.
///
/// An instruction that covers `pc` starts at most 32 bytes before it, with a PUSH long enough to
/// reach it. A byte found this way may itself be PUSH data, but no byte between it and `pc` can
/// be proven to start an instruction without decoding from before it.
#[inline]
pub(super) fn covering_push(code: &[u8], pc: usize) -> usize {
    let Some(start) = pc.checked_sub(32) else {
        return (1..=pc).find(|&d| covers(code[pc - d], d)).unwrap_or(0);
    };
    let window = code[start..pc].as_array::<32>().unwrap();
    let mask = core::cfg_select! {
        all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2") => {
            x86::covering_pushes(window)
        }
        target_arch = "aarch64" => aarch64::covering_pushes(window),
        _ => (0..32).fold(0, |mask, i| mask | (covers(window[i], 32 - i) as u32) << i),
    };
    if mask == 0 { 0 } else { mask.leading_zeros() as usize + 1 }
}

/// Returns whether `byte` could be a PUSH opcode whose immediate covers the byte `distance` after
/// it.
#[inline]
const fn covers(byte: u8, distance: usize) -> bool {
    byte.wrapping_sub(op::PUSH1 - 1 + distance as u8) <= 32 - distance as u8
}

/// `i - PUSH32` for each lane `i` of a 32-byte window. The byte in lane `i` covers the byte after
/// the window if adding this gives at most `i`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const COVER_OFFSETS: [u8; 32] = lanes(32, op::PUSH32.wrapping_neg());

/// Decodes `code` from the instruction at `pc` and returns the offset of the first instruction at
/// or after `end`.
#[inline]
pub(super) const fn next_instruction(code: &[u8], mut pc: usize, end: usize) -> usize {
    while pc < end {
        let push_offset = code[pc].wrapping_sub(op::PUSH1);
        pc += if push_offset < 32 { push_offset as usize + 2 } else { 1 };
    }
    pc
}

/// A SIMD kernel that analyzes blocks of [`Self::LEN`] bytes.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
trait Kernel {
    /// Jump destination bits of a block, one per byte.
    type Bits: Into<u128>;

    /// Offset of the first instruction in a block.
    type Entry: Entry;

    /// Block length in bytes.
    const LEN: usize = 8 * size_of::<Self::Bits>();

    /// Returns the JUMPDEST bits of the block at `ptr` that start an instruction, and moves
    /// `entry` to the next block.
    unsafe fn block(ptr: *const u8, entry: &mut Self::Entry) -> Self::Bits;
}

/// Analyzes full blocks with `K` from the block at `pc`, entered at `entry`, and returns the next
/// block and its entry.
///
/// # Safety
///
/// The CPU must support the kernel's target features, and `table` must have a bit for each byte
/// of `code`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
unsafe fn analyze_blocks<K: Kernel>(
    code: &[u8],
    table: &mut [u8],
    (mut pc, entry): (usize, usize),
) -> (usize, usize) {
    let mut entry = unsafe { K::Entry::new(entry) };
    while pc + K::LEN <= code.len() {
        // SAFETY: the block and its bits are in bounds.
        unsafe {
            let bits = K::block(code.as_ptr().add(pc), &mut entry).into().to_le_bytes();
            let dst = table.as_mut_ptr().add(pc / 8);
            core::ptr::copy_nonoverlapping(bits.as_ptr(), dst, K::LEN / 8);
        }
        pc += K::LEN;
    }
    (pc, unsafe { entry.offset() })
}

/// A kernel's representation of the offset of the first instruction in a block.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
trait Entry: Copy {
    /// Converts an offset, at most 32, to an entry.
    unsafe fn new(offset: usize) -> Self;

    /// Converts the entry to an offset.
    unsafe fn offset(self) -> usize;
}

/// Every opcode below this, including `0x80..` as signed bytes, is one byte long.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const PUSHX: i8 = op::PUSH1 as i8 - 1;

/// Subtracted from `max(opcode, PUSH1 - 1)` to get the length of an instruction.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const END_OFFSET: u8 = op::PUSH1 - 2;

/// Returns lanes counting up from `start`, restarting every `period` lanes.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const fn lanes<const N: usize>(period: usize, start: u8) -> [u8; N] {
    let mut lanes = [0; N];
    let mut i = 0;
    while i < N {
        lanes[i] = start.wrapping_add((i % period) as u8);
        i += 1;
    }
    lanes
}

/// Returns the JUMPDEST bits of a block without PUSH opcodes, clearing those the previous block's
/// PUSH covers, and moves `entry` to the next block.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
unsafe fn uncarried<E: Entry>(jumpdests: u64, entry: &mut E) -> u64 {
    let carried = unsafe { entry.offset() };
    *entry = unsafe { E::new(0) };
    // At most 32, so the shifts never overflow.
    jumpdests >> carried << carried
}

/// Maximum PUSH immediate length plus a terminating STOP.
const PADDING: usize = 33;

/// Appends zero padding unless the bytecode already ends with 33 zeros.
pub(super) fn pad_legacy(bytecode: Bytes) -> Bytes {
    if bytecode.is_empty() {
        return Bytes::from_static(&[op::STOP]);
    }
    if bytecode.ends_with(&[0; PADDING]) {
        return bytecode;
    }

    let padded_len = bytecode.len() + PADDING;
    // Growing owned input in place would reserve with amortized growth, leaving cached code with
    // up to twice its length, so reuse it only when the padding already fits.
    let copy = |bytecode: &[u8]| {
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(bytecode);
        padded.resize(padded_len, 0);
        Bytes::from(padded)
    };
    match bytecode.0.try_into_mut() {
        Ok(mut bytecode) if bytecode.capacity() >= padded_len => {
            bytecode.resize(padded_len, 0);
            bytecode.freeze().into()
        }
        Ok(bytecode) => copy(&bytecode),
        Err(bytecode) => copy(&bytecode),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::interpreter::opcode::OpCode;
    use alloc::vec;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    /// Returns the jump table of `code`, one instruction at a time.
    pub(in crate::bytecode) fn reference(code: &[u8]) -> Vec<u8> {
        let mut table = vec![0; code.len().div_ceil(8)];
        let mut pc = 0;
        while pc < code.len() {
            let last = code[pc];
            if last == op::JUMPDEST {
                table[pc / 8] |= 1 << (pc % 8);
            }
            let opcode = OpCode::new_or_unknown(last);
            pc += 1 + if opcode.is_push() { opcode.immediate_size() as usize } else { 0 };
        }
        table
    }

    /// Returns random bytecode of `len` bytes, drawn from one of several opcode mixes.
    pub(in crate::bytecode) fn random_code(rng: &mut StdRng, len: usize) -> Vec<u8> {
        const DENSE: &[u8] = &[
            op::PUSH1,
            op::PUSH1,
            op::PUSH2,
            op::PUSH4,
            op::PUSH32,
            op::JUMPDEST,
            op::JUMPDEST,
            op::STOP,
            op::ADD,
            op::DUPN,
            0x80,
            0xff,
        ];
        let kind = rng.random_range(0..6);
        let mut code = Vec::with_capacity(len);
        while code.len() < len {
            let byte = match kind {
                0 => rng.random(),
                1 => DENSE[rng.random_range(0..DENSE.len())],
                // No PUSH opcodes.
                2 => match rng.random() {
                    op::PUSH1..=op::PUSH32 => op::JUMPDEST,
                    byte => byte,
                },
                3 => [op::PUSH1, op::JUMPDEST, op::ADD][rng.random_range(0..3)],
                // Rare PUSH opcodes.
                4 => match rng.random_range(0..64) {
                    0 => rng.random_range(op::PUSH1..=op::PUSH32),
                    1..8 => op::JUMPDEST,
                    _ => op::ADD,
                },
                // Instructions with random immediates.
                _ => {
                    let byte = rng.random();
                    code.push(byte);
                    if (op::PUSH1..=op::PUSH32).contains(&byte) {
                        for _ in 0..=byte - op::PUSH1 {
                            code.push(rng.random());
                        }
                    }
                    continue;
                }
            };
            code.push(byte);
        }
        code.truncate(len);
        code
    }

    /// Checks that `simd`, between the scalar loops of [`analyze_from`], matches [`reference`]
    /// from several instruction starts, on bytecode ending in PUSH instructions and on random
    /// bytecode.
    pub(super) fn check_simd(simd: impl Fn(&[u8], &mut [u8], (usize, usize)) -> usize) {
        let check = |code: &[u8]| {
            let expected = reference(code);
            for start in [0, 1, 17, code.len() / 2] {
                let start = next_instruction(code, 0, start.min(code.len()));
                let mut table = vec![0; code.len().div_ceil(8)];
                let aligned = start.next_multiple_of(16).min(code.len());
                let pc = analyze_scalar(&code[..aligned], &mut table, start);
                let pc = simd(code, &mut table, (aligned, pc - aligned));
                let end = analyze_scalar(code, &mut table, pc);
                let hex = alloy_primitives::hex::encode(code);
                assert_eq!(end, next_instruction(code, start, code.len()), "{start} {hex}");
                let mut expected = expected.clone();
                for pc in 0..start.min(code.len()) {
                    expected[pc / 8] &= !(1 << (pc % 8));
                }
                assert_eq!(table, expected, "{start} {hex}");
            }
        };

        // Every PUSH near the end, with several trailing opcode patterns.
        let endings: [&[u8]; 4] = [&[], &[op::STOP], &[op::DUPN], &[op::DUPN, op::STOP]];
        for len in 16usize..160 {
            for at in len.saturating_sub(40)..len {
                for push in op::PUSH1..=op::PUSH32 {
                    for ending in endings.into_iter().filter(|ending| at + ending.len() < len) {
                        let mut code = vec![op::JUMPDEST; len];
                        code[at] = push;
                        code[len - ending.len()..].copy_from_slice(ending);
                        check(&code);
                    }
                }
            }
        }

        let mut rng = StdRng::seed_from_u64(0);
        for i in 0..600 {
            let len = if i < 400 { i } else { rng.random_range(400..5000) };
            for _ in 0..8 {
                check(&random_code(&mut rng, len));
            }
        }
    }

    #[test]
    fn covering_push_finds_the_nearest_reaching_push() {
        let mut rng = StdRng::seed_from_u64(0);
        for _ in 0..10_000 {
            let code = (0..rng.random_range(1..80))
                .map(|_| rng.random_range(op::PUSH1 - 2..=op::PUSH32 + 1))
                .collect::<Vec<_>>();
            for pc in 0..code.len() {
                let expected = (1..=pc.min(32))
                    .find(|&d| (op::PUSH1 - 1 + d as u8..=op::PUSH32).contains(&code[pc - d]))
                    .unwrap_or(0);
                assert_eq!(covering_push(&code, pc), expected, "{pc} {code:?}");
            }
        }
    }

    #[test]
    fn test_simd_matches_reference() {
        check_simd(analyze_simd);
    }

    #[test]
    fn test_bytecode_ends_with_stop_still_padded() {
        let bytecode = vec![op::PUSH1, 0x01, op::PUSH1, 0x02, op::ADD, op::STOP];
        let padded_bytecode = pad_legacy(bytecode.clone().into());
        assert_eq!(padded_bytecode.len(), bytecode.len() + 33);
    }

    #[test]
    fn test_bytecode_ends_without_stop_requires_padding() {
        let bytecode = vec![op::PUSH1, 0x01, op::PUSH1, 0x02, op::ADD];
        let padded_bytecode = pad_legacy(bytecode.clone().into());
        assert_eq!(padded_bytecode.len(), bytecode.len() + 33);
    }

    #[test]
    fn test_bytecode_ends_with_push16() {
        let bytecode = vec![op::PUSH1, 0x01, op::PUSH16];
        let padded_bytecode = pad_legacy(bytecode.clone().into());
        assert_eq!(padded_bytecode.len(), bytecode.len() + 33);
    }

    #[test]
    fn test_bytecode_ends_with_push2() {
        let bytecode = vec![op::PUSH1, 0x01, op::PUSH2, 0x02];
        let padded_bytecode = pad_legacy(bytecode.clone().into());
        assert_eq!(padded_bytecode.len(), bytecode.len() + 33);
    }

    #[test]
    fn test_bytecode_with_jumpdest_at_start() {
        let bytecode = vec![op::JUMPDEST, op::PUSH1, 0x01, op::STOP];
        let jump_table = analyze_legacy(&bytecode);
        assert!(jump_table.is_valid(0)); // First byte should be a valid jumpdest
    }

    #[test]
    fn test_bytecode_with_jumpdest_after_push() {
        let bytecode = vec![op::PUSH1, 0x01, op::JUMPDEST, op::STOP];
        let jump_table = analyze_legacy(&bytecode);
        assert!(jump_table.is_valid(2)); // JUMPDEST should be at position 2
    }

    #[test]
    fn test_bytecode_with_multiple_jumpdests() {
        let bytecode = vec![op::JUMPDEST, op::PUSH1, 0x01, op::JUMPDEST, op::STOP];
        let jump_table = analyze_legacy(&bytecode);
        assert!(jump_table.is_valid(0)); // First JUMPDEST
        assert!(jump_table.is_valid(3)); // Second JUMPDEST
    }

    #[test]
    fn test_bytecode_with_max_push32() {
        let bytecode = vec![op::PUSH32];
        let padded_bytecode = pad_legacy(bytecode.clone().into());
        assert_eq!(padded_bytecode.len(), bytecode.len() + 33); // PUSH32 + 32 bytes + STOP
    }

    #[test]
    fn test_truncated_pushes_are_padded_without_inbounds_pointer_advance() {
        for push in op::PUSH1..=op::PUSH32 {
            let bytecode = vec![push];
            let jump_table = analyze_legacy(&bytecode);
            assert_eq!(jump_table.len(), bytecode.len());
            assert!(!jump_table.is_valid(0));
            let padded_bytecode = pad_legacy(bytecode.clone().into());
            let push_immediate_len = (push - op::PUSH1 + 1) as usize;
            assert_eq!(padded_bytecode.len(), bytecode.len() + 33);
            assert!(padded_bytecode.len() > bytecode.len() + push_immediate_len);
        }
    }

    #[test]
    fn test_bytecode_with_invalid_opcode() {
        let bytecode = vec![0xFF, op::STOP]; // 0xFF is an invalid opcode
        let jump_table = analyze_legacy(&bytecode);
        assert!(!jump_table.is_valid(0)); // Invalid opcode should not be a jumpdest
    }

    #[test]
    fn test_bytecode_with_sequential_pushes() {
        let bytecode = vec![
            op::PUSH1,
            0x01,
            op::PUSH2,
            0x02,
            0x03,
            op::PUSH4,
            0x04,
            0x05,
            0x06,
            0x07,
            op::STOP,
        ];
        let jump_table = analyze_legacy(&bytecode);
        let padded_bytecode = pad_legacy(bytecode.clone().into());
        assert_eq!(padded_bytecode.len(), bytecode.len() + 33);
        assert!(!jump_table.is_valid(0)); // PUSH1
        assert!(!jump_table.is_valid(2)); // PUSH2
        assert!(!jump_table.is_valid(5)); // PUSH4
    }

    #[test]
    fn test_bytecode_with_jumpdest_in_push_data() {
        let bytecode = vec![
            op::PUSH2,
            op::JUMPDEST, // This should not be treated as a JUMPDEST
            0x02,
            op::STOP,
        ];
        let jump_table = analyze_legacy(&bytecode);
        assert!(!jump_table.is_valid(1)); // JUMPDEST in push data should not be valid
    }

    #[test]
    fn test_bytecode_ends_with_immediate_opcode_and_stop_requires_padding() {
        // For SWAPN/DUPN/EXCHANGE, the STOP (0x00) is consumed as the immediate operand,
        // not as an actual STOP instruction, so padding is needed.
        // The fixed padding supplies both the immediate and a terminating STOP.
        for op in [op::SWAPN, op::DUPN, op::EXCHANGE] {
            for bytecode in [vec![op], vec![op, op::STOP]] {
                let original_len = bytecode.len();
                let padded_bytecode = pad_legacy(bytecode.into());
                assert_eq!(padded_bytecode.len(), original_len + 33);
                assert_eq!(padded_bytecode[0], op);
                assert_eq!(padded_bytecode[1], op::STOP);
                assert_eq!(padded_bytecode[2], op::STOP);
            }
        }
    }

    #[test]
    fn padding_zero_suffix_boundary() {
        for len in [1, 32, 33, 34, 65] {
            let raw = Bytes::from(vec![0; len]);
            let padded = pad_legacy(raw.clone());
            if len >= 33 {
                assert_eq!(padded.len(), len);
                assert_eq!(padded.as_ptr(), raw.as_ptr());
            } else {
                assert_eq!(padded.len(), len + 33);
            }
            assert!(padded.iter().all(|&byte| byte == 0));
        }

        // Every byte of the suffix must be zero to skip padding.
        for nonzero in 0..33 {
            let mut raw = vec![0; 33];
            raw[nonzero] = op::JUMPDEST;
            let padded = pad_legacy(raw.clone().into());
            assert_eq!(padded.len(), 66);
            assert_eq!(&padded[..33], &raw);
            assert_eq!(&padded[33..], &[0; 33]);
        }
    }

    #[test]
    fn padding_reuses_owned_capacity() {
        let mut raw = Vec::with_capacity(34);
        raw.push(op::PUSH32);
        let raw = Bytes::from(raw);
        let ptr = raw.as_ptr();
        let padded = pad_legacy(raw);
        assert_eq!(padded.as_ptr(), ptr);
        assert_eq!(padded.len(), 34);
        assert_eq!(&padded[1..], &[0; 33]);
    }

    #[test]
    fn padding_owned_input_is_exact() {
        let padded = pad_legacy(vec![op::JUMPDEST; 100].into());
        assert_eq!(padded.len(), 133);
        assert_eq!(padded.0.try_into_mut().unwrap().capacity(), 133);
    }

    #[test]
    fn padding_releases_shared_input() {
        let raw = Bytes::from([op::PUSH32]);
        let padded = pad_legacy(raw.clone());
        assert!(raw.is_unique());
        assert_ne!(padded.as_ptr(), raw.as_ptr());
        assert_eq!(&raw[..], &[op::PUSH32]);
        assert_eq!(padded.len(), 34);
        assert_eq!(&padded[1..], &[0; 33]);
    }
}
