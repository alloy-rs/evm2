use super::{Gas, InstrStop, Result, Word};
use crate::{utils::num_words, version::GasParams};
use alloc::vec::Vec;
use core::{cmp::min, fmt, hint::cold_path, ops::Range};

/// Linear EVM memory.
pub struct Memory {
    data: Vec<u8>,
    memory_limit: u64,
}

impl Default for Memory {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Memory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Memory").field("len", &self.len()).field("data", &self.data).finish()
    }
}

impl Memory {
    /// Creates memory with the default capacity.
    #[inline]
    pub fn new() -> Self {
        Self::with_capacity(4 * 1024)
    }

    /// Creates memory with the requested capacity.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self { data: Vec::with_capacity(capacity), memory_limit: u64::MAX }
    }

    /// Returns the memory byte limit.
    #[inline]
    pub const fn memory_limit(&self) -> u64 {
        self.memory_limit
    }

    /// Sets the memory byte limit.
    #[inline]
    pub const fn set_memory_limit(&mut self, limit: u64) {
        self.memory_limit = limit;
    }

    /// Returns the memory length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns all initialized memory bytes.
    #[inline]
    pub const fn as_slice(&self) -> &[u8] {
        self.data.as_slice()
    }

    /// Returns a raw pointer to memory bytes.
    #[inline]
    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.data.as_mut_ptr()
    }

    /// Returns whether memory is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Clears memory while retaining the allocation.
    #[inline]
    pub fn clear(&mut self) {
        self.data.clear();
    }

    /// Returns the allocated size in bytes.
    #[inline]
    pub(crate) const fn capacity(&self) -> usize {
        self.data.capacity()
    }

    /// Frees the allocation beyond `capacity` bytes, keeping the contents if they fit.
    #[inline]
    pub(crate) fn shrink_to(&mut self, capacity: usize) {
        self.data.shrink_to(capacity);
    }

    #[inline]
    fn resize_to(&mut self, new_size: usize) {
        let len = self.data.len();
        if new_size <= len {
            self.data.truncate(new_size);
            return;
        }
        let capacity = self.data.capacity();
        if new_size > capacity {
            // Grow by a quarter, not by doubling, so a size just past a power of two does not
            // take twice what it needs.
            let new_capacity = new_size.max(capacity + capacity / 4);
            self.data.reserve_exact(new_capacity - len);
        }
        // `Vec::resize` would check the capacity again, on a path that memory expansion takes
        // often. SAFETY: `reserve_exact` guarantees `capacity >= len + additional >= new_size`, and
        // the new bytes are zeroed before the length grows over them.
        unsafe {
            self.data.as_mut_ptr().add(len).write_bytes(0, new_size - len);
            self.data.set_len(new_size);
        }
    }

    /// Resizes memory to cover `offset..offset + len`.
    ///
    /// Does not account for gas.
    #[inline]
    pub fn resize(&mut self, offset: usize, len: usize) -> Result {
        let Some(end) = offset.checked_add(len) else {
            return Err(InstrStop::MemoryOOG);
        };
        if end > self.data.len() {
            self.resize_to(end);
        }
        Ok(())
    }

    /// Resizes memory to cover `offset..offset + len` and charges EVM expansion gas.
    ///
    /// On `Ok`, `offset + len` does not overflow and memory is at least that long, even if
    /// memory was shrunk below the words that gas has already paid for: those words are zeroed
    /// back in without charging again. The `*_unchecked` accessors rely on this.
    #[inline]
    pub fn resize_evm(
        &mut self,
        gas: &mut Gas,
        gas_params: &GasParams,
        offset: usize,
        len: usize,
    ) -> Result {
        let end = offset.saturating_add(len);
        // `end > words_num * 32` is `num_words(end) > words_num`. Taking the minimum with the
        // length keeps the expansion and the bounds check in one branch.
        if end > self.len().min(gas.memory().words_num.wrapping_mul(32)) {
            return self.resize_evm_cold(gas, gas_params, end);
        }

        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn resize_evm_cold(&mut self, gas: &mut Gas, gas_params: &GasParams, end: usize) -> Result {
        let new_num_words = num_words(end);
        let Some(new_size) = new_num_words.checked_mul(32) else {
            cold_path();
            return Err(InstrStop::MemoryOOG);
        };

        if new_num_words > gas.memory().words_num {
            let cost = gas_params.memory_cost(new_num_words);
            let cost = gas.memory_mut().set_words_num(new_num_words, cost).unwrap_or_default();

            gas.spend(cost).map_err(|_| InstrStop::MemoryOOG)?;

            if self.limit_reached(new_num_words) {
                cold_path();
                return Err(InstrStop::MemoryLimitOOG);
            }
        }

        if new_size > self.len() {
            self.resize_to(new_size);
        }
        Ok(())
    }

    /// Returns whether `new_words` exceeds the memory limit.
    #[inline]
    pub const fn limit_reached(&self, new_words: usize) -> bool {
        new_words.saturating_mul(32) as u64 > self.memory_limit
    }

    /// Returns `offset..offset + len`.
    ///
    /// Takes one branch: memory is at most `isize::MAX` bytes long, so if `offset + len` wraps,
    /// `offset` or `len` is out of bounds. Masking `len` to its sign bit instead of using it
    /// directly lets the check fold away for constant and slice lengths.
    ///
    /// # Panics
    ///
    /// Panics if the range is out of bounds.
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    fn checked_range(&self, offset: usize, len: usize) -> Range<usize> {
        let end = offset.wrapping_add(len);
        if offset.max(end).max(len & !(isize::MAX as usize)) > self.len() {
            slice_oob(offset, len, self.len());
        }
        offset..end
    }

    /// Reads a word from memory.
    ///
    /// # Panics
    ///
    /// Panics if the range is out of bounds.
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub fn get_word(&self, offset: usize) -> Word {
        let range = self.checked_range(offset, 32);
        // SAFETY: `checked_range` returns an in-bounds range.
        let word = unsafe { self.data.get_unchecked(range) };
        Word::from_be_slice(word)
    }

    /// Writes bytes into memory.
    ///
    /// # Panics
    ///
    /// Panics if the range is out of bounds.
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub fn set(&mut self, offset: usize, value: &[u8]) {
        if !value.is_empty() {
            let range = self.checked_range(offset, value.len());
            // SAFETY: `checked_range` returns an in-bounds range.
            unsafe { self.data.get_unchecked_mut(range) }.copy_from_slice(value);
        }
    }

    /// Writes a data slice into memory with zero padding.
    ///
    /// # Panics
    ///
    /// Panics if the range is out of bounds.
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub fn set_data(&mut self, memory_offset: usize, data_offset: usize, len: usize, data: &[u8]) {
        if len == 0 {
            return;
        }
        let range = self.checked_range(memory_offset, len);
        // SAFETY: `checked_range` returns an in-bounds range.
        let dst = unsafe { self.data.get_unchecked_mut(range) };
        let data = data.get(data_offset..).unwrap_or_default();
        let (copied, zeroed) = dst.split_at_mut(min(len, data.len()));
        copied.copy_from_slice(&data[..copied.len()]);
        zeroed.fill(0);
    }

    /// Copies bytes within memory.
    ///
    /// # Panics
    ///
    /// Panics if the range is out of bounds.
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub fn copy(&mut self, dst: usize, src: usize, len: usize) {
        self.data.copy_within(src..src + len, dst);
    }

    /// Returns a memory slice.
    ///
    /// # Panics
    ///
    /// Panics if the range is out of bounds.
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub fn slice(&self, offset: usize, len: usize) -> &[u8] {
        if len == 0 {
            return &[];
        }
        let range = self.checked_range(offset, len);
        // SAFETY: `checked_range` returns an in-bounds range.
        unsafe { self.data.get_unchecked(range) }
    }

    /// Reads a word from memory without bounds checks.
    ///
    /// # Safety
    ///
    /// `offset..offset + 32` must be in bounds, such as after a successful
    /// [`resize_evm`](Self::resize_evm) of that range with no memory change in between.
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub unsafe fn get_word_unchecked(&self, offset: usize) -> Word {
        // SAFETY: The caller guarantees that the range is in bounds.
        let word = unsafe { self.unchecked_range(offset, 32) };
        Word::from_be_slice(word)
    }

    /// Writes bytes into memory without bounds checks.
    ///
    /// # Safety
    ///
    /// `offset..offset + value.len()` must be in bounds, as for
    /// [`get_word_unchecked`](Self::get_word_unchecked).
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub unsafe fn set_unchecked(&mut self, offset: usize, value: &[u8]) {
        // SAFETY: The caller guarantees that the range is in bounds.
        unsafe { self.unchecked_range_mut(offset, value.len()) }.copy_from_slice(value);
    }

    /// Writes a data slice into memory with zero padding without bounds checks on memory.
    ///
    /// `data_offset` and `len` may exceed `data`: the rest is zero-filled.
    ///
    /// # Safety
    ///
    /// `memory_offset..memory_offset + len` must be in bounds, as for
    /// [`get_word_unchecked`](Self::get_word_unchecked).
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub unsafe fn set_data_unchecked(
        &mut self,
        memory_offset: usize,
        data_offset: usize,
        len: usize,
        data: &[u8],
    ) {
        // SAFETY: The caller guarantees that the range is in bounds.
        let dst = unsafe { self.unchecked_range_mut(memory_offset, len) };
        let data = data.get(data_offset..).unwrap_or_default();
        let (copied, zeroed) = dst.split_at_mut(min(len, data.len()));
        copied.copy_from_slice(&data[..copied.len()]);
        zeroed.fill(0);
    }

    /// Copies bytes within memory without bounds checks.
    ///
    /// # Safety
    ///
    /// `dst..dst + len` and `src..src + len` must be in bounds, as for
    /// [`get_word_unchecked`](Self::get_word_unchecked).
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub unsafe fn copy_unchecked(&mut self, dst: usize, src: usize, len: usize) {
        debug_assert!(self.in_bounds(dst, len) && self.in_bounds(src, len));
        // SAFETY: The caller guarantees that both ranges are in bounds; `ptr::copy` allows overlap.
        unsafe {
            let ptr = self.data.as_mut_ptr();
            core::ptr::copy(ptr.add(src), ptr.add(dst), len);
        }
    }

    /// Returns a memory slice without bounds checks.
    ///
    /// # Safety
    ///
    /// `offset..offset + len` must be in bounds, as for
    /// [`get_word_unchecked`](Self::get_word_unchecked).
    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    pub unsafe fn slice_unchecked(&self, offset: usize, len: usize) -> &[u8] {
        // SAFETY: The caller guarantees that the range is in bounds.
        unsafe { self.unchecked_range(offset, len) }
    }

    #[inline]
    fn in_bounds(&self, offset: usize, len: usize) -> bool {
        offset.checked_add(len).is_some_and(|end| end <= self.len())
    }

    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    unsafe fn unchecked_range(&self, offset: usize, len: usize) -> &[u8] {
        debug_assert!(self.in_bounds(offset, len), "memory range out of bounds");
        // SAFETY: The caller guarantees that the range is in bounds.
        unsafe { self.data.get_unchecked(offset..offset + len) }
    }

    #[inline]
    #[cfg_attr(debug_assertions, track_caller)]
    unsafe fn unchecked_range_mut(&mut self, offset: usize, len: usize) -> &mut [u8] {
        debug_assert!(self.in_bounds(offset, len), "memory range out of bounds");
        // SAFETY: The caller guarantees that the range is in bounds.
        unsafe { self.data.get_unchecked_mut(offset..offset + len) }
    }
}

#[cold]
#[inline(never)]
#[track_caller]
fn slice_oob(offset: usize, len: usize, memory_len: usize) -> ! {
    panic!("memory slice out of bounds: offset {offset}, len {len}; memory len: {memory_len}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SpecId, Version};
    use core::assert_matches;

    #[test]
    fn test_num_words() {
        assert_eq!(num_words(0), 0);
        assert_eq!(num_words(1), 1);
        assert_eq!(num_words(31), 1);
        assert_eq!(num_words(32), 1);
        assert_eq!(num_words(33), 2);
        assert_eq!(num_words(63), 2);
        assert_eq!(num_words(64), 2);
        assert_eq!(num_words(65), 3);
        assert_eq!(num_words(usize::MAX - 31), usize::MAX / 32);
        assert_eq!(num_words(usize::MAX - 30), (usize::MAX / 32) + 1);
        assert_eq!(num_words(usize::MAX), (usize::MAX / 32) + 1);
    }

    #[test]
    fn resize_grows_capacity_by_a_quarter() {
        let mut memory = Memory::with_capacity(1024);
        memory.resize(0, 1025).unwrap();
        assert_eq!(memory.capacity(), 1280);
        memory.resize(0, 10_000).unwrap();
        assert_eq!(memory.capacity(), 10_000);
        memory.resize(0, 10_001).unwrap();
        assert_eq!(memory.capacity(), 12_500);
    }

    #[test]
    fn resize_zeroes_reused_capacity() {
        let mut memory = Memory::new();
        memory.resize(0, 64).unwrap();
        memory.set(0, &[0xff; 64]);
        memory.clear();
        memory.resize(0, 96).unwrap();
        assert_eq!(memory.as_slice(), [0; 96]);
    }

    #[test]
    fn resize_evm_accounts_expansion_gas() {
        let mut gas = Gas::new(100);
        let mut memory = Memory::new();

        let gas_params = Version::new(SpecId::FRONTIER).gas_params;
        memory.resize_evm(&mut gas, &gas_params, 0, 32).unwrap();
        assert_eq!(gas.remaining(), 97);
        assert_eq!(gas.memory().words_num, 1);
        assert_eq!(memory.len(), 32);

        let gas_params = Version::new(SpecId::FRONTIER).gas_params;
        memory.resize_evm(&mut gas, &gas_params, 0, 1).unwrap();
        assert_eq!(gas.remaining(), 97);
        assert_eq!(memory.len(), 32);

        let gas_params = Version::new(SpecId::FRONTIER).gas_params;
        memory.resize_evm(&mut gas, &gas_params, 0, 64).unwrap();
        assert_eq!(gas.remaining(), 94);
        assert_eq!(gas.memory().words_num, 2);
        assert_eq!(memory.len(), 64);
    }

    #[test]
    fn resize_evm_restores_paid_memory_without_charging() {
        let gas_params = Version::new(SpecId::FRONTIER).gas_params;
        let mut gas = Gas::new(100);
        let mut memory = Memory::new();
        memory.resize_evm(&mut gas, &gas_params, 0, 64).unwrap();
        memory.set(0, &[0xaa; 64]);
        assert_eq!(gas.remaining(), 94);

        memory.clear();
        memory.resize_evm(&mut gas, &gas_params, 32, 1).unwrap();
        assert_eq!(gas.remaining(), 94);
        assert_eq!(gas.memory().words_num, 2);
        assert_eq!(memory.as_slice(), [0; 64]);

        memory.resize_evm(&mut gas, &gas_params, 64, 1).unwrap();
        assert_eq!(gas.remaining(), 91);
        assert_eq!(memory.len(), 96);
    }

    #[test]
    fn resize_evm_respects_memory_limit() {
        let mut gas = Gas::new(100_000);
        let mut memory = Memory::new();
        memory.set_memory_limit(64);

        let gas_params = Version::new(SpecId::FRONTIER).gas_params;
        memory.resize_evm(&mut gas, &gas_params, 0, 32).unwrap();
        assert_eq!(memory.len(), 32);

        memory.resize_evm(&mut gas, &gas_params, 0, 64).unwrap();
        assert_eq!(memory.len(), 64);

        assert_matches!(
            memory.resize_evm(&mut gas, &gas_params, 0, 96),
            Err(InstrStop::MemoryLimitOOG)
        );
        assert_eq!(memory.len(), 64);
    }

    #[test]
    fn resize_evm_reports_the_limit_only_when_the_expansion_is_affordable() {
        let gas_params = Version::new(SpecId::FRONTIER).gas_params;
        let mut memory = Memory::new();
        memory.set_memory_limit(64);

        // Three words cost 9 gas.
        assert_matches!(
            memory.resize_evm(&mut Gas::new(8), &gas_params, 0, 96),
            Err(InstrStop::MemoryOOG)
        );
        assert_eq!(memory.len(), 0);

        assert_matches!(
            memory.resize_evm(&mut Gas::new(9), &gas_params, 0, 96),
            Err(InstrStop::MemoryLimitOOG)
        );
        assert_eq!(memory.len(), 0);
    }

    #[test]
    fn set_data_copies_and_zero_pads() {
        let mut memory = Memory::new();
        memory.resize(0, 8).unwrap();
        memory.set(0, &[0xff; 8]);

        memory.set_data(1, 2, 4, &[1, 2, 3, 4]);
        assert_eq!(memory.as_slice(), [0xff, 3, 4, 0, 0, 0xff, 0xff, 0xff]);

        memory.set_data(0, usize::MAX, 2, &[1, 2, 3, 4]);
        assert_eq!(memory.as_slice(), [0, 0, 4, 0, 0, 0xff, 0xff, 0xff]);
    }

    #[test]
    #[should_panic = "memory slice out of bounds"]
    fn set_data_panics_out_of_bounds() {
        let mut memory = Memory::new();
        memory.resize(0, 4).unwrap();
        memory.set_data(2, 0, 8, &[0xaa; 8]);
    }

    #[test]
    #[should_panic = "memory slice out of bounds"]
    fn set_data_panics_on_offset_overflow() {
        let mut memory = Memory::new();
        memory.resize(0, 4).unwrap();
        memory.set_data(usize::MAX, 0, 2, &[0xaa; 2]);
    }

    #[test]
    #[should_panic = "memory slice out of bounds"]
    fn get_word_panics_out_of_bounds() {
        Memory::new().get_word(0);
    }

    #[test]
    #[should_panic = "memory slice out of bounds"]
    fn set_panics_out_of_bounds() {
        Memory::new().set(0, &[1]);
    }

    #[test]
    #[should_panic = "memory slice out of bounds"]
    fn get_word_panics_on_offset_overflow() {
        let mut memory = Memory::new();
        memory.resize(0, 32).unwrap();
        memory.get_word(usize::MAX - 31);
    }

    #[test]
    #[should_panic = "memory slice out of bounds"]
    fn slice_panics_on_len_overflow() {
        let mut memory = Memory::new();
        memory.resize(0, 4).unwrap();
        memory.slice(1, usize::MAX);
    }

    #[test]
    #[should_panic = "memory slice out of bounds"]
    fn set_data_panics_on_len_overflow() {
        let mut memory = Memory::new();
        memory.resize(0, 4).unwrap();
        memory.set_data(2, 0, usize::MAX - 1, &[]);
    }
}
