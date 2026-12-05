use super::{InstrStop, Result};
use crate::{
    constants::STACK_LIMIT,
    utils::{WordExt, write_u64, write_word},
};
use alloy_primitives::U256;
use core::{
    debug_assert_matches, fmt,
    hint::cold_path,
    marker::PhantomData,
    mem::MaybeUninit,
    ops::{Deref, DerefMut},
};

/// EVM stack word.
pub type Word = U256;

/// Units of [`RawStack`]'s stored length per stack word: the word size in bytes for the tail-call
/// dispatch on x86-64, where an address scale stops at 8 and a word index costs a shift, and 1
/// elsewhere, where the scale is free or the table dispatch only reads the length at its entry.
const RAW_LEN_SCALE: usize =
    if cfg!(all(tco, target_arch = "x86_64")) { size_of::<Word>() } else { 1 };

/// Operand stack storage.
///
/// Aligned to the word size so that no word crosses a cache line. Loads and stores that cross a
/// line are slower and cannot use store-to-load forwarding.
#[repr(C, align(32))]
pub(crate) struct StackBacking(pub(crate) [MaybeUninit<Word>; STACK_LIMIT]);

/// Immutable EVM operand stack.
#[derive(Clone, Copy)]
pub struct StackRef<'a> {
    stack: &'a StackBacking,
    len: usize,
}

/// Mutable EVM operand stack.
pub struct Stack<'a> {
    pub(crate) stack: &'a mut StackBacking,
    pub(crate) len: usize,
}

/// Raw mutable EVM operand stack.
#[derive(Clone, Copy)]
pub(crate) struct RawStack<'a> {
    stack: *mut StackBacking,
    /// Length in units of [`RAW_LEN_SCALE`] per word.
    len: usize,
    marker: PhantomData<&'a mut StackBacking>,
}

/// Borrowed mutable EVM operand stack.
///
/// `S` says where the top word lives: in the stack memory like every other word, or in a local
/// that the tail-call dispatch passes between handlers in registers.
pub struct StackMut<'a, S: TopSlot = InMemory> {
    pub(crate) stack: &'a mut StackBacking,
    pub(crate) len: &'a mut usize,
    top: S,
}

/// Where a [`StackMut`] keeps its top word.
pub trait TopSlot: Copy + sealed::Sealed {
    /// Returns the local that can hold the top word, cached or not.
    #[doc(hidden)]
    fn slot(&mut self) -> Option<&mut CachedTop>;

    /// Returns the local while it holds the top word.
    #[doc(hidden)]
    fn cached(&mut self) -> Option<&mut CachedTop> {
        self.slot().filter(|top| !top.in_memory)
    }

    #[doc(hidden)]
    fn cached_ref(&self) -> Option<&CachedTop>;
}

/// A [`TopSlot`] that keeps the top word in the stack memory.
#[derive(Clone, Copy, Debug)]
pub struct InMemory;

impl TopSlot for InMemory {
    #[inline(always)]
    fn slot(&mut self) -> Option<&mut CachedTop> {
        None
    }

    #[inline(always)]
    fn cached_ref(&self) -> Option<&CachedTop> {
        None
    }
}

/// A [`TopSlot`] that keeps the top word in a [`CachedTop`] until an operation needs it in memory,
/// and moves new top words there.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct Cached(core::ptr::NonNull<CachedTop>);

impl TopSlot for Cached {
    #[inline(always)]
    fn slot(&mut self) -> Option<&mut CachedTop> {
        // SAFETY: `Stack::as_mut_cached` borrows the `CachedTop` for the view's lifetime.
        Some(unsafe { self.0.as_mut() })
    }

    #[inline(always)]
    fn cached_ref(&self) -> Option<&CachedTop> {
        // SAFETY: As in `cached`.
        let top = unsafe { self.0.as_ref() };
        (!top.in_memory).then_some(top)
    }
}

/// The top word of a stack that the tail-call dispatch passes between handlers in registers. While
/// it is cached, the top slot in memory is stale.
#[doc(hidden)]
#[derive(Debug)]
#[allow(missing_copy_implementations)] // A copy would detach from the view that updates it.
pub struct CachedTop {
    pub(crate) word: Word,
    /// Whether the stack memory holds the whole stack again: the word was written back to its
    /// slot, or the instruction popped it.
    pub(crate) in_memory: bool,
}

impl CachedTop {
    /// Makes `value` the top word of a stack whose new top slot is `slot`.
    ///
    /// # Safety
    ///
    /// `slot` must be the slot above the current top word, which must be in its slot or cached.
    #[inline(always)]
    unsafe fn push(&mut self, slot: *mut Word, value: Word) {
        if !self.in_memory {
            unsafe { write_word(slot.sub(1), self.word) };
        }
        self.word = value;
        self.in_memory = false;
    }
}

mod sealed {
    #[allow(unnameable_types)]
    pub trait Sealed {}

    impl Sealed for super::InMemory {}

    impl Sealed for super::Cached {}
}

/// The stack slots of an instruction's inputs and output, deepest first, as set up by
/// [`StackMut::instr_stack_setup`].
#[derive(Debug)]
pub struct StackWindow {
    ptr: *mut Word,
    input: usize,
    output: usize,
    /// Whether the output and the inputs' top word live outside the stack memory.
    cached: bool,
    /// The output slot: the cached top word.
    out: *mut Word,
    /// The inputs' top word, when the output slot does not hold it.
    old_top: MaybeUninit<Word>,
}

/// The output slot of an instruction, as a mutable word.
#[derive(Debug)]
pub struct StackOut<'a> {
    slot: &'a mut Word,
    /// Whether the slot is the cached top word rather than stack memory.
    cached: bool,
}

impl StackOut<'_> {
    /// Writes `value` like [`WordExt::write`].
    #[inline(always)]
    pub fn write(&mut self, value: Word) {
        if self.cached {
            // SAFETY: The slot is valid for writes.
            unsafe { write_cached(self.slot, value) };
            return;
        }
        self.slot.write(value);
    }

    /// Writes `value` like [`WordExt::write_u64`].
    #[inline(always)]
    pub fn write_u64(&mut self, value: u64) {
        if self.cached {
            // SAFETY: The slot is valid for writes.
            unsafe { write_cached(self.slot, Word::from(value)) };
            return;
        }
        self.slot.write_u64(value);
    }
}

/// Writes the cached top word with 16-byte vector stores, without inline assembly, so that LLVM
/// keeps the word in the vector registers that carry it between handlers.
///
/// # Safety
///
/// `dst` must be valid for writes of a word.
#[inline(always)]
#[allow(clippy::missing_const_for_fn)] // The intrinsics are not const.
unsafe fn write_cached(dst: *mut Word, value: Word) {
    core::cfg_select! {
        all(target_arch = "x86_64", not(miri)) => unsafe {
            use core::arch::x86_64::{__m128i, _mm_set_epi64x, _mm_storeu_si128};
            let [l0, l1, l2, l3] = value.into_limbs().map(|l| l as i64);
            _mm_storeu_si128(dst.cast(), _mm_set_epi64x(l1, l0));
            _mm_storeu_si128(dst.cast::<__m128i>().add(1), _mm_set_epi64x(l3, l2));
        },
        _ => unsafe { dst.write(value) },
    }
}

impl Deref for StackOut<'_> {
    type Target = Word;

    #[inline(always)]
    fn deref(&self) -> &Word {
        self.slot
    }
}

impl DerefMut for StackOut<'_> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Word {
        self.slot
    }
}

impl StackWindow {
    /// Returns output slot `i`, counting from the deepest input or output.
    ///
    /// # Safety
    ///
    /// The slot must be in the window, and no other reference to it may be live.
    #[inline(always)]
    pub unsafe fn output<'a>(&mut self, i: usize) -> StackOut<'a> {
        StackOut { slot: unsafe { &mut *self.slot(i) }, cached: self.cached }
    }

    /// Returns slot `i`, counting from the deepest input or output.
    #[inline(always)]
    pub const fn slot(&mut self, i: usize) -> *mut Word {
        if self.cached {
            if i == 0 && self.output == 1 {
                return self.out;
            }
            if i + 1 == self.input {
                return self.old_top.as_mut_ptr();
            }
        }
        // SAFETY: The window covers `max(input, output)` slots.
        unsafe { self.ptr.add(i) }
    }
}

impl fmt::Debug for StackRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl fmt::Debug for Stack<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl<S: TopSlot> fmt::Debug for StackMut<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let top = self.cached_top();
        // SAFETY: The words below the length are initialized, except a cached top word's slot.
        let memory = unsafe {
            core::slice::from_raw_parts(self.as_word_ptr(), self.len() - top.is_some() as usize)
        };
        f.debug_list().entries(memory).entries(top).finish()
    }
}

impl<'a> StackRef<'a> {
    pub(crate) const CAPACITY: usize = STACK_LIMIT;

    #[inline]
    pub(crate) const fn new(stack: &'a StackBacking, len: usize) -> Self {
        debug_assert!(len <= Self::CAPACITY);
        Self { stack, len }
    }

    #[inline]
    const fn as_word_ptr(&self) -> *const Word {
        self.stack.0.as_ptr().cast()
    }

    /// Returns the stack length.
    #[inline]
    pub const fn len(&self) -> usize {
        let len = self.len;
        // SAFETY: Type invariant.
        unsafe { core::hint::assert_unchecked(len <= Self::CAPACITY) };
        len
    }

    /// Returns whether the stack is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the stack contents as a slice.
    #[inline]
    pub const fn as_slice(&self) -> &[Word] {
        unsafe { core::slice::from_raw_parts(self.as_word_ptr(), self.len()) }
    }

    /// Returns the `n`th stack word from the top.
    #[inline]
    pub fn peek(&self, n: usize) -> Option<Word> {
        let depth = n.checked_add(1)?;
        self.as_slice().get(self.len().checked_sub(depth)?).copied()
    }

    /// Returns `N` stack words from the top.
    #[inline]
    pub fn peekn<const N: usize>(&self) -> Option<[Word; N]> {
        let len = self.len();
        if len < N {
            cold_path();
            return None;
        }
        let stack = self.as_slice();
        Some(core::array::from_fn(|i| stack[len - 1 - i]))
    }
}

impl Deref for StackRef<'_> {
    type Target = [Word];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl PartialEq for StackRef<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<[Word]> for StackRef<'_> {
    #[inline]
    fn eq(&self, other: &[Word]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[Word]> for StackRef<'_> {
    #[inline]
    fn eq(&self, other: &&[Word]) -> bool {
        self.as_slice() == *other
    }
}

impl<const N: usize> PartialEq<[Word; N]> for StackRef<'_> {
    #[inline]
    fn eq(&self, other: &[Word; N]) -> bool {
        self.as_slice() == other
    }
}

impl Eq for StackRef<'_> {}

impl<'a> Stack<'a> {
    pub(crate) const CAPACITY: usize = STACK_LIMIT;

    #[inline(always)]
    pub(crate) const fn new(stack: &'a mut StackBacking, len: usize) -> Self {
        debug_assert!(len <= Self::CAPACITY);
        Self { stack, len }
    }

    #[inline(always)]
    pub(crate) const fn as_mut(&mut self) -> StackMut<'_> {
        StackMut { stack: self.stack, len: &mut self.len, top: InMemory }
    }

    /// Returns a view whose top word is `top`, whose slot is stale unless `top` is in memory.
    #[inline(always)]
    #[cfg(tco)]
    pub(crate) const fn as_mut_cached<'b>(
        &'b mut self,
        top: &'b mut CachedTop,
    ) -> StackMut<'b, Cached> {
        debug_assert!(self.len > 0 || top.in_memory);
        StackMut {
            stack: self.stack,
            len: &mut self.len,
            top: Cached(core::ptr::NonNull::from_mut(top)),
        }
    }

    #[inline]
    const fn as_word_ptr(&self) -> *const Word {
        self.stack.0.as_ptr().cast()
    }

    /// Returns the stack length.
    #[inline]
    pub const fn len(&self) -> usize {
        let len = self.len;
        // SAFETY: Type invariant. Can be broken on overflow/underflow, so it's on the caller's to
        // not call this after.
        unsafe { core::hint::assert_unchecked(len <= Self::CAPACITY) };
        len
    }

    /// Returns whether the stack is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the stack contents as a slice.
    #[inline]
    pub const fn as_slice(&self) -> &[Word] {
        unsafe { core::slice::from_raw_parts(self.as_word_ptr(), self.len()) }
    }
}

impl<'a> RawStack<'a> {
    #[inline(always)]
    pub(crate) const fn new(stack: *mut StackBacking, len: usize) -> Self {
        debug_assert!(len <= Stack::CAPACITY);
        Self { stack, len: len * RAW_LEN_SCALE, marker: PhantomData }
    }

    #[inline(always)]
    pub(crate) const fn len(self) -> usize {
        let raw = self.len;
        // Only the scaled length gets these facts, so that the table backends compile unchanged.
        if RAW_LEN_SCALE > 1 {
            // SAFETY: Type invariant.
            unsafe {
                core::hint::assert_unchecked(raw.is_multiple_of(RAW_LEN_SCALE));
                core::hint::assert_unchecked(raw <= Stack::CAPACITY * RAW_LEN_SCALE);
            }
        }
        raw / RAW_LEN_SCALE
    }

    #[inline(always)]
    #[cfg(tco)]
    pub(crate) const fn set_len(&mut self, len: usize) {
        debug_assert!(len <= Stack::CAPACITY);
        // Add the word delta to the stored length instead of scaling `len`, so that a push or pop
        // compiles to `stored ± RAW_LEN_SCALE` rather than `(stored / RAW_LEN_SCALE ± 1) *
        // RAW_LEN_SCALE`.
        self.len = self.len.wrapping_add(len.wrapping_sub(self.len()).wrapping_mul(RAW_LEN_SCALE));
    }

    /// Returns the top slot.
    ///
    /// # Safety
    ///
    /// The stack must not be empty.
    #[inline(always)]
    #[cfg(tco)]
    pub(crate) const unsafe fn top_ptr(self) -> *mut Word {
        unsafe { self.stack.cast::<Word>().add(self.len() - 1) }
    }

    /// Borrows the stack backing.
    ///
    /// # Safety
    ///
    /// No access to the interpreter stack may occur until the returned `Stack` is dropped.
    #[inline(always)]
    pub(crate) unsafe fn borrow(&mut self) -> Stack<'_> {
        // SAFETY: The caller upholds exclusive access to the stack backing.
        Stack::new(unsafe { &mut *self.stack }, self.len())
    }
}

impl<'a> StackMut<'a> {
    pub(crate) const CAPACITY: usize = STACK_LIMIT;

    #[inline(always)]
    pub(crate) const fn new(stack: &'a mut StackBacking, len: &'a mut usize) -> Self {
        debug_assert!(*len <= Self::CAPACITY);
        Self { stack, len, top: InMemory }
    }

    /// Returns the stack contents as a slice.
    #[inline]
    pub const fn as_slice(&self) -> &[Word] {
        unsafe { core::slice::from_raw_parts(self.as_word_ptr(), self.len()) }
    }
}

impl<'a, S: TopSlot> StackMut<'a, S> {
    #[inline(always)]
    pub(crate) const fn reborrow(&mut self) -> StackMut<'_, S> {
        StackMut { stack: self.stack, len: self.len, top: self.top }
    }

    /// Returns the top word if it is cached outside the stack memory.
    #[inline(always)]
    fn cached_top(&self) -> Option<&Word> {
        self.top.cached_ref().map(|top| &top.word)
    }

    /// Returns the top word if it is cached outside the stack memory.
    #[inline(always)]
    fn cached_top_mut(&mut self) -> Option<&mut Word> {
        self.top.cached().map(|top| &mut top.word)
    }

    /// Writes a cached top word back to its slot, so that the stack memory holds the whole stack.
    #[inline(always)]
    fn flush(&mut self) {
        let ptr = self.as_word_mut_ptr();
        let len = self.len();
        if let Some(top) = self.top.cached() {
            // SAFETY: A cached top word means the stack is not empty.
            unsafe { write_word(ptr.add(len - 1), top.word) };
            top.in_memory = true;
        }
    }

    /// Consumes this borrowed stack and returns its raw word pointer and length.
    ///
    /// # Safety
    ///
    /// The caller must keep the length at or below [`STACK_LIMIT`] and ensure the first `len`
    /// words are initialized before creating another stack view.
    #[inline]
    pub unsafe fn into_raw_parts(mut self) -> (*mut Word, &'a mut usize) {
        self.flush();
        (self.as_word_mut_ptr(), self.len)
    }

    #[inline]
    const fn as_word_ptr(&self) -> *const Word {
        self.stack.0.as_ptr().cast()
    }

    #[inline]
    const fn as_word_mut_ptr(&mut self) -> *mut Word {
        self.stack.0.as_mut_ptr().cast()
    }

    /// Returns the stack length.
    #[inline]
    pub const fn len(&self) -> usize {
        let len = *self.len;
        // SAFETY: Type invariant. Can be broken on overflow/underflow, so it's on the caller's to
        // not call this after.
        unsafe { core::hint::assert_unchecked(len <= STACK_LIMIT) };
        len
    }

    /// Returns whether the stack is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the `n`th stack word from the top.
    #[inline]
    pub fn peek(&self, n: usize) -> Option<Word> {
        let index = self.len().checked_sub(n.checked_add(1)?)?;
        if n == 0
            && let Some(top) = self.cached_top()
        {
            return Some(*top);
        }
        // SAFETY: `index` is below the length, and below a cached top word.
        Some(unsafe { *self.as_word_ptr().add(index) })
    }

    /// Returns `N` stack words from the top.
    #[inline]
    pub fn peekn<const N: usize>(&self) -> Option<[Word; N]> {
        if self.len() < N {
            cold_path();
            return None;
        }
        Some(core::array::from_fn(|i| self.peek(i).unwrap()))
    }

    /// Returns the stack contents as a slice.
    #[inline]
    pub fn as_slice_mut(&mut self) -> &mut [Word] {
        self.flush();
        unsafe { core::slice::from_raw_parts_mut(self.as_word_mut_ptr(), self.len()) }
    }

    /// Checks that an instruction can consume `input` words and produce `output` words.
    #[inline(always)]
    #[cfg(test)]
    pub(crate) fn check_bounds(&self, input: usize, output: usize) -> Result {
        Self::check_bounds_(self.len(), input, output)
    }

    #[inline(always)]
    fn check_bounds_(len: usize, input: usize, output: usize) -> Result {
        debug_assert!(len <= STACK_LIMIT);
        debug_assert_matches!(output, 0 | 1);
        if len < input {
            cold_path();
            return Err(InstrStop::StackUnderflow);
        }
        if output > input && len - input == STACK_LIMIT {
            cold_path();
            return Err(InstrStop::StackOverflow);
        }
        Ok(())
    }

    /// Checks that an instruction can consume `input` words and produce `output` words, and
    /// returns their slots.
    #[inline(always)]
    pub(crate) fn instr_stack_setup(&mut self, input: usize, output: usize) -> Result<StackWindow> {
        let len = self.len();
        // Validate before committing the new length. On failure the length must stay intact:
        // the dispatch loop still fires `step_end` (and exposes `Interpreter::stack()`) with this
        // length live before it observes the error, so a wrapped length would be read by
        // inspectors. `check_bounds_` guarantees `len >= input` and `len - input + output <=
        // CAPACITY`, so the update below neither underflows nor overflows.
        Self::check_bounds_(len, input, output)?;
        *self.len = len - input + output;
        debug_assert!(*self.len <= STACK_LIMIT);
        let ptr = unsafe { self.as_word_mut_ptr().add(len).sub(input) };
        let mut window = StackWindow {
            ptr,
            input,
            output,
            cached: false,
            out: ptr,
            old_top: MaybeUninit::uninit(),
        };
        let Some(top) = self.top.slot() else { return Ok(window) };
        if !top.in_memory {
            window.cached = true;
            match (input, output) {
                (0, 0) | (1, 1) => {}
                // The old top word moves to its slot, and the output replaces it.
                (0, _) => unsafe { write_word(ptr.sub(1), top.word) },
                // The deepest input is the output slot, and the top word moves to its own slot.
                (_, 1) => {
                    window.old_top.write(top.word);
                    top.word = unsafe { *ptr };
                }
                // The instruction pops the top word, so memory holds the rest of the stack.
                _ => {
                    window.old_top.write(top.word);
                    top.in_memory = true;
                }
            }
        } else if output == 1 {
            // The output becomes the cached top word, and the inputs stay in memory.
            window.cached = true;
            if input > 1 {
                window.old_top.write(unsafe { *ptr.add(input - 1) });
            }
            if input > 0 {
                top.word = unsafe { *ptr };
            }
            top.in_memory = false;
        }
        // Taken after the writes above, so that the pointer stays valid.
        window.out = &raw mut top.word;
        Ok(window)
    }

    /// Pushes a word onto the stack.
    #[inline]
    pub fn push(&mut self, value: Word) -> Result {
        let len = self.len();
        if len == STACK_LIMIT {
            cold_path();
            return Err(InstrStop::StackOverflow);
        }
        let ptr = self.as_word_mut_ptr();
        unsafe {
            match self.top.slot() {
                Some(top) => top.push(ptr.add(len), value),
                None => write_word(ptr.add(len), value),
            }
            *self.len = len + 1;
            debug_assert!(*self.len <= STACK_LIMIT);
        }
        Ok(())
    }

    /// Pushes a `u64` as a word onto the stack.
    #[inline]
    pub fn push_u64(&mut self, value: u64) -> Result {
        let len = self.len();
        if len == STACK_LIMIT {
            cold_path();
            return Err(InstrStop::StackOverflow);
        }
        let ptr = self.as_word_mut_ptr();
        unsafe {
            match self.top.slot() {
                Some(top) => top.push(ptr.add(len), Word::from(value)),
                None => write_u64(ptr.add(len), value),
            }
            *self.len = len + 1;
            debug_assert!(*self.len <= STACK_LIMIT);
        }
        Ok(())
    }

    /// Pops one word from the stack.
    #[inline]
    pub fn pop(&mut self) -> Result<Word> {
        self.popn().map(|[x]| x)
    }

    /// Pops `N` words from the stack.
    #[inline]
    pub fn popn<const N: usize>(&mut self) -> Result<[Word; N]> {
        if self.len() < N {
            cold_path();
            return Err(InstrStop::StackUnderflow);
        }
        Ok(unsafe { self.popn_unchecked() })
    }

    /// Returns an iterator that pops up to `n` words from the stack, starting at the top.
    ///
    /// Checks for underflow immediately, but pops each word only when the iterator yields it.
    /// Dropping the iterator early leaves the unconsumed words on the stack.
    #[inline]
    pub fn popn_dyn(&mut self, n: usize) -> Result<impl Iterator<Item = Word> + '_> {
        self.flush();
        if self.len() < n {
            cold_path();
            return Err(InstrStop::StackUnderflow);
        }
        Ok((0..n).map(move |_| unsafe { self.pop_unchecked() }))
    }

    /// # Safety
    ///
    /// Caller must ensure the stack contains at least `N` initialized words.
    #[inline]
    pub unsafe fn popn_unchecked<const N: usize>(&mut self) -> [Word; N] {
        self.flush();
        debug_assert!(self.len() >= N);
        core::array::from_fn(|_| unsafe { self.pop_unchecked() })
    }

    /// Pops `N` words and returns the new top word.
    #[inline(always)]
    pub fn popn_top<const N: usize>(&mut self) -> Result<([Word; N], &mut Word)> {
        if self.len() < (N + 1) {
            cold_path();
            return Err(InstrStop::StackUnderflow);
        }
        let popped = unsafe { self.popn_unchecked() };
        let top = unsafe { self.top_unchecked() };
        Ok((popped, top))
    }

    /// # Safety
    ///
    /// Caller must ensure the stack is not empty.
    #[inline]
    pub unsafe fn top_unchecked(&mut self) -> &mut Word {
        self.flush();
        let len = self.len();
        debug_assert!(len > 0);
        unsafe { &mut *self.as_word_mut_ptr().add(len - 1) }
    }

    /// # Safety
    ///
    /// Caller must ensure the stack is not empty.
    #[inline]
    pub unsafe fn pop_unchecked(&mut self) -> Word {
        self.flush();
        debug_assert!(!self.is_empty());
        *self.len -= 1;
        unsafe { *self.as_word_ptr().add(self.len()) }
    }

    /// Duplicates the `n`th stack word from the top.
    ///
    /// # Panics
    ///
    /// Panics if `n` is zero.
    #[inline]
    pub fn dup(&mut self, n: usize) -> Result {
        assert!(n > 0, "attempted to dup 0");
        let len = self.len();
        if (len < n) | (len == STACK_LIMIT) {
            cold_path();
            return Err(if len == STACK_LIMIT {
                InstrStop::StackOverflow
            } else {
                InstrStop::StackUnderflow
            });
        }
        let ptr = unsafe { self.as_word_mut_ptr().add(len) };
        unsafe {
            match self.top.slot() {
                Some(top) if n == 1 && !top.in_memory => top.push(ptr, top.word),
                Some(top) => top.push(ptr, *ptr.sub(n)),
                None => *ptr = *ptr.sub(n),
            }
            *self.len = len + 1;
            debug_assert!(*self.len <= STACK_LIMIT);
        }
        Ok(())
    }

    /// Swaps the top word with the `n`th word below it.
    ///
    /// # Panics
    ///
    /// Panics if `n` is zero.
    #[inline(always)]
    pub fn swap(&mut self, n: usize) -> Result {
        self.exchange(0, n)
    }

    /// Exchanges the `n`th and `m`th words below the top.
    ///
    /// # Panics
    ///
    /// Panics if `n` and `m` are equal.
    #[inline]
    pub fn exchange(&mut self, n: usize, m: usize) -> Result {
        assert!(n != m, "overlapping exchange");
        let len = self.len();
        if n >= len || m >= len {
            cold_path();
            return Err(InstrStop::StackUnderflow);
        }
        if n.min(m) == 0 {
            let below = unsafe { self.as_word_mut_ptr().add(len - 1 - n.max(m)) };
            if let Some(top) = self.cached_top_mut() {
                unsafe { write_word(below, core::mem::replace(top, *below)) };
                return Ok(());
            }
        }
        self.flush();
        unsafe {
            let top = self.as_word_mut_ptr().add(len - 1);
            swap_words(top.sub(n), top.sub(m));
        }
        Ok(())
    }

    /// Pushes big-endian bytes as stack words.
    #[inline]
    pub fn push_slice(&mut self, slice: &[u8]) -> Result {
        if slice.is_empty() {
            cold_path();
            return Ok(());
        }

        if slice.len() <= 8 {
            let mut buf = [0; 8];
            buf[8 - slice.len()..].copy_from_slice(slice);
            return self.push_u64(u64::from_be_bytes(buf));
        }

        if slice.len() <= 32 && self.top.slot().is_some() {
            let mut buf = [0; 32];
            buf[32 - slice.len()..].copy_from_slice(slice);
            return self.push(Word::from_be_bytes(buf));
        }
        self.flush();

        let n_words = slice.len().div_ceil(32);
        let len = self.len();
        let new_len = len + n_words;
        if new_len > STACK_LIMIT {
            cold_path();
            return Err(InstrStop::StackOverflow);
        }

        unsafe {
            let dst = self.as_word_mut_ptr().add(len);
            *self.len = new_len;
            debug_assert!(*self.len <= STACK_LIMIT);

            let (words, partial_last_word) = slice.as_chunks::<32>();
            for (i, word) in words.iter().enumerate() {
                write_word(dst.add(i), Word::from_be_bytes(*word));
            }

            if !partial_last_word.is_empty() {
                let (partial_last_limb, full_limbs) = partial_last_word.as_rchunks::<8>();
                let mut limbs = [0; 4];
                for (limb, l) in limbs.iter_mut().zip(full_limbs.iter().rev()) {
                    *limb = u64::from_be_bytes(*l);
                }
                if !partial_last_limb.is_empty() {
                    let mut tmp = [0u8; 8];
                    tmp[8 - partial_last_limb.len()..].copy_from_slice(partial_last_limb);
                    limbs[full_limbs.len()] = u64::from_be_bytes(tmp);
                }
                write_word(dst.add(words.len()), Word::from_limbs(limbs));
            }
        }

        Ok(())
    }
}

/// Swaps two distinct stack words.
///
/// When LLVM prefers 512-bit vectors, it merges a swap of adjacent words into one 64-byte load.
/// That load cannot take its data from the two 32-byte stores that usually wrote the words just
/// before, so it waits for them to reach the cache. Two explicit 32-byte loads avoid the stall.
#[inline(always)]
#[allow(clippy::missing_const_for_fn)] // The intrinsics are not const.
unsafe fn swap_words(a: *mut Word, b: *mut Word) {
    core::cfg_select! {
        all(target_arch = "x86_64", target_feature = "avx512f") => unsafe {
            use core::arch::x86_64::{_mm256_loadu_si256, _mm256_storeu_si256};
            let x = _mm256_loadu_si256(a.cast());
            let y = _mm256_loadu_si256(b.cast());
            _mm256_storeu_si256(a.cast(), y);
            _mm256_storeu_si256(b.cast(), x);
        },
        _ => unsafe { core::ptr::swap_nonoverlapping(a, b, 1) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::assert_matches;

    fn run(f: impl FnOnce(&mut StackMut<'_>)) {
        let mut backing = StackBacking([MaybeUninit::new(Word::MAX); StackMut::CAPACITY]);
        let mut len = 0;
        let mut stack = StackMut::new(&mut backing, &mut len);
        f(&mut stack);
    }

    fn run_with_len(len: usize, f: impl FnOnce(&mut StackMut<'_>)) {
        let mut backing = StackBacking([MaybeUninit::new(Word::MAX); StackMut::CAPACITY]);
        for (i, word) in backing.0.iter_mut().take(len).enumerate() {
            word.write(Word::from(i));
        }
        let mut len = len;
        let mut stack = StackMut::new(&mut backing, &mut len);
        f(&mut stack);
    }

    #[test]
    fn check_bounds() {
        run_with_len(0, |stack| {
            assert!(stack.check_bounds(0, 0).is_ok());
            assert!(stack.check_bounds(0, 1).is_ok());
            assert_matches!(stack.check_bounds(1, 0), Err(InstrStop::StackUnderflow));
            assert_matches!(stack.check_bounds(1, 1), Err(InstrStop::StackUnderflow));
        });

        run_with_len(1, |stack| {
            assert!(stack.check_bounds(1, 0).is_ok());
            assert!(stack.check_bounds(1, 1).is_ok());
            assert_matches!(stack.check_bounds(2, 0), Err(InstrStop::StackUnderflow));
        });

        run_with_len(StackMut::CAPACITY, |stack| {
            assert!(stack.check_bounds(1, 1).is_ok());
            assert_matches!(stack.check_bounds(0, 1), Err(InstrStop::StackOverflow));
        });
    }

    #[test]
    fn instr_stack_setup_preserves_len_on_failure() {
        // A failed setup must leave the length untouched: the dispatch loop reads it (and exposes
        // it through `Interpreter::stack()` to inspectors) before it observes the error.
        run_with_len(1, |stack| {
            assert_matches!(stack.instr_stack_setup(2, 1), Err(InstrStop::StackUnderflow));
            assert_eq!(stack.len(), 1);
        });

        run_with_len(StackMut::CAPACITY, |stack| {
            assert_matches!(stack.instr_stack_setup(0, 1), Err(InstrStop::StackOverflow));
            assert_eq!(stack.len(), StackMut::CAPACITY);
        });

        run_with_len(3, |stack| {
            assert!(stack.instr_stack_setup(2, 1).is_ok());
            assert_eq!(stack.len(), 2);
        });
    }

    #[test]
    fn push_and_pop() {
        run(|stack| {
            stack.push(Word::ONE).unwrap();
            stack.push(Word::from(2)).unwrap();
            assert_eq!(stack.as_slice(), [Word::ONE, Word::from(2)]);
            assert_eq!(stack.pop().unwrap(), Word::from(2));
            assert_eq!(stack.popn::<1>().unwrap(), [Word::ONE]);
            assert_matches!(stack.pop(), Err(InstrStop::StackUnderflow));
        });

        run_with_len(StackMut::CAPACITY, |stack| {
            assert_matches!(stack.push(Word::ZERO), Err(InstrStop::StackOverflow));
        });
    }

    #[test]
    fn popn_top() {
        run_with_len(3, |stack| {
            let (popped, top) = stack.popn_top::<2>().unwrap();
            assert_eq!(popped, [Word::from(2), Word::ONE]);
            assert_eq!(*top, Word::ZERO);
            *top = Word::from(9);
            assert_eq!(stack.as_slice(), [Word::from(9)]);
        });

        run_with_len(2, |stack| {
            assert_matches!(stack.popn_top::<2>(), Err(InstrStop::StackUnderflow));
        });
    }

    #[test]
    fn popn_dyn() {
        run_with_len(4, |stack| {
            let popped = stack.popn_dyn(3).unwrap().collect::<alloc::vec::Vec<_>>();
            assert_eq!(popped, [Word::from(3), Word::from(2), Word::ONE]);
            assert_eq!(stack.as_slice(), [Word::ZERO]);
        });

        run_with_len(2, |stack| {
            assert_matches!(stack.popn_dyn(3).map(|_| ()), Err(InstrStop::StackUnderflow));
            assert_eq!(stack.as_slice(), [Word::ZERO, Word::ONE]);
        });
    }

    #[test]
    fn peekn() {
        run_with_len(3, |stack| {
            assert_eq!(stack.peek(0), Some(Word::from(2)));
            assert_eq!(stack.peek(1), Some(Word::ONE));
            assert_eq!(stack.peekn::<2>(), Some([Word::from(2), Word::ONE]));
            assert_eq!(stack.peekn::<4>(), None);
            assert_eq!(stack.as_slice(), [Word::ZERO, Word::ONE, Word::from(2)]);
        });

        let mut backing = StackBacking([MaybeUninit::new(Word::ZERO); StackRef::CAPACITY]);
        for (i, word) in backing.0.iter_mut().take(3).enumerate() {
            word.write(Word::from(i));
        }
        let stack = StackRef::new(&backing, 3);
        assert_eq!(stack.peekn::<3>(), Some([Word::from(2), Word::ONE, Word::ZERO]));
        assert_eq!(stack.peekn::<4>(), None);
    }

    #[test]
    fn peek_overflow() {
        // `n + 1` must not overflow: an out-of-range index returns `None` instead of panicking in
        // debug builds while silently wrapping in release builds.
        run_with_len(3, |stack| {
            assert_eq!(stack.peek(usize::MAX), None);
        });

        let mut backing = StackBacking([MaybeUninit::new(Word::ZERO); StackRef::CAPACITY]);
        for (i, word) in backing.0.iter_mut().take(3).enumerate() {
            word.write(Word::from(i));
        }
        let stack = StackRef::new(&backing, 3);
        assert_eq!(stack.peek(usize::MAX), None);
    }

    #[test]
    fn dup_swap_and_exchange() {
        run_with_len(4, |stack| {
            stack.dup(2).unwrap();
            assert_eq!(
                stack.as_slice(),
                [Word::ZERO, Word::ONE, Word::from(2), Word::from(3), Word::from(2)]
            );

            stack.swap(3).unwrap();
            assert_eq!(
                stack.as_slice(),
                [Word::ZERO, Word::from(2), Word::from(2), Word::from(3), Word::ONE]
            );

            stack.exchange(1, 4).unwrap();
            assert_eq!(
                stack.as_slice(),
                [Word::from(3), Word::from(2), Word::from(2), Word::ZERO, Word::ONE]
            );
        });

        run_with_len(1, |stack| {
            assert_matches!(stack.dup(2), Err(InstrStop::StackUnderflow));
            assert_matches!(stack.swap(1), Err(InstrStop::StackUnderflow));
            assert_matches!(stack.exchange(0, 1), Err(InstrStop::StackUnderflow));
        });

        run_with_len(StackMut::CAPACITY, |stack| {
            assert_matches!(stack.dup(1), Err(InstrStop::StackOverflow));
        });
    }

    #[test]
    #[should_panic(expected = "attempted to dup 0")]
    fn dup_zero_panics() {
        run(|stack| {
            let _ = stack.dup(0);
        });
    }

    #[test]
    #[should_panic(expected = "overlapping exchange")]
    fn swap_zero_panics() {
        run_with_len(1, |stack| {
            let _ = stack.swap(0);
        });
    }

    #[test]
    #[should_panic(expected = "overlapping exchange")]
    fn overlapping_exchange_panics() {
        run_with_len(2, |stack| {
            let _ = stack.exchange(1, 1);
        });
    }

    #[test]
    fn push_slices() {
        run(|stack| {
            stack.push_slice(b"").unwrap();
            assert!(stack.as_slice().is_empty());
        });

        run(|stack| {
            stack.push_slice(&[42]).unwrap();
            assert_eq!(stack.as_slice(), [Word::from(42)]);
        });

        let n = 0x1111_2222_3333_4444_5555_6666_7777_8888_u128;
        run(|stack| {
            stack.push_slice(&n.to_be_bytes()).unwrap();
            assert_eq!(stack.as_slice(), [Word::from(n)]);
        });

        run(|stack| {
            let bytes = [Word::from(n).to_be_bytes::<32>(); 2].concat();
            stack.push_slice(&bytes).unwrap();
            assert_eq!(stack.as_slice(), [Word::from(n); 2]);
        });

        run(|stack| {
            let bytes = [&[0; 32][..], &[42u8]].concat();
            stack.push_slice(&bytes).unwrap();
            assert_eq!(stack.as_slice(), [Word::ZERO, Word::from(42)]);
        });

        run(|stack| {
            let bytes = [&[0; 32][..], &n.to_be_bytes()].concat();
            stack.push_slice(&bytes).unwrap();
            assert_eq!(stack.as_slice(), [Word::ZERO, Word::from(n)]);
        });

        run(|stack| {
            let bytes = [&[0; 64][..], &n.to_be_bytes()].concat();
            stack.push_slice(&bytes).unwrap();
            assert_eq!(stack.as_slice(), [Word::ZERO, Word::ZERO, Word::from(n)]);
        });

        run_with_len(StackMut::CAPACITY, |stack| {
            assert_matches!(stack.push_slice(&[42]), Err(InstrStop::StackOverflow));
        });
    }
}
