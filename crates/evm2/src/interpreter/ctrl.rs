use crate::bytecode::{Bytecode, JumpTableRef};
use core::ptr::NonNull;

/// EVM bytecode view.
#[derive(Clone, Copy, Debug)]
pub struct BytecodeRef<'a> {
    /// The bytes of the bytecode, which the accessors read.
    base: NonNull<u8>,
    /// The bytes that program counters point into: those of the bytecode, or of its copy with
    /// superinstructions.
    pc_base: NonNull<u8>,
    jump_table: JumpTableRef<'a>,
}

/// Program counter state.
#[derive(Clone, Copy, Debug)]
pub struct Pc {
    pc: *const u8,
}

impl<'a> BytecodeRef<'a> {
    pub(crate) fn new(bytecode: &'a Bytecode) -> Self {
        let base = NonNull::from(bytecode.bytes_slice()).cast();
        Self { base, pc_base: base, jump_table: bytecode.jump_table().as_ref() }
    }

    /// Points program counters at `base`, the start of a copy of the bytecode with the same
    /// length. The accessors go on reading the bytecode.
    #[inline]
    pub(crate) const fn set_pc_base(&mut self, base: *const u8) {
        self.pc_base = NonNull::new(base.cast_mut()).expect("base is not null");
    }

    /// Returns the start of the bytes that program counters point into.
    #[inline]
    pub(crate) const fn pc_base(&self) -> *const u8 {
        self.pc_base.as_ptr()
    }

    /// Returns a view of `bytecode` that runs `code`, its translation to superinstructions.
    #[cfg(feature = "sx")]
    pub(crate) fn with_code(bytecode: &'a Bytecode, code: &'a [u8]) -> Self {
        debug_assert_eq!(code.len(), bytecode.bytes_slice().len());
        let mut view = Self::new(bytecode);
        view.set_pc_base(code.as_ptr());
        view
    }

    /// Returns a pointer to the start of the bytecode.
    #[inline]
    pub const fn as_ptr(&self) -> *const u8 {
        self.base.as_ptr()
    }

    /// Returns whether `pc` points to a valid jump destination.
    #[inline]
    pub const fn is_valid_jumpdest(&self, pc: usize) -> bool {
        self.jump_table.is_valid(pc)
    }

    /// # Safety
    ///
    /// Caller must ensure `offset..offset + len` is in bounds of the bytecode allocation.
    #[inline]
    pub const unsafe fn code_slice_unchecked(&self, offset: usize, len: usize) -> &'a [u8] {
        unsafe { core::slice::from_raw_parts(self.as_ptr().add(offset), len) }
    }

    /// Returns the bytecode-relative offset for `pc`.
    ///
    /// A `pc` that points elsewhere, such as one saved before the frame moved to the copy with
    /// superinstructions, gives a meaningless offset.
    #[inline]
    pub fn pc_offset(&self, pc: Pc) -> usize {
        pc.as_ptr().addr().wrapping_sub(self.pc_base.as_ptr().addr())
    }
}

impl Pc {
    /// Creates a program counter from a byte pointer.
    #[inline(always)]
    pub(crate) const fn new(pc: *const u8) -> Self {
        Self { pc }
    }

    /// Returns the opcode at the current program counter.
    #[inline(always)]
    pub const fn op(&self) -> u8 {
        unsafe { *self.pc }
    }

    /// Returns the current program counter pointer.
    #[inline(always)]
    pub const fn as_ptr(&self) -> *const u8 {
        self.pc
    }

    /// # Safety
    ///
    /// Caller must ensure advancing by `n` keeps `pc` within valid bytecode bounds for
    /// subsequent reads.
    #[inline(always)]
    pub const unsafe fn advance_unchecked(&mut self, n: usize) {
        self.pc = unsafe { self.pc.add(n) };
    }

    /// # Safety
    ///
    /// Caller must ensure `pc` is a valid offset for the current bytecode.
    #[inline(always)]
    pub const unsafe fn set_unchecked(&mut self, bytecode: BytecodeRef<'_>, pc: usize) {
        self.pc = unsafe { bytecode.pc_base().add(pc) };
    }

    /// # Safety
    ///
    /// Caller must ensure the requested range is in bounds of the bytecode allocation.
    #[inline(always)]
    pub const unsafe fn read_bytes_unchecked(&self, n: usize) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.pc, n) }
    }

    /// # Safety
    ///
    /// Caller must ensure the requested range is in bounds of the bytecode allocation.
    #[inline(always)]
    pub const unsafe fn read_bytes_offset_unchecked(&self, offset: usize, n: usize) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.pc.add(offset), n) }
    }
}
