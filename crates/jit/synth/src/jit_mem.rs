//! W^X executable JIT memory manager (`mmap` -> write -> `mprotect(PROT_READ | PROT_EXEC)`).

use evm2_jit_backend::Result;
use std::ptr;

/// An executable memory region holding one JIT-compiled function.
#[derive(Debug)]
pub struct JitAllocation {
    ptr: *mut u8,
    len: usize,
    code_size: usize,
}

// SAFETY: JIT code regions are immutable once mprotected to PROT_READ | PROT_EXEC.
unsafe impl Send for JitAllocation {}
unsafe impl Sync for JitAllocation {}

impl JitAllocation {
    /// Allocates W^X executable memory containing `bytes`.
    pub fn new(bytes: &[u8], code_size: usize) -> Result<Self> {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let len = bytes.len().max(1).div_ceil(page_size) * page_size;
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(evm2_jit_backend::eyre::eyre!("mmap failed for JIT code ({len} bytes)"));
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
            if libc::mprotect(ptr, len, libc::PROT_READ | libc::PROT_EXEC) != 0 {
                libc::munmap(ptr, len);
                return Err(evm2_jit_backend::eyre::eyre!("mprotect(PROT_EXEC) failed"));
            }
        }
        Ok(Self { ptr: ptr.cast::<u8>(), len, code_size })
    }

    /// Entry-point address of the compiled function.
    #[inline]
    pub fn addr(&self) -> usize {
        self.ptr as usize
    }

    /// Machine code size in bytes.
    #[inline]
    pub const fn code_size(&self) -> usize {
        self.code_size
    }
}

impl Drop for JitAllocation {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
            self.ptr = ptr::null_mut();
        }
    }
}
