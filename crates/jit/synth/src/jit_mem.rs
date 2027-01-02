//! Executable JIT memory with per-thread write protection on Apple Silicon
//! and an RW-to-RX transition on other Unix targets.

use evm2_jit_backend::{Result, eyre::eyre};
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use std::ptr;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe extern "C" {
    fn sys_icache_invalidate(start: *mut libc::c_void, len: usize);
}

#[cfg(all(unix, target_arch = "aarch64", not(target_os = "macos")))]
unsafe extern "C" {
    fn __clear_cache(start: *mut u8, end: *mut u8);
}

static LIVE_CODE_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Returns `(code_bytes, data_bytes)` currently mapped by `evm2-jit-synth`.
#[inline]
pub fn jit_memory_usage() -> (usize, usize) {
    (LIVE_CODE_BYTES.load(Ordering::Relaxed), 0)
}

/// An executable entry point and the local mappings it can call.
#[derive(Debug)]
pub struct JitAllocation {
    ptr: *mut u8,
    len: usize,
    code_size: usize,
    helpers: Vec<Self>,
}

// SAFETY: The allocation owns its mapping and never writes after publication.
unsafe impl Send for JitAllocation {}
// SAFETY: Shared references expose only immutable code and metadata.
unsafe impl Sync for JitAllocation {}

impl JitAllocation {
    /// Allocates executable memory containing `bytes`, including any trailing data.
    #[cfg(unix)]
    pub fn new(bytes: &[u8], code_size: usize) -> Result<Self> {
        if code_size > bytes.len() {
            return Err(eyre!("JIT code size exceeds input length"));
        }
        // SAFETY: sysconf takes a constant query selector and no pointers.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size <= 0 {
            return Err(eyre!("invalid JIT page size: {page_size}"));
        }
        let page_size = page_size as usize;
        let len = bytes
            .len()
            .max(1)
            .checked_next_multiple_of(page_size)
            .filter(|&len| len <= isize::MAX as usize)
            .ok_or_else(|| eyre!("JIT mapping size overflow"))?;

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let (prot, flags) = (
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_JIT,
        );
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        let (prot, flags) =
            (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANON);

        // SAFETY: Request a fresh anonymous mapping; do not replace existing pages.
        let ptr = unsafe { libc::mmap(ptr::null_mut(), len, prot, flags, -1, 0) };
        if ptr == libc::MAP_FAILED {
            return Err(eyre!(
                "mmap failed for JIT code ({len} bytes): {}",
                std::io::Error::last_os_error()
            ));
        }
        if ptr.is_null() {
            // SAFETY: Only MAP_FAILED signals failure. Even a mapping at address
            // zero must be released, but it cannot be used as a Rust pointer.
            unsafe { libc::munmap(ptr, len) };
            return Err(eyre!("mmap returned a null JIT address"));
        }

        // SAFETY: The private mapping covers bytes.len() and cannot overlap
        // the source. No code is published until execution is enabled and the
        // instruction cache has been synchronized.
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        unsafe {
            libc::pthread_jit_write_protect_np(0);
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
            libc::pthread_jit_write_protect_np(1);
            sys_icache_invalidate(ptr, len);
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
            #[cfg(target_arch = "aarch64")]
            __clear_cache(ptr.cast(), ptr.cast::<u8>().add(len));
            if libc::mprotect(ptr, len, libc::PROT_READ | libc::PROT_EXEC) != 0 {
                let error = std::io::Error::last_os_error();
                libc::munmap(ptr, len);
                return Err(eyre!("mprotect(PROT_EXEC) failed: {error}"));
            }
        }
        // Live mappings are disjoint regions of this process's address space.
        LIVE_CODE_BYTES.fetch_add(len, Ordering::Relaxed);
        Ok(Self { ptr: ptr.cast(), len, code_size, helpers: Vec::new() })
    }

    /// Executable mappings are unavailable on non-Unix targets.
    #[cfg(not(unix))]
    pub fn new(_bytes: &[u8], _code_size: usize) -> Result<Self> {
        Err(eyre!("JIT memory requires Unix"))
    }

    /// Keep all absolute call destinations alive when the entry point changes owners.
    pub(crate) fn with_helpers(mut self, helpers: Vec<Self>) -> Self {
        self.helpers = helpers;
        self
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

    /// Page-rounded bytes owned by this allocation, including its local helpers.
    #[inline]
    pub fn mapped_len(&self) -> usize {
        self.len + self.helpers.iter().map(Self::mapped_len).sum::<usize>()
    }
}

#[cfg(unix)]
impl Drop for JitAllocation {
    fn drop(&mut self) {
        LIVE_CODE_BYTES.fetch_sub(self.len, Ordering::Relaxed);
        // SAFETY: Only successful mappings construct this unique owner.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn rejects_invalid_code_size_and_preserves_trailing_data() {
        let bytes = [1, 2, 3, 4, 5];
        assert!(JitAllocation::new(&bytes, usize::MAX).is_err());
        let allocation = JitAllocation::new(&bytes, 4).unwrap();
        assert_eq!(allocation.code_size(), 4);
        assert!(allocation.mapped_len() >= bytes.len());
        assert_ne!(allocation.addr(), 0);
        // SAFETY: The owner is live, readable, and covers all input bytes.
        assert_eq!(unsafe { std::slice::from_raw_parts(allocation.ptr, bytes.len()) }, bytes);
        assert!(jit_memory_usage().0 >= allocation.mapped_len());
    }

    #[cfg(not(unix))]
    #[test]
    fn reports_unsupported_platform() {
        assert_eq!(JitAllocation::new(&[], 0).unwrap_err().to_string(), "JIT memory requires Unix");
    }
}
