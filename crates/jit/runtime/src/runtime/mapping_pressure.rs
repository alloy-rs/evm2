//! Linux native-mapping pressure guard for JIT and AOT admission.

use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

#[cfg(target_os = "linux")]
use std::{
    fs::File,
    io::{self, Read},
};

/// Tracks when another process-wide mapping sample is needed.
pub(crate) struct MappingPressure {
    #[cfg(target_os = "linux")]
    remaining: usize,
    #[cfg(target_os = "linux")]
    last_sample: Instant,
    #[cfg(target_os = "linux")]
    blocked: bool,
    #[cfg(target_os = "linux")]
    sample_failed: bool,
    #[cfg(any(test, target_os = "linux"))]
    test_watermarks: Option<(usize, usize)>,
}

// Non-Linux methods are no-ops; their Linux counterparts sample procfs and time.
#[cfg_attr(not(target_os = "linux"), allow(clippy::missing_const_for_fn))]
impl MappingPressure {
    pub(crate) fn new(test_watermarks: Option<(usize, usize)>) -> Self {
        #[cfg(all(not(test), not(target_os = "linux")))]
        let _ = test_watermarks;
        Self {
            #[cfg(target_os = "linux")]
            remaining: 0,
            #[cfg(target_os = "linux")]
            last_sample: Instant::now(),
            #[cfg(target_os = "linux")]
            blocked: false,
            #[cfg(target_os = "linux")]
            sample_failed: false,
            #[cfg(any(test, target_os = "linux"))]
            test_watermarks,
        }
    }

    /// Returns pressure only when actual mappings require reclamation.
    pub(crate) fn check(&mut self, force: bool) -> Result<bool, String> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = force;
            #[cfg(test)]
            {
                Ok(self.test_watermarks.is_some())
            }
            #[cfg(not(test))]
            {
                Ok(false)
            }
        }
        #[cfg(target_os = "linux")]
        {
            self.check_with_usage(force, mapping_usage)
        }
    }

    #[cfg(target_os = "linux")]
    fn check_with_usage(
        &mut self,
        force: bool,
        usage: impl FnOnce() -> io::Result<(usize, usize)>,
    ) -> Result<bool, String> {
        if self.sample_failed && self.last_sample.elapsed() < Duration::from_secs(1) {
            return Err("native mapping pressure sample retry pending".to_owned());
        }
        if self.blocked && !force && self.last_sample.elapsed() < Duration::from_secs(1) {
            return Err("native mapping pressure has not subsided".to_owned());
        }
        let blocked = self.blocked;
        if !force && !blocked && self.remaining > 0 {
            self.remaining -= 1;
            return Ok(false);
        }
        let (used, limit) = match usage() {
            Ok(usage) => usage,
            Err(error) => {
                self.remaining = 0;
                self.sample_failed = true;
                self.last_sample = Instant::now();
                return Err(error.to_string());
            }
        };
        self.sample_failed = false;
        self.last_sample = Instant::now();
        self.remaining = (limit / 1024).clamp(1, 64) - 1;
        let (high, low) = self.test_watermarks.unwrap_or_else(|| watermarks(limit));
        if used < high && (!blocked || used <= low) {
            self.blocked = false;
            return Ok(false);
        }
        self.blocked = true;
        Ok(true)
    }

    pub(crate) fn below_low(&self) -> Result<bool, String> {
        #[cfg(not(target_os = "linux"))]
        {
            #[cfg(test)]
            {
                Ok(self.test_watermarks.is_none())
            }
            #[cfg(not(test))]
            {
                Ok(true)
            }
        }
        #[cfg(target_os = "linux")]
        {
            let (used, limit) = mapping_usage().map_err(|e| e.to_string())?;
            let (_, low) = self.test_watermarks.unwrap_or_else(|| watermarks(limit));
            Ok(used <= low)
        }
    }

    pub(crate) fn sweep_due(&self, interval: Duration) -> bool {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = interval;
            false
        }
        #[cfg(target_os = "linux")]
        {
            self.last_sample.elapsed() >= interval.max(Duration::from_secs(1))
        }
    }

    pub(crate) const fn reclaimed(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.blocked = false;
        }
    }
}

#[cfg(target_os = "linux")]
fn mapping_usage() -> io::Result<(usize, usize)> {
    let mut maps = File::open("/proc/self/maps")?;
    let mut buffer = [0u8; 8192];
    let mut used = 0usize;
    loop {
        let len = maps.read(&mut buffer)?;
        if len == 0 {
            break;
        }
        used += buffer[..len].iter().filter(|&&byte| byte == b'\n').count();
    }
    let limit = std::fs::read_to_string("/proc/sys/vm/max_map_count")?
        .trim()
        .parse::<usize>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((used, limit))
}

#[cfg(any(test, target_os = "linux"))]
const fn watermarks(limit: usize) -> (usize, usize) {
    (limit.saturating_mul(3) / 4, limit / 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_watermarks_leave_headroom() {
        assert_eq!(watermarks(65_530), (49_147, 32_765));
        assert_eq!(watermarks(8), (6, 4));
    }

    #[test]
    fn a_fresh_guard_checks_before_first_link() {
        let mut guard = MappingPressure::new(None);
        #[cfg(target_os = "linux")]
        assert_eq!(guard.remaining, 0);
        assert!(!guard.sweep_due(Duration::from_secs(60)));
        assert!(guard.check(false).is_ok());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn low_limit_detects_and_releases_native_mappings() {
        use std::{ffi::c_void, ptr};

        unsafe extern "C" {
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: isize,
            ) -> *mut c_void;
            fn munmap(addr: *mut c_void, len: usize) -> i32;
        }

        let baseline = mapping_usage().unwrap().0;
        let mut mappings = Vec::new();
        for index in 0..16 {
            let address = unsafe { mmap(ptr::null_mut(), 4096, index % 2, 0x22, -1, 0) };
            assert_ne!(address, usize::MAX as *mut c_void);
            mappings.push(address);
        }
        let mapped = mapping_usage().unwrap().0;
        assert!(mapped >= baseline + 8);
        let mut guard = MappingPressure::new(Some((mapped, mapped - 8)));
        assert!(guard.check(true).unwrap());
        assert!(!guard.below_low().unwrap());

        for address in mappings {
            assert_eq!(unsafe { munmap(address, 4096) }, 0);
        }
        assert!(guard.below_low().unwrap());
        guard.reclaimed();
        assert!(!guard.check(true).unwrap());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn blocked_guard_resamples_even_with_cached_admissions() {
        let mut guard = MappingPressure::new(Some((0, 0)));
        assert!(guard.check(true).unwrap());
        guard.remaining = 63;
        guard.last_sample = Instant::now() - Duration::from_secs(2);
        assert!(guard.check(false).unwrap());
        assert!(guard.blocked);

        guard.test_watermarks = Some((usize::MAX, usize::MAX));
        guard.last_sample = Instant::now() - Duration::from_secs(2);
        assert!(!guard.check(false).unwrap());
        assert!(!guard.blocked);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn failed_forced_sample_clears_cached_admissions_and_retries() {
        let mut guard = MappingPressure::new(Some((500, 250)));
        assert!(!guard.check_with_usage(true, || Ok((400, 65_530))).unwrap());
        assert!(guard.remaining > 0);

        let error =
            guard.check_with_usage(true, || Err(io::Error::other("sample failed"))).unwrap_err();
        assert_eq!(error, "sample failed");
        assert_eq!(guard.remaining, 0);
        assert!(guard.check_with_usage(false, || panic!("sampled during backoff")).is_err());
        assert!(guard.check_with_usage(true, || panic!("forced sample during backoff")).is_err());

        guard.last_sample = Instant::now() - Duration::from_secs(2);
        assert!(!guard.check_with_usage(false, || Ok((400, 65_530))).unwrap());
        assert!(!guard.blocked);
        assert!(!guard.check_with_usage(false, || panic!("sampled after recovery")).unwrap());
    }
}
