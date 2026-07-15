//! Creates a genuinely suspicious-looking memory region — anonymous,
//! RWX, filled with high-entropy bytes — entirely inside the calling
//! process's own address space, then immediately scans that same
//! process to show the detector catching it.
//!
//! This is the reliable way to demonstrate the scanner: reading
//! *another* process's `/proc/[pid]/mem` requires ptrace permissions
//! that vary by OS hardening settings (Yama `ptrace_scope`, same-UID
//! rules, container privileges). A process can always read its own
//! `/proc/self/mem`, so self-scanning after deliberately creating a
//! suspicious region works in any environment — a laptop, CI, a
//! locked-down container — with zero privilege requirements.
//!
//! The bytes written into the region are a deterministic pseudo-random
//! fill, not real shellcode of any kind — the point is to exercise the
//! entropy/permission heuristics, not to execute anything.

use std::io;
use std::ptr;

pub struct SuspiciousRegion {
    ptr: *mut libc::c_void,
    len: usize,
}

impl SuspiciousRegion {
    pub fn address(&self) -> usize {
        self.ptr as usize
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

impl Drop for SuspiciousRegion {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr, self.len);
        }
    }
}

/// Fills `buf` with a deterministic pseudo-random byte sequence (an
/// xorshift generator — no `rand` dependency needed for a demo fill).
fn fill_pseudo_random(buf: &mut [u8]) {
    let mut state: u32 = 0xC0FFEE ^ (buf.len() as u32).wrapping_add(1);
    for byte in buf.iter_mut() {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = (state & 0xFF) as u8;
    }
}

/// Allocates `size` bytes as an anonymous, RWX-mapped region and
/// fills it with high-entropy content — the memory shape a reflective
/// loader or shellcode stager produces, without containing any actual
/// executable payload.
pub fn create_suspicious_region(size: usize) -> io::Result<SuspiciousRegion> {
    let ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };

    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }

    let slice = unsafe { std::slice::from_raw_parts_mut(ptr as *mut u8, size) };
    fill_pseudo_random(slice);

    Ok(SuspiciousRegion { ptr, len: size })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_frees_a_region_without_crashing() {
        let region = create_suspicious_region(4096).expect("mmap failed");
        assert_eq!(region.len(), 4096);
        assert_ne!(region.address(), 0);
        // Dropping unmaps it — if this segfaults or panics, the test fails.
    }

    #[test]
    fn filled_bytes_are_not_all_zero() {
        let region = create_suspicious_region(4096).expect("mmap failed");
        let slice =
            unsafe { std::slice::from_raw_parts(region.ptr as *const u8, region.len()) };
        assert!(slice.iter().any(|&b| b != 0));
    }
}
