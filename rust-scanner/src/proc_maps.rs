//! Parses `/proc/[pid]/maps` — the kernel's own listing of every
//! memory region mapped into a process's address space, along with
//! its permissions and (if backed by a file) the path that file was
//! loaded from.
//!
//! A line looks like:
//!   7f2a1c000000-7f2a1c021000 rw-p 00000000 00:00 0   [heap]
//!   7f2a1bd00000-7f2a1bd22000 r-xp 00000000 08:01 131  /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2

use serde::Serialize;
use std::fs;
use std::io;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub private: bool,
    /// The file this region is backed by, if any. `None` means an
    /// anonymous mapping — memory that exists only in RAM, was never
    /// loaded from a file on disk, and (if executable) is one of the
    /// strongest available signals of injected/shellcode-style code.
    pub pathname: Option<String>,
}

impl MemoryRegion {
    pub fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Special kernel-provided mappings like [vdso]/[vsyscall] are
    /// anonymous-looking but legitimate — every process has them.
    pub fn is_known_special_mapping(&self) -> bool {
        matches!(
            self.pathname.as_deref(),
            Some("[vdso]") | Some("[vsyscall]") | Some("[vvar]")
        )
    }
}

fn parse_perms(field: &str) -> (bool, bool, bool, bool) {
    let bytes = field.as_bytes();
    let r = bytes.first() == Some(&b'r');
    let w = bytes.get(1) == Some(&b'w');
    let x = bytes.get(2) == Some(&b'x');
    let private = bytes.get(3) == Some(&b'p');
    (r, w, x, private)
}

pub fn parse_maps_line(line: &str) -> Option<MemoryRegion> {
    let mut parts = line.splitn(6, ' ').filter(|s| !s.is_empty());
    let addr_range = parts.next()?;
    let perms = parts.next()?;
    let _offset = parts.next()?;
    let _dev = parts.next()?;
    let _inode = parts.next()?;
    let rest = parts.next().unwrap_or("").trim();

    let (start_str, end_str) = addr_range.split_once('-')?;
    let start = u64::from_str_radix(start_str, 16).ok()?;
    let end = u64::from_str_radix(end_str, 16).ok()?;
    let (readable, writable, executable, private) = parse_perms(perms);

    let pathname = if rest.is_empty() {
        None
    } else {
        Some(rest.to_string())
    };

    Some(MemoryRegion {
        start,
        end,
        readable,
        writable,
        executable,
        private,
        pathname,
    })
}

pub fn read_maps(pid: u32) -> io::Result<Vec<MemoryRegion>> {
    let path = format!("/proc/{pid}/maps");
    let content = fs::read_to_string(path)?;
    Ok(content.lines().filter_map(parse_maps_line).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_file_backed_region() {
        let line = "7f2a1bd00000-7f2a1bd22000 r-xp 00000000 08:01 131  /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
        let region = parse_maps_line(line).unwrap();
        assert_eq!(region.start, 0x7f2a1bd00000);
        assert_eq!(region.end, 0x7f2a1bd22000);
        assert!(region.readable);
        assert!(!region.writable);
        assert!(region.executable);
        assert!(region.private);
        assert_eq!(
            region.pathname.as_deref(),
            Some("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
        );
    }

    #[test]
    fn parses_an_anonymous_region_with_no_pathname() {
        let line = "7f2a1c000000-7f2a1c021000 rw-p 00000000 00:00 0 ";
        let region = parse_maps_line(line).unwrap();
        assert!(region.pathname.is_none());
        assert!(region.readable);
        assert!(region.writable);
        assert!(!region.executable);
    }

    #[test]
    fn parses_rwx_permissions_correctly() {
        let line = "7f2a1d000000-7f2a1d001000 rwxp 00000000 00:00 0 ";
        let region = parse_maps_line(line).unwrap();
        assert!(region.readable && region.writable && region.executable);
    }

    #[test]
    fn recognizes_vdso_as_known_special_mapping() {
        let line = "7ffe12345000-7ffe12347000 r-xp 00000000 00:00 0 [vdso]";
        let region = parse_maps_line(line).unwrap();
        assert!(region.is_known_special_mapping());
    }

    #[test]
    fn heap_is_not_a_known_special_mapping() {
        let line = "7f2a1c000000-7f2a1c021000 rw-p 00000000 00:00 0 [heap]";
        let region = parse_maps_line(line).unwrap();
        assert!(!region.is_known_special_mapping());
    }

    #[test]
    fn malformed_line_returns_none() {
        assert!(parse_maps_line("not a valid maps line").is_none());
    }
}
