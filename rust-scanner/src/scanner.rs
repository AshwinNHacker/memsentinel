//! Ties `proc_maps` and `entropy` together: walks every memory region
//! of a process, flags the ones matching known injection signatures,
//! and — best-effort, since reading another process's memory contents
//! needs more privilege than reading its region *list* — computes
//! entropy on flagged regions to distinguish "executable but boring"
//! from "executable and looks like packed/encrypted payload."

use crate::entropy::{shannon_entropy, HIGH_ENTROPY_THRESHOLD};
use crate::proc_maps::{read_maps, MemoryRegion};
use serde::Serialize;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

/// Cap how many bytes we read per region — a region can legitimately
/// be gigabytes; we only need enough of a sample for entropy analysis
/// to be meaningful, not the whole thing.
const MAX_SAMPLE_BYTES: usize = 65536;

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub region: MemoryRegion,
    pub reasons: Vec<String>,
    pub severity: Severity,
    pub entropy: Option<f64>,
    pub entropy_note: Option<String>,
}

/// Returns suspicion reasons for a region, or an empty vec if it
/// looks unremarkable. A region can trigger more than one reason
/// (e.g. RWX *and* anonymous) — that combination is treated as more
/// severe than either alone.
fn classify(region: &MemoryRegion) -> Vec<&'static str> {
    if !region.executable || region.is_known_special_mapping() {
        return Vec::new();
    }

    let mut reasons = Vec::new();

    if region.writable {
        reasons.push("RWX permissions (writable + executable in the same region)");
    }

    match region.pathname.as_deref() {
        None => reasons.push("anonymous executable region (no backing file on disk)"),
        Some("[stack]") => reasons.push("executable stack"),
        Some("[heap]") => reasons.push("executable heap"),
        _ => {}
    }

    reasons
}

fn severity_for(reason_count: usize, high_entropy: bool) -> Severity {
    match (reason_count, high_entropy) {
        (0, _) => unreachable!("severity_for called with zero reasons"),
        (_, true) => Severity::Critical,
        (n, false) if n >= 2 => Severity::High,
        _ => Severity::Medium,
    }
}

fn read_region_sample(pid: u32, region: &MemoryRegion) -> io::Result<Vec<u8>> {
    let mut mem = File::open(format!("/proc/{pid}/mem"))?;
    mem.seek(SeekFrom::Start(region.start))?;

    let want = std::cmp::min(region.size() as usize, MAX_SAMPLE_BYTES);
    let mut buf = vec![0u8; want];
    // A partial read is still useful data for entropy purposes, so we
    // don't require read_exact — some regions have unreadable gaps.
    let n = mem.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

pub fn scan_process(pid: u32) -> io::Result<Vec<Finding>> {
    let regions = read_maps(pid)?;
    let mut findings = Vec::new();

    for region in regions {
        let reasons = classify(&region);
        if reasons.is_empty() {
            continue;
        }

        let (entropy, entropy_note) = match read_region_sample(pid, &region) {
            Ok(bytes) if !bytes.is_empty() => (Some(shannon_entropy(&bytes)), None),
            Ok(_) => (
                None,
                Some("region contained no readable bytes".to_string()),
            ),
            Err(e) => (
                None,
                Some(format!(
                    "could not read memory contents ({e}) — region flagged by permissions/mapping alone"
                )),
            ),
        };

        let high_entropy = entropy.map(|e| e >= HIGH_ENTROPY_THRESHOLD).unwrap_or(false);

        let mut reason_strings: Vec<String> = reasons.iter().map(|s| s.to_string()).collect();
        if high_entropy {
            reason_strings.push(format!(
                "high entropy content ({:.2} bits/byte) — consistent with packed or encrypted data",
                entropy.unwrap()
            ));
        }

        let severity = severity_for(reasons.len(), high_entropy);

        findings.push(Finding {
            region,
            reasons: reason_strings,
            severity,
            entropy,
            entropy_note,
        });
    }

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_maps::MemoryRegion;

    fn region(executable: bool, writable: bool, pathname: Option<&str>) -> MemoryRegion {
        MemoryRegion {
            start: 0x1000,
            end: 0x2000,
            readable: true,
            writable,
            executable,
            private: true,
            pathname: pathname.map(|s| s.to_string()),
        }
    }

    #[test]
    fn non_executable_region_is_never_flagged() {
        let r = region(false, true, None);
        assert!(classify(&r).is_empty());
    }

    #[test]
    fn file_backed_executable_region_is_not_flagged() {
        let r = region(true, false, Some("/usr/bin/bash"));
        assert!(classify(&r).is_empty());
    }

    #[test]
    fn rwx_region_is_flagged() {
        let r = region(true, true, Some("/usr/bin/bash"));
        let reasons = classify(&r);
        assert_eq!(reasons.len(), 1);
        assert!(reasons[0].contains("RWX"));
    }

    #[test]
    fn anonymous_executable_region_is_flagged() {
        let r = region(true, false, None);
        let reasons = classify(&r);
        assert_eq!(reasons.len(), 1);
        assert!(reasons[0].contains("anonymous"));
    }

    #[test]
    fn anonymous_rwx_region_gets_both_reasons() {
        let r = region(true, true, None);
        let reasons = classify(&r);
        assert_eq!(reasons.len(), 2);
    }

    #[test]
    fn vdso_is_never_flagged_even_though_executable() {
        let r = region(true, false, Some("[vdso]"));
        assert!(classify(&r).is_empty());
    }

    #[test]
    fn severity_escalates_with_more_reasons_and_high_entropy() {
        assert_eq!(severity_for(1, false), Severity::Medium);
        assert_eq!(severity_for(2, false), Severity::High);
        assert_eq!(severity_for(1, true), Severity::Critical);
        assert_eq!(severity_for(2, true), Severity::Critical);
    }
}
