use memsentinel::{demo, scanner};

#[test]
fn end_to_end_self_scan_detects_the_planted_suspicious_region() {
    let region = demo::create_suspicious_region(64 * 1024).expect("mmap failed");
    let pid = std::process::id();

    let findings = scanner::scan_process(pid).expect("scan failed");

    let planted = findings
        .iter()
        .find(|f| f.region.start == region.address() as u64);

    assert!(
        planted.is_some(),
        "expected to find the planted region at {:#x} among {} finding(s)",
        region.address(),
        findings.len()
    );

    let finding = planted.unwrap();
    assert_eq!(finding.severity, memsentinel::scanner::Severity::Critical);
    assert!(finding.reasons.iter().any(|r| r.contains("RWX")));
    assert!(finding.reasons.iter().any(|r| r.contains("anonymous")));
    assert!(finding.reasons.iter().any(|r| r.contains("entropy")));
    assert!(finding.entropy.unwrap() > 7.0);
}

#[test]
fn self_scan_without_any_planted_region_still_runs_cleanly() {
    // Not asserting zero findings here — a real process may have
    // legitimate anonymous-exec regions from its runtime (JIT, dynamic
    // loader trampolines). The point of this test is just that a scan
    // with no deliberately-planted anomaly completes without error and
    // returns well-formed data.
    let pid = std::process::id();
    let findings = scanner::scan_process(pid).expect("scan failed");
    for f in &findings {
        assert!(!f.reasons.is_empty());
    }
}

#[test]
fn scanning_a_nonexistent_pid_returns_an_error() {
    let result = scanner::scan_process(u32::MAX - 1);
    assert!(result.is_err());
}
