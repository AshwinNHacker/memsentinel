import os
import subprocess
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest

from memsentinel.baseline import annotate_findings, is_known_jit_runtime
from memsentinel.report import build_report
from memsentinel.runner import ScanError, run_demo, run_scan

RUST_BINARY = os.path.join(
    os.path.dirname(__file__), "..", "..", "rust-scanner", "target", "release", "memsentinel"
)
RUST_BINARY_DEBUG = os.path.join(
    os.path.dirname(__file__), "..", "..", "rust-scanner", "target", "debug", "memsentinel"
)


def _binary_path():
    if os.path.exists(RUST_BINARY):
        return RUST_BINARY
    if os.path.exists(RUST_BINARY_DEBUG):
        return RUST_BINARY_DEBUG
    pytest.skip("Rust scanner binary not built — run `cargo build --release` in rust-scanner/ first")


# ---- baseline.py ----

def test_known_jit_runtime_names_match():
    assert is_known_jit_runtime("node")
    assert is_known_jit_runtime("java")
    assert is_known_jit_runtime("chrome")


def test_unknown_process_name_does_not_match():
    assert not is_known_jit_runtime("bash")
    assert not is_known_jit_runtime("")


def test_annotate_adds_note_for_known_runtime():
    findings = [{"severity": "Critical"}]
    annotated = annotate_findings(findings, "node")
    assert annotated[0]["baseline_note"] is not None
    assert "node" in annotated[0]["baseline_note"]


def test_annotate_leaves_note_none_for_unknown_process():
    findings = [{"severity": "Critical"}]
    annotated = annotate_findings(findings, "some_custom_binary")
    assert annotated[0]["baseline_note"] is None


def test_annotate_does_not_mutate_original_findings():
    findings = [{"severity": "Critical"}]
    annotate_findings(findings, "node")
    assert "baseline_note" not in findings[0]


# ---- report.py ----

def test_report_with_no_findings_says_clean():
    report = build_report([], pid=123, process_name="bash")
    assert "No suspicious memory regions detected" in report


def test_report_includes_severity_counts():
    findings = [
        {"severity": "Critical", "region": {"start": 1, "end": 2}, "reasons": ["r1"]},
        {"severity": "Medium", "region": {"start": 3, "end": 4}, "reasons": ["r2"]},
    ]
    report = build_report(findings, pid=123, process_name="test")
    assert "Suspicious regions found: **2**" in report
    assert "🔴 Critical | 1" in report
    assert "🟡 Medium | 1" in report


def test_report_sorts_critical_before_medium():
    findings = [
        {"severity": "Medium", "region": {"start": 1, "end": 2}, "reasons": ["low priority"]},
        {"severity": "Critical", "region": {"start": 3, "end": 4}, "reasons": ["high priority"]},
    ]
    report = build_report(findings, pid=123, process_name="test")
    assert report.index("CRITICAL") < report.index("MEDIUM")


# ---- runner.py + integration with the real compiled binary ----

def test_demo_end_to_end_detects_planted_region():
    binary = _binary_path()
    findings, pid = run_demo(binary)
    assert pid > 0
    assert len(findings) == 1
    assert findings[0]["severity"] == "Critical"
    assert any("RWX" in r for r in findings[0]["reasons"])


def test_scan_nonexistent_pid_raises_scan_error():
    binary = _binary_path()
    with pytest.raises(ScanError):
        run_scan(binary, 999999999)


def test_scan_benign_process_reports_no_findings():
    binary = _binary_path()
    proc = subprocess.Popen(["sleep", "30"])
    try:
        findings = run_scan(binary, proc.pid)
        assert findings == []
    finally:
        proc.terminate()
        proc.wait()
