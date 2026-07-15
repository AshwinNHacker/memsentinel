"""
Wraps the compiled Rust `memsentinel` binary: runs it, parses its JSON
report, and looks up the scanned process's name (for baseline
matching) directly from /proc — kept separate from the Rust binary's
own output since the binary reports on memory regions, not process
identity.
"""

import json
import subprocess
from pathlib import Path


class ScanError(RuntimeError):
    pass


def get_process_name(pid: int) -> str:
    """Reads the process's short name from /proc/[pid]/comm. Returns
    an empty string if the process is gone or unreadable — the caller
    should treat that as "unknown," not as a failure."""
    try:
        comm_path = Path(f"/proc/{pid}/comm")
        return comm_path.read_text().strip()
    except (FileNotFoundError, PermissionError):
        return ""


def run_scan(binary_path: str, pid: int) -> list:
    """Runs `memsentinel scan --pid <pid>`, returns the parsed list of
    findings (each a dict matching the Rust Finding struct's JSON
    shape). Raises ScanError with the binary's stderr on failure."""
    with _tmp_report_path() as report_path:
        result = subprocess.run(
            [binary_path, "scan", "--pid", str(pid), "--out", str(report_path)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise ScanError(result.stderr.strip() or "scanner exited non-zero with no stderr")
        return json.loads(report_path.read_text())


def run_demo(binary_path: str) -> tuple:
    """Runs `memsentinel demo`, which plants a suspicious region and
    scans itself. Returns (findings, pid) — the pid is parsed from the
    binary's stdout since demo mode scans its own (dynamically
    assigned) process ID."""
    with _tmp_report_path() as report_path:
        result = subprocess.run(
            [binary_path, "demo", "--out", str(report_path)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise ScanError(result.stderr.strip() or "demo exited non-zero with no stderr")

        pid = _extract_pid_from_stdout(result.stdout)
        findings = json.loads(report_path.read_text())
        return findings, pid


def _extract_pid_from_stdout(stdout: str) -> int:
    for line in stdout.splitlines():
        if "pid" in line:
            digits = "".join(c for c in line.split("pid")[-1] if c.isdigit())
            if digits:
                return int(digits)
    return -1


class _tmp_report_path:
    """Tiny context manager producing a throwaway JSON report path in
    /tmp — avoids pulling in tempfile module ceremony for what's just
    one file per scan call."""

    def __enter__(self):
        import uuid

        self.path = Path(f"/tmp/memsentinel-{uuid.uuid4().hex}.json")
        return self.path

    def __exit__(self, *exc_info):
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass
