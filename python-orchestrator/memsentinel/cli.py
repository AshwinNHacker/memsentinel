"""
Command-line entrypoint.

    python -m memsentinel.cli demo --binary ../rust-scanner/target/release/memsentinel --out report.md
    python -m memsentinel.cli scan --pid 1234 --binary ../rust-scanner/target/release/memsentinel --out report.md
"""

import argparse
import sys

from memsentinel.baseline import annotate_findings
from memsentinel.report import write_report
from memsentinel.runner import ScanError, get_process_name, run_demo, run_scan


def cmd_scan(args):
    try:
        findings = run_scan(args.binary, args.pid)
    except ScanError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)

    process_name = get_process_name(args.pid)
    annotated = annotate_findings(findings, process_name)
    write_report(annotated, args.pid, process_name, args.out)
    print(f"[INFO] scanned pid {args.pid} ({process_name or 'unknown'}): "
          f"{len(annotated)} suspicious region(s). Report: {args.out}")


def cmd_demo(args):
    try:
        findings, pid = run_demo(args.binary)
    except ScanError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)

    process_name = get_process_name(pid) if pid > 0 else ""
    annotated = annotate_findings(findings, process_name)
    write_report(annotated, pid, process_name, args.out)
    print(f"[INFO] demo scan (pid {pid}): {len(annotated)} suspicious region(s). Report: {args.out}")


def main():
    parser = argparse.ArgumentParser(prog="memsentinel", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a running process by PID")
    p_scan.add_argument("--pid", type=int, required=True)
    p_scan.add_argument("--binary", required=True, help="Path to the compiled Rust memsentinel binary")
    p_scan.add_argument("--out", default="report.md")
    p_scan.set_defaults(func=cmd_scan)

    p_demo = sub.add_parser("demo", help="Run the self-contained demo (plants a suspicious region, scans itself)")
    p_demo.add_argument("--binary", required=True, help="Path to the compiled Rust memsentinel binary")
    p_demo.add_argument("--out", default="report.md")
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
