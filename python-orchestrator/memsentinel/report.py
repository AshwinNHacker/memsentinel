"""
Renders annotated findings into a Markdown risk report.
"""

from datetime import datetime, timezone

_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2}
_SEVERITY_EMOJI = {"Critical": "🔴", "High": "🟠", "Medium": "🟡"}


def build_report(findings: list, pid: int, process_name: str) -> str:
    findings_sorted = sorted(
        findings, key=lambda f: _SEVERITY_ORDER.get(f.get("severity"), 9)
    )

    counts = {"Critical": 0, "High": 0, "Medium": 0}
    for f in findings_sorted:
        sev = f.get("severity")
        if sev in counts:
            counts[sev] += 1

    lines = []
    lines.append("# MemSentinel Risk Report")
    lines.append("")
    lines.append(f"Scanned PID: **{pid}**" + (f" (`{process_name}`)" if process_name else ""))
    lines.append(f"Generated: {datetime.now(timezone.utc).isoformat()}")
    lines.append(f"Suspicious regions found: **{len(findings_sorted)}**")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for level in ("Critical", "High", "Medium"):
        lines.append(f"| {_SEVERITY_EMOJI[level]} {level} | {counts[level]} |")
    lines.append("")

    if not findings_sorted:
        lines.append("No suspicious memory regions detected. ✅")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")

    for f in findings_sorted:
        region = f.get("region", {})
        severity = f.get("severity", "Unknown")
        start = region.get("start")
        end = region.get("end")
        pathname = region.get("pathname") or "(anonymous)"

        lines.append(
            f"### {_SEVERITY_EMOJI.get(severity, '')} [{severity.upper()}] "
            f"Region {hex(start) if isinstance(start, int) else start}-"
            f"{hex(end) if isinstance(end, int) else end}"
        )
        lines.append(f"- Backing file: `{pathname}`")
        for reason in f.get("reasons", []):
            lines.append(f"- Reason: {reason}")
        entropy = f.get("entropy")
        if entropy is not None:
            lines.append(f"- Entropy: `{entropy:.2f}` bits/byte")
        note = f.get("entropy_note")
        if note:
            lines.append(f"- Note: {note}")
        baseline_note = f.get("baseline_note")
        if baseline_note:
            lines.append(f"- ⚪ Baseline note: {baseline_note}")
        lines.append("")

    return "\n".join(lines)


def write_report(findings: list, pid: int, process_name: str, out_path: str) -> None:
    report = build_report(findings, pid, process_name)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(report)
