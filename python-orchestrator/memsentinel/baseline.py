"""
A raw finding of "anonymous executable memory" is not automatically
malicious — JIT compilers legitimately generate and execute code at
runtime this way. The JVM, V8 (Node.js, Chrome, Electron), and similar
runtimes are the most common source of false positives for this class
of detector, and any real deployment of a technique like this needs an
allowlist or it drowns in noise within minutes of running against a
developer's laptop.

This module doesn't suppress findings — it annotates them. The
scanner's job is to report what's true about memory; whether that's
alarming given the process's identity is a judgment call layered on
top, and the report should show both so a human can verify assumptions
rather than trust a silent filter.
"""

KNOWN_JIT_PROCESS_NAMES = {
    "java",
    "node",
    "chrome",
    "chromium",
    "electron",
    "firefox",
    "python3",  # CPython itself doesn't JIT, but some interpreters
                # embedded in a python3-named binary (PyPy via alias,
                # numba-jitted code, etc.) legitimately do.
    "code",     # VS Code / Electron-based editors
    "dotnet",
}


def is_known_jit_runtime(process_name: str) -> bool:
    """Best-effort match on a process's executable name. Intentionally
    permissive (substring match) since process names vary by platform
    and packaging (e.g. `node`, `node.exe`, `nodejs`)."""
    if not process_name:
        return False
    name = process_name.lower()
    return any(known in name for known in KNOWN_JIT_PROCESS_NAMES)


def annotate_findings(findings: list, process_name: str) -> list:
    """Returns a shallow-copied list of findings, each with a
    `baseline_note` key added — informational only, never removes or
    hides a finding."""
    likely_benign = is_known_jit_runtime(process_name)
    annotated = []
    for f in findings:
        f = dict(f)
        if likely_benign:
            f["baseline_note"] = (
                f"process name '{process_name}' matches a known JIT runtime — "
                "anonymous-executable memory here is plausibly the JIT's own "
                "compiled output, not injected code. Verify before escalating."
            )
        else:
            f["baseline_note"] = None
        annotated.append(f)
    return annotated
