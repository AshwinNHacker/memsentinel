"""
MemSentinel Python orchestrator.

Runs the Rust scanner binary as a subprocess, applies a baseline
allowlist for process names that legitimately use anonymous-executable
memory (JIT runtimes: JVM, Node's V8, browsers), and renders a
severity-ranked Markdown risk report.
"""

__version__ = "0.1.0"
