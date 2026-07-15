# Architecture

## Data flow across the three components

```
rust-scanner/src/proc_maps.rs   →  parses /proc/[pid]/maps into MemoryRegion structs
rust-scanner/src/scanner.rs     →  classifies regions, samples /proc/[pid]/mem, scores entropy
rust-scanner/src/entropy.rs     →  Shannon entropy over a byte slice
rust-scanner/src/demo.rs        →  mmap's a deliberately suspicious region for reliable self-testing
rust-scanner/src/main.rs        →  CLI: `scan --pid`, `demo` — writes findings as JSON

              │  (JSON over a file, read by the orchestrator)
              ▼

python-orchestrator/memsentinel/runner.py    →  runs the Rust binary as a subprocess
python-orchestrator/memsentinel/baseline.py  →  annotates findings for known JIT-runtime processes
python-orchestrator/memsentinel/report.py    →  renders severity-ranked Markdown
python-orchestrator/memsentinel/cli.py       →  ties runner → baseline → report together
```

`c-reference/` is not wired into this pipeline — it's a standalone,
side-by-side reimplementation of `proc_maps.rs` + `scanner.rs` +
`entropy.rs`'s logic in C, for comparison. See `docs/RUST_VS_C.md`.

## Rust scanner internals

- **`proc_maps.rs`** — `parse_maps_line` turns one line of
  `/proc/[pid]/maps` into a `MemoryRegion { start, end, readable,
  writable, executable, private, pathname }`. `pathname: None` means
  an anonymous mapping. A small set of kernel-provided special
  mappings (`[vdso]`, `[vsyscall]`, `[vvar]`) are recognized and
  excluded from suspicion — every process has them, and they're not
  attacker-controlled.

- **`entropy.rs`** — Standard Shannon entropy, `-Σ p(x) log2(p(x))`
  over byte frequency. Pure function, no I/O, trivially unit-testable
  against known distributions (all-same-byte → 0.0, two evenly-split
  values → 1.0, pseudo-random → approaches 8.0).

- **`scanner.rs`** — `classify()` is pure logic (no I/O): given a
  region's flags, return zero or more suspicion reasons. Kept
  separate from `read_region_sample()` (which does the actual
  `/proc/[pid]/mem` I/O) specifically so the classification rules are
  testable without needing a real process to scan. `scan_process()`
  composes the two: read the region list, classify each, sample bytes
  for flagged regions only (not every region — entropy analysis is
  the expensive step, so it only runs where it's needed),
  score entropy, assign severity.

- **`demo.rs`** — The reason this project's tests and demo are
  reliable in any environment, including CI: reading *another*
  process's memory needs ptrace permissions that vary by OS hardening
  (Yama `ptrace_scope`, container capabilities). A process can always
  read its **own** `/proc/self/mem`. `create_suspicious_region` uses
  `mmap` with `PROT_READ|WRITE|EXEC` to build exactly the memory shape
  a reflective loader produces, fills it with pseudo-random bytes (not
  real shellcode — the point is exercising the detector's heuristics,
  not executing anything), and the demo command then scans its own
  PID. Zero privileges required, deterministic, works identically on
  a laptop or in a GitHub Actions runner.

## Python orchestrator internals

- **`runner.py`** — Shells out to the compiled Rust binary rather
  than reimplementing the scan logic in Python. This mirrors how real
  security products are usually built: a fast, safe, compiled sensor
  doing the risky low-level work, with a scripting-language control
  plane around it for orchestration, policy, and reporting — Python
  is a poor fit for touching raw process memory directly (no
  first-class raw-pointer/mmap ergonomics, GIL overhead for what
  should be a tight I/O loop) but a good fit for everything layered
  on top.

- **`baseline.py`** — Deliberately does not delete or hide findings.
  It *annotates* them with a `baseline_note` when the scanned
  process's name matches a known JIT runtime. The design choice here
  matters: a detector that silently suppresses findings based on
  process name is trivially bypassable (name your malicious process
  `node` and it disappears from every report). Annotation instead of
  suppression keeps every finding visible while still giving an
  analyst the context to prioritize.

- **`report.py`** — Pure rendering, no I/O beyond the final file
  write — takes findings + PID + process name, produces Markdown.
  Kept as a pure function (`build_report`) with a thin `write_report`
  wrapper specifically so tests can assert on the returned string
  without touching the filesystem.

## Why the C reference implementation is a separate, standalone tool

`c-reference/memscan.c` deliberately does **not** share code with the
Rust version or plug into the Python orchestrator's JSON pipeline. It
exists to answer one question directly: "what does the exact same
detection logic look like without a safe-by-default type system doing
the bookkeeping?" Comments throughout `memscan.c` point at the
specific spots — fixed-size buffers, manual bounds-checking with
`snprintf`, caller-owned reason arrays — where Rust's ownership model
and growable collections remove a whole category of bug (buffer
overflows, use-after-free) by construction rather than by discipline.
See `docs/RUST_VS_C.md` for the full comparison.
