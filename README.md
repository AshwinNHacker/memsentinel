# MemSentinel

![Rust CI](https://github.com/AshwinNHacker/memsentinel/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Languages](https://img.shields.io/badge/languages-Rust%20%7C%20C%20%7C%20Python-orange.svg)

**A live process memory anomaly detector — the same core technique
real EDR agents use to catch process injection**, implemented three
times over to make a point: once in Rust as the production scanner,
once in C as a from-scratch reference implementation, and once in
Python as the orchestration/reporting layer that ties them together.

```
 /proc/[pid]/maps  ──▶  parse regions  ──▶  flag RWX / anonymous-exec
                                                      │
 /proc/[pid]/mem   ──▶  sample bytes    ──▶  Shannon entropy  ──┘
                                                      │
                                                      ▼
                                    severity-ranked finding
                                                      │
                              (Python) baseline-annotate + report
```

## The idea

Real endpoint detection tools flag process injection primarily by
looking at **memory, not files** — a region that's executable but has
no file backing it on disk (meaning the code was written directly
into memory rather than loaded normally), or a region marked
**RWX** (read+write+execute — legitimate code almost never needs
that combination; it's what you get when a loader writes a payload
and then jumps into it). Layer on **entropy analysis** — packed or
encrypted payloads look statistically close to random data, while
normal compiled code doesn't — and you get a detector that catches
a wide swath of injection/loader techniques without needing any
signature of a *specific* piece of malware.

This is a well-established technique in commercial EDR (CrowdStrike,
SentinelOne, Defender ATP all do variations of it) that's rarely
built from scratch as a portfolio project — most public repos in this
space are scanners or log parsers instead.

## Why three languages, and why these three

- **`rust-scanner/`** — the actual scanner you'd run. Safe memory
  handling, a real test suite, a library/binary split so the logic is
  independently testable.
- **`c-reference/`** — the *same* detection logic, hand-written with
  manual buffer management, fixed-size arrays, and `snprintf`
  bounds-checking done by hand. It exists specifically as a
  side-by-side contrast — see [`docs/RUST_VS_C.md`](docs/RUST_VS_C.md)
  for exactly where the two diverge and why that divergence is the
  whole argument for memory-safe languages in security tooling.
- **`python-orchestrator/`** — real deployments need more than raw
  detection: false-positive filtering (JIT runtimes like the JVM and
  V8 legitimately use anonymous-executable memory), reporting, and
  whatever glue code ties a scanner into a larger pipeline. Python is
  the right tool for that layer, which is exactly why real EDR
  products pair a compiled sensor with a scripted/managed control
  plane rather than writing everything in one language.

## Quickstart

```bash
git clone https://github.com/AshwinNHacker/memsentinel.git
cd memsentinel

# 1. Build the Rust scanner
cd rust-scanner && cargo build --release && cd ..

# 2. Run the self-contained demo — plants a deliberately suspicious
#    memory region (anonymous, RWX, high-entropy) and detects it.
#    No privileges required; works on any Linux host or container.
./rust-scanner/target/release/memsentinel demo --out report.json
cat report.json
```

Run the same demo through the Python orchestrator for a readable
Markdown report with baseline annotation:

```bash
cd python-orchestrator
python3 -m memsentinel.cli demo \
  --binary ../rust-scanner/target/release/memsentinel \
  --out report.md
cat report.md
```

Scan a real running process (needs the same UID as the target, or
root, to read its memory contents — see
[Permissions](#permissions-and-scope) below):

```bash
python3 -m memsentinel.cli scan --pid 1234 \
  --binary ../rust-scanner/target/release/memsentinel \
  --out report.md
```

Build and run the C reference implementation:

```bash
cd c-reference
make
./memscan --demo
```

## Example output

```
### 🔴 [CRITICAL] Region 0x7f77eb8da000-0x7f77eb8ea000
- Backing file: `(anonymous)`
- Reason: RWX permissions (writable + executable in the same region)
- Reason: anonymous executable region (no backing file on disk)
- Reason: high entropy content (8.00 bits/byte) — consistent with packed or encrypted data
- Entropy: `8.00` bits/byte
```

## Permissions and scope

Reading a process's **memory region list** (`/proc/[pid]/maps`) is
usually available to any process owned by the same user. Reading its
**memory contents** (`/proc/[pid]/mem`) — needed for the entropy
check — requires either the same UID plus ptrace permission (subject
to the kernel's Yama `ptrace_scope` setting) or root. This mirrors
real EDR agents, which run as a privileged service for exactly this
reason. When memory contents can't be read, MemSentinel still reports
the finding based on permissions/mapping alone (with the read failure
noted) rather than silently dropping it.

This tool only ever reads. It never writes to, injects into, or
modifies any process it scans.

## Testing

39 tests across the three components, all passing:

```bash
# Rust — 23 tests (unit + integration, including an end-to-end test
# that plants a region and asserts the scanner finds it)
cd rust-scanner && cargo test

# C — 5 tests (entropy calculation, cross-checked against the same
# cases as the Rust test suite)
cd c-reference && make test

# Python — 11 tests (baseline logic, report rendering, and
# integration tests that run the real compiled Rust binary)
cd python-orchestrator && pytest tests/ -v
```

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the module
breakdown across all three components, and
[`docs/RUST_VS_C.md`](docs/RUST_VS_C.md) for the direct comparison
between the Rust and C implementations.

## License

MIT — see [LICENSE](LICENSE).
