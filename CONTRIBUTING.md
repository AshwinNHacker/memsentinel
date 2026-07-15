# Contributing

## Local setup

```bash
git clone https://github.com/AshwinNHacker/memsentinel.git
cd memsentinel

# Rust
cd rust-scanner && cargo build --release && cargo test && cd ..

# C
cd c-reference && make test && make && cd ..

# Python (needs the Rust binary built first)
cd python-orchestrator && pip install -r requirements.txt && pytest tests/ -v
```

## Guidelines

- **Keep the Rust and C implementations logically in sync.** They
  don't share code, but they should keep detecting the same things.
  If you add a new suspicion heuristic to `rust-scanner/src/scanner.rs`,
  add the equivalent to `c-reference/memscan.c` and note the parallel
  in `docs/RUST_VS_C.md` if it's illustrative of a Rust/C safety
  difference.
- **New detection logic needs a test in all three layers it touches**
  — a new classification rule needs a Rust unit test (and ideally a C
  one), and if it changes what `annotate_findings` or `build_report`
  do with the output, a Python test too.
- **The demo must keep working with zero privileges.** Don't add a
  feature to `demo.rs`/`run_demo()` that requires anything beyond
  what a normal unprivileged process can do to itself — that's the
  property that makes this project's tests and CI reliable everywhere.
- Run every test suite before opening a PR (see commands above).
