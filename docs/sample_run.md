# Sample Run

## The demo (works anywhere, no privileges needed)

```bash
$ cd rust-scanner && cargo build --release
$ ./target/release/memsentinel demo --out report.json
[INFO] created a demo anonymous RWX region at 65536 bytes, scanning self (pid 1002)...
[INFO] scanned pid 1002: 1 suspicious region(s) found. Report: report.json

$ cat report.json
[
  {
    "region": {
      "start": 140397369131008,
      "end": 140397369196544,
      "readable": true,
      "writable": true,
      "executable": true,
      "private": true,
      "pathname": null
    },
    "reasons": [
      "RWX permissions (writable + executable in the same region)",
      "anonymous executable region (no backing file on disk)",
      "high entropy content (8.00 bits/byte) — consistent with packed or encrypted data"
    ],
    "severity": "Critical",
    "entropy": 7.997321652694097,
    "entropy_note": null
  }
]
```

## Through the Python orchestrator (readable report + baseline annotation)

```bash
$ cd python-orchestrator
$ python3 -m memsentinel.cli demo \
    --binary ../rust-scanner/target/release/memsentinel --out report.md
[INFO] demo scan (pid 1002): 1 suspicious region(s). Report: report.md
```

`report.md`:
```
# MemSentinel Risk Report

Scanned PID: **1002**
Suspicious regions found: **1**

| Severity | Count |
|---|---|
| 🔴 Critical | 1 |
| 🟠 High | 0 |
| 🟡 Medium | 0 |

## Findings

### 🔴 [CRITICAL] Region 0x7f77eb8da000-0x7f77eb8ea000
- Backing file: `(anonymous)`
- Reason: RWX permissions (writable + executable in the same region)
- Reason: anonymous executable region (no backing file on disk)
- Reason: high entropy content (8.00 bits/byte) — consistent with packed or encrypted data
- Entropy: `8.00` bits/byte
```

## Scanning a benign real process (no false positives)

```bash
$ sleep 30 &
$ python3 -m memsentinel.cli scan --pid $! \
    --binary ../rust-scanner/target/release/memsentinel --out clean.md
[INFO] scanned pid 1212 (sleep): 0 suspicious region(s). Report: clean.md
```

## The C reference implementation, same demo

```bash
$ cd c-reference && make
$ ./memscan --demo
[INFO] created a demo anonymous RWX region at 0x7f410a9b3000 (65536 bytes), scanning self (pid 1362)...
---
region:    0x7f410a9b3000-0x7f410a9c3000 (65536 bytes)
pathname:  (anonymous)
reason:    RWX permissions (writable + executable in the same region)
reason:    anonymous executable region (no backing file on disk)
entropy:   8.00 bits/byte (HIGH - possible packed/encrypted payload)
severity:  CRITICAL
---
[INFO] scanned pid 1362: 1 suspicious region(s) found.
```

Same detection, same severity, two independent implementations.
