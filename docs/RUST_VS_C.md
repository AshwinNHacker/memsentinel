# Rust vs. C: The Same Detector, Two Safety Models

Both `rust-scanner/` and `c-reference/` implement identical detection
logic: parse `/proc/[pid]/maps`, flag RWX/anonymous-executable
regions, sample memory, score entropy. Running both against the same
process produces the same findings (verified — see the demo output in
the main README, which was captured from both implementations
independently and matches). The interesting differences aren't in
what they detect; they're in what each language makes easy to get
wrong.

## 1. Pathname buffers

**C (`memscan.c`):**
```c
char pathname[MAX_PATHNAME_LEN];   /* fixed 512-byte buffer */
...
snprintf(out->pathname, MAX_PATHNAME_LEN, "%.*s", (int)rest_len, rest);
```
`snprintf` (not `strcpy`/`sprintf`) is used specifically so a
pathname longer than 512 bytes truncates instead of overflowing into
adjacent struct fields or stack memory. This is correct — but it's
correct because the author remembered to use the bounded variant.
Swap in `strcpy` (a one-character difference, `strcpy` vs `snprintf`
familiarity aside) and this becomes a classic stack buffer overflow
the moment `/proc/[pid]/maps` contains a pathname longer than 512
bytes — which is entirely attacker-influenceable if the attacker
controls what gets mapped into the target process (e.g. via a
crafted shared library path).

**Rust (`proc_maps.rs`):**
```rust
let pathname = if rest.is_empty() { None } else { Some(rest.to_string()) };
```
`String` grows to fit whatever it's given. There is no fixed-size
buffer to overflow — the failure mode C has here doesn't exist in the
Rust version, not because the author was more careful, but because
the type doesn't offer a way to write past its own bounds.

## 2. Reason collection

**C:** `classify()` takes a caller-allocated `char[MAX_REASONS][MAX_REASON_LEN]`
and returns a count. The caller (`scan_process`) must allocate that
array correctly, and `classify` must never write past `MAX_REASONS`
entries — enforced by an `if (count < MAX_REASONS)` check at every
push site. Forget one of those checks after adding a fifth
suspicion reason later and you overflow the array.

**Rust:** `classify()` returns `Vec<&'static str>` — an owned,
growable collection. There's no fixed capacity to exceed and no
"forgot the bounds check" failure mode, because pushing to a `Vec`
either succeeds or the allocator itself fails (which Rust also
handles safely, unlike an unchecked array write).

## 3. Reading memory contents

**C:** `read_region_sample` reads into a stack-allocated
`unsigned char sample[MAX_SAMPLE_BYTES]` declared in the caller,
passed down by pointer + size. Get the size argument wrong at any
call site and `fread` will happily write past the buffer.

**Rust:** `read_region_sample` returns an owned `Vec<u8>` sized
exactly to what was actually read (`buf.truncate(n)`), with no
pointer/length pair to keep in sync manually across function
boundaries.

## 4. What this is *not* claiming

This isn't "C is bad" — `memscan.c` is careful, bounds-checked, and
passes the same test cases as the Rust version. The point is what
that carefulness *costs*: every buffer in the C version required the
author to reason correctly about its maximum size, at every call
site, for the entire lifetime of the code. Rust's ownership and
collection types make the equivalent classes of bug either impossible
to express or a compile error, which means a future contributor
adding a new region type or reason string to the Rust version can't
accidentally reintroduce a buffer overflow — while the same change
to the C version needs the same careful reasoning applied all over
again. That difference in what a *future* change can accidentally
break is the practical argument for memory-safe languages in
security tooling specifically — code in this domain has an
adversary actively looking for the exact class of mistake C requires
you to avoid by hand.
