/*
 * memscan.c — minimal reference implementation of the same detection
 * logic as the Rust scanner: parse /proc/[pid]/maps by hand, flag
 * RWX / anonymous-executable regions, sample /proc/[pid]/mem and
 * score entropy.
 *
 * This exists specifically as a *contrast* to rust-scanner/, not a
 * competing production tool. Every buffer here is fixed-size and
 * every read is manually bounds-checked — exactly the class of code
 * where a single off-by-one becomes a CVE. The Rust version gets the
 * same safety for free from the type system (Vec<u8> grows itself,
 * &str slicing is bounds-checked, no null pointers). Comments below
 * mark the specific spots where that matters.
 *
 * Usage:
 *   ./memscan --pid <PID>
 *   ./memscan --demo        (creates a suspicious region in-process
 *                             and scans itself, no privileges needed)
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/mman.h>
#include <fcntl.h>
#include "entropy.h"

#define MAX_LINE_LEN 1024
#define MAX_PATHNAME_LEN 512
#define MAX_SAMPLE_BYTES 65536
#define MAX_REASONS 4
#define MAX_REASON_LEN 96

typedef struct {
    unsigned long start;
    unsigned long end;
    int readable, writable, executable, is_private;
    char pathname[MAX_PATHNAME_LEN];
    int has_pathname;
} Region;

/*
 * Parses one line of /proc/[pid]/maps.
 *
 * NOTE ON SAFETY: `pathname` is a fixed MAX_PATHNAME_LEN buffer. We
 * use snprintf (not sprintf/strcpy) specifically so a pathname longer
 * than the buffer is truncated instead of overflowing adjacent stack
 * memory. This is exactly the kind of manual discipline Rust's
 * String/Vec make automatic — get it wrong here and you have a stack
 * buffer overflow; get it wrong in Rust and it doesn't compile or it
 * panics safely instead of corrupting memory.
 */
static int parse_maps_line(const char *line, Region *out) {
    unsigned long start, end;
    char perms[8] = {0};
    unsigned long offset;
    char dev[16] = {0};
    unsigned long inode;
    int path_offset = 0;

    int matched = sscanf(
        line, "%lx-%lx %7s %lx %15s %lu %n",
        &start, &end, perms, &offset, dev, &inode, &path_offset
    );

    if (matched < 6) {
        return 0;
    }

    out->start = start;
    out->end = end;
    out->readable = (perms[0] == 'r');
    out->writable = (perms[1] == 'w');
    out->executable = (perms[2] == 'x');
    out->is_private = (perms[3] == 'p');

    /* Trim leading whitespace/newline from whatever trails the fixed
     * fields, then bounds-check before copying — see note above. */
    const char *rest = line + path_offset;
    while (*rest == ' ') rest++;
    size_t rest_len = strlen(rest);
    while (rest_len > 0 && (rest[rest_len - 1] == '\n' || rest[rest_len - 1] == ' ')) {
        rest_len--;
    }

    if (rest_len == 0) {
        out->has_pathname = 0;
        out->pathname[0] = '\0';
    } else {
        out->has_pathname = 1;
        snprintf(out->pathname, MAX_PATHNAME_LEN, "%.*s", (int)rest_len, rest);
    }

    return 1;
}

static int is_known_special_mapping(const Region *r) {
    if (!r->has_pathname) return 0;
    return strcmp(r->pathname, "[vdso]") == 0 ||
           strcmp(r->pathname, "[vsyscall]") == 0 ||
           strcmp(r->pathname, "[vvar]") == 0;
}

/*
 * Fills `reasons` with up to MAX_REASONS suspicion strings. Returns
 * the count. `reasons` must point to an already-allocated
 * `char[MAX_REASONS][MAX_REASON_LEN]` — the caller owns the memory,
 * unlike the Rust version where classify() simply returns an owned
 * Vec<String> and the caller never has to think about the backing
 * allocation at all.
 */
static int classify(const Region *r, char reasons[][MAX_REASON_LEN]) {
    int count = 0;
    if (!r->executable || is_known_special_mapping(r)) {
        return 0;
    }

    if (r->writable && count < MAX_REASONS) {
        snprintf(reasons[count++], MAX_REASON_LEN,
                 "RWX permissions (writable + executable in the same region)");
    }

    if (!r->has_pathname && count < MAX_REASONS) {
        snprintf(reasons[count++], MAX_REASON_LEN,
                 "anonymous executable region (no backing file on disk)");
    } else if (r->has_pathname && strcmp(r->pathname, "[stack]") == 0 && count < MAX_REASONS) {
        snprintf(reasons[count++], MAX_REASON_LEN, "executable stack");
    } else if (r->has_pathname && strcmp(r->pathname, "[heap]") == 0 && count < MAX_REASONS) {
        snprintf(reasons[count++], MAX_REASON_LEN, "executable heap");
    }

    return count;
}

/*
 * Reads up to MAX_SAMPLE_BYTES from a region into a caller-supplied
 * fixed buffer via /proc/[pid]/mem. Returns bytes actually read, or
 * -1 on failure (permission denied, process gone, etc. — all
 * surfaced identically to the caller as "couldn't read this region",
 * same graceful-degradation behavior as the Rust version).
 */
static long read_region_sample(pid_t pid, const Region *r, unsigned char *buf, size_t bufsize) {
    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", pid);

    FILE *mem = fopen(mem_path, "rb");
    if (!mem) {
        return -1;
    }

    if (fseeko(mem, (off_t)r->start, SEEK_SET) != 0) {
        fclose(mem);
        return -1;
    }

    unsigned long region_size = r->end - r->start;
    size_t want = region_size < bufsize ? region_size : bufsize;
    size_t n = fread(buf, 1, want, mem);
    fclose(mem);
    return (long)n;
}

static void scan_process(pid_t pid) {
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);

    FILE *maps = fopen(maps_path, "r");
    if (!maps) {
        fprintf(stderr, "[ERROR] could not open %s: %s\n", maps_path, strerror(errno));
        return;
    }

    char line[MAX_LINE_LEN];
    int findings_count = 0;
    unsigned char sample[MAX_SAMPLE_BYTES];

    while (fgets(line, sizeof(line), maps)) {
        Region r;
        if (!parse_maps_line(line, &r)) {
            continue;
        }

        char reasons[MAX_REASONS][MAX_REASON_LEN];
        int reason_count = classify(&r, reasons);
        if (reason_count == 0) {
            continue;
        }

        long n = read_region_sample(pid, &r, sample, sizeof(sample));
        double entropy = -1.0;
        int high_entropy = 0;
        if (n > 0) {
            entropy = shannon_entropy(sample, (size_t)n);
            high_entropy = entropy >= HIGH_ENTROPY_THRESHOLD;
        }

        findings_count++;
        printf("---\n");
        printf("region:    0x%lx-0x%lx (%lu bytes)\n", r.start, r.end, r.end - r.start);
        printf("pathname:  %s\n", r.has_pathname ? r.pathname : "(anonymous)");
        for (int i = 0; i < reason_count; i++) {
            printf("reason:    %s\n", reasons[i]);
        }
        if (n > 0) {
            printf("entropy:   %.2f bits/byte%s\n", entropy,
                   high_entropy ? " (HIGH - possible packed/encrypted payload)" : "");
        } else {
            printf("entropy:   could not read memory contents (permission denied or process gone)\n");
        }
        printf("severity:  %s\n",
               high_entropy ? "CRITICAL" : (reason_count >= 2 ? "HIGH" : "MEDIUM"));
    }

    fclose(maps);
    printf("---\n");
    printf("[INFO] scanned pid %d: %d suspicious region(s) found.\n", pid, findings_count);
}

/* ---- demo mode: same idea as the Rust demo module ---- */

static void fill_pseudo_random(unsigned char *buf, size_t len) {
    unsigned int state = 0xC0FFEEu ^ (unsigned int)(len + 1);
    for (size_t i = 0; i < len; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        buf[i] = (unsigned char)(state & 0xFF);
    }
}

static int run_demo(void) {
    size_t size = 64 * 1024;
    void *region = mmap(NULL, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    fill_pseudo_random((unsigned char *)region, size);

    pid_t pid = getpid();
    printf("[INFO] created a demo anonymous RWX region at %p (%zu bytes), scanning self (pid %d)...\n",
           region, size, pid);

    scan_process(pid);

    munmap(region, size);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--demo") == 0) {
        return run_demo();
    }

    if (argc == 3 && strcmp(argv[1], "--pid") == 0) {
        pid_t pid = (pid_t)atoi(argv[2]);
        if (pid <= 0) {
            fprintf(stderr, "usage: %s --pid <PID>\n", argv[0]);
            return 1;
        }
        scan_process(pid);
        return 0;
    }

    fprintf(stderr, "usage: %s --pid <PID>\n       %s --demo\n", argv[0], argv[0]);
    return 1;
}
