/*
 * entropy.c — Shannon entropy over a byte buffer.
 *
 * Same formula as the Rust version in rust-scanner/src/entropy.rs —
 * included here so the two implementations can be compared directly.
 * The interesting part isn't the math (it's eight lines either way);
 * it's everything *around* the math in memscan.c, where C requires
 * the programmer to get memory handling right by hand.
 */

#include "entropy.h"
#include <math.h>

double shannon_entropy(const unsigned char *data, size_t len) {
    if (len == 0) {
        return 0.0;
    }

    unsigned long counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        counts[data[i]]++;
    }

    double entropy = 0.0;
    double flen = (double)len;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0) {
            continue;
        }
        double p = (double)counts[i] / flen;
        entropy -= p * log2(p);
    }

    return entropy;
}
