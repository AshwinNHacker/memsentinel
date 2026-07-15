#ifndef MEMSCAN_ENTROPY_H
#define MEMSCAN_ENTROPY_H

#include <stddef.h>

double shannon_entropy(const unsigned char *data, size_t len);

/* Same threshold as the Rust version — see entropy.rs for the
 * reasoning (compiled code typically 5.5-6.5 bits/byte; packed or
 * encrypted content typically above 7.5). */
#define HIGH_ENTROPY_THRESHOLD 7.2

#endif
