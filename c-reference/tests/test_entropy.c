/*
 * Minimal assert-based test harness — deliberately not pulling in a
 * C test framework dependency for a handful of checks. Mirrors the
 * same cases covered in rust-scanner/src/entropy.rs's test module so
 * the two implementations can be checked against identical inputs.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include "../entropy.h"

static void test_empty_data_has_zero_entropy(void) {
    double e = shannon_entropy((const unsigned char *)"", 0);
    assert(e == 0.0);
    printf("PASS: test_empty_data_has_zero_entropy\n");
}

static void test_all_same_byte_has_zero_entropy(void) {
    unsigned char data[1000];
    memset(data, 0x41, sizeof(data));
    double e = shannon_entropy(data, sizeof(data));
    assert(e == 0.0);
    printf("PASS: test_all_same_byte_has_zero_entropy\n");
}

static void test_two_evenly_split_values_have_entropy_of_one(void) {
    unsigned char data[1000];
    memset(data, 0, 500);
    memset(data + 500, 1, 500);
    double e = shannon_entropy(data, sizeof(data));
    assert(fabs(e - 1.0) < 0.0001);
    printf("PASS: test_two_evenly_split_values_have_entropy_of_one\n");
}

static void test_pseudo_random_data_approaches_max_entropy(void) {
    unsigned char data[65536];
    unsigned int state = 0x2545F491u;
    for (size_t i = 0; i < sizeof(data); i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        data[i] = (unsigned char)(state & 0xFF);
    }
    double e = shannon_entropy(data, sizeof(data));
    assert(e > 7.8);
    printf("PASS: test_pseudo_random_data_approaches_max_entropy (entropy=%.3f)\n", e);
}

static void test_ascii_text_has_moderate_entropy(void) {
    const char *phrase = "the quick brown fox jumps over the lazy dog ";
    unsigned char buf[4096];
    size_t phrase_len = strlen(phrase);
    size_t pos = 0;
    while (pos + phrase_len < sizeof(buf)) {
        memcpy(buf + pos, phrase, phrase_len);
        pos += phrase_len;
    }
    double e = shannon_entropy(buf, pos);
    assert(e < 5.0);
    printf("PASS: test_ascii_text_has_moderate_entropy (entropy=%.3f)\n", e);
}

int main(void) {
    test_empty_data_has_zero_entropy();
    test_all_same_byte_has_zero_entropy();
    test_two_evenly_split_values_have_entropy_of_one();
    test_pseudo_random_data_approaches_max_entropy();
    test_ascii_text_has_moderate_entropy();
    printf("\nAll tests passed.\n");
    return 0;
}
