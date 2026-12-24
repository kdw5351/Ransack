#pragma once
#include <stdint.h>

// Each executable contains only its two synthetic, fixed-size test vectors.
// The benchmark has no input buffer supplied by the caller.
struct Input {
    uint32_t size;
    uint8_t data[4096];
    uint8_t key[32];
    uint8_t param[16];
};
struct Output {
    uint32_t size;
    uint8_t data[8192];
};
