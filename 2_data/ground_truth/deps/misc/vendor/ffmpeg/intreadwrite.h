// Local unaligned, big-endian word access for the x86 MSVC build of tea.c.
#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static __inline uint32_t AV_RB32(const uint8_t* bytes) {
    uint32_t word;
    memcpy(&word, bytes, sizeof word);
    return _byteswap_ulong(word);
}

static __inline void AV_WB32(uint8_t* bytes, uint32_t word) {
    word = _byteswap_ulong(word);
    memcpy(bytes, &word, sizeof word);
}
