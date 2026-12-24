// Reference_TEA.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_PRIMITIVES)
#include "common/fixture.h"
#include <cstring>

// Separate translation units keep the operations observable on optimized builds.

// The original TEA benchmark profile uses 32 cycles and big-endian words.
static uint32_t load_word(const uint8_t* p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}
static void store_word(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (24 - i * 8));
}
bool ref_tea(const Input& in, Output& out) {
    if (in.size % 8 || in.size > sizeof in.data) return false;
    const auto a = load_word(in.key), b = load_word(in.key + 4);
    const auto c = load_word(in.key + 8), d = load_word(in.key + 12);
    for (uint32_t i = 0; i < in.size; i += 8) {
        uint32_t y = load_word(in.data + i), z = load_word(in.data + i + 4), sum = 0;
        // The fixed 32-cycle fixture has two alternating half-rounds per cycle.
        for (unsigned half = 0; half < 64; ++half) {
            if ((half & 1) == 0) {
                sum += 0x9e3779b9u;
                y += ((z << 4) + a) ^ (z + sum) ^ ((z >> 5) + b);
            } else {
                z += ((y << 4) + c) ^ (y + sum) ^ ((y >> 5) + d);
            }
        }
        store_word(out.data + i, y);
        store_word(out.data + i + 4, z);
    }
    out.size = in.size;
    return true;
}
#else
#include "common/driver.h"

bool ref_tea(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    if (alternate) {
        first.size = in.size;
        std::memcpy(first.data, in.data, in.size);
        return true;
    }
    return ref_tea(in, first);
}

#define ALLOW_BYPASS
#include "common/main.inc"
#endif
