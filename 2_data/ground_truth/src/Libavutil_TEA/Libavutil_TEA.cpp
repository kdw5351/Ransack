// Libavutil_TEA. Embedded 64-byte self-check and 4 KiB benchmark input.
#include "common/driver.h"
#include <cstdlib>

extern "C" {
#include "tea.h"
}

static bool execute(const Input& in, const Input&, bool alternate,
                    Output& first, Output&) {
    if (alternate || !((&in == &target[0] && in.size == 64) ||
                       (&in == &target[1] && in.size == sizeof in.data))) return false;
    AVTEA* ctx = av_tea_alloc();
    if (!ctx) return false;
    // libavutil counts half-rounds. The reference uses 32 full cycles.
    av_tea_init(ctx, in.key, 64);
    av_tea_crypt(ctx, first.data, in.data, in.size / 8, nullptr, 0);
    std::free(ctx);  // The local mem.h shim allocates with calloc.
    first.size = in.size;
    return true;
}

#include "common/main.inc"
