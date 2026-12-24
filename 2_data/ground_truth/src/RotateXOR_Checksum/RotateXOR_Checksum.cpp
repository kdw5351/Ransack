// RotateXOR_Checksum.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_CONTROLS)
#include "common/fixture.h"

#include <cstring>

// Windows x86 and x64 both use the little-endian layout of the test vectors.

bool RotateXOR_Checksum(const Input& in, Output& out) {
    if (in.size > sizeof(in.data)) return false;
    uint32_t sum = 0;
    for (uint32_t i = 0; i < in.size; ++i)
        sum = ((sum << 5) | (sum >> 27)) ^ in.data[i];
    std::memcpy(out.data, &sum, sizeof(sum));
    out.size = sizeof(sum);
    return true;
}
#else
#include "common/driver.h"

bool RotateXOR_Checksum(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return RotateXOR_Checksum(in, first);
}

#include "common/main.inc"
#endif
