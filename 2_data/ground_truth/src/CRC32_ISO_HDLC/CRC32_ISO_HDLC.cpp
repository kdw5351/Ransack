// CRC32_ISO_HDLC.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_CONTROLS)
#include "common/fixture.h"

#include <cstring>

// Windows x86 and x64 both use the little-endian layout of the test vectors.

bool CRC32_ISO_HDLC(const Input& in, Output& out) {
    if (in.size > sizeof(in.data)) return false;
    uint32_t crc = 0xffffffffu;
    for (uint32_t i = 0; i < in.size; ++i) {
        crc ^= in.data[i];
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
    }
    crc ^= 0xffffffffu;
    std::memcpy(out.data, &crc, sizeof(crc));
    out.size = sizeof(crc);
    return true;
}
#else
#include "common/driver.h"

bool CRC32_ISO_HDLC(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return CRC32_ISO_HDLC(in, first);
}

#include "common/main.inc"
#endif
