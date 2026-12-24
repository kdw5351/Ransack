// CNG_AES_GCM_SHA256_Backup.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_MESSAGE)
#include "common/CNG_AES_GCM.inc"
#elif defined(GT_UNIT_PRIMITIVES)
#include "common/BradConte_SHA256.inc"
#else
#include "common/driver.h"

bool cng_message(const Input&, Output&);
bool bcon_sha(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    // Four individually authenticated synthetic blocks + a digest of the input.
    if (!bcon_sha(in, second)) return false;
    Input part = in;
    part.size = in.size / 4;
    for (unsigned i = 0; i < 4; ++i) {
        part.param[11] = static_cast<uint8_t>(in.param[11] ^ i);
        std::memcpy(part.data, in.data + part.size * i, part.size);
        Output sealed{};
        if (!cng_message(part, sealed) || sealed.size != part.size + 16) return false;
        std::memcpy(first.data + first.size, sealed.data, sealed.size);
        first.size += sealed.size;
    }
    return true;
}

#include "common/main.inc"
#endif
