// BradConte_SHA256.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_PRIMITIVES)
#include "common/BradConte_SHA256.inc"
#else
#include "common/driver.h"

bool bcon_sha(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    if (alternate) {
        first.size = in.size;
        std::memcpy(first.data, in.data, in.size);
        return true;
    }
    return bcon_sha(in, first);
}

#define ALLOW_BYPASS
#include "common/main.inc"
#endif
