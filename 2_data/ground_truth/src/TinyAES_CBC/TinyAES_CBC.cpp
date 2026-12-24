// TinyAES_CBC.exe (mode 1, mode 3)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_PRIMITIVES)
#include "common/TinyAES_CBC.inc"
#else
#include "common/driver.h"

bool tiny_aes(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    if (alternate) {
        first.size = in.size;
        std::memcpy(first.data, in.data, in.size);
        return true;
    }
    return tiny_aes(in, first);
}

#define ALLOW_BYPASS
#include "common/main.inc"
#endif
