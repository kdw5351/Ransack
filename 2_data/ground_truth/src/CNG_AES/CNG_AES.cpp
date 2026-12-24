// CNG_AES.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_WIN)
#include "common/CNG_AES.inc"
#else
#include "common/driver.h"

bool cng_aes(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return cng_aes(in, first);
}

#include "common/main.inc"
#endif
