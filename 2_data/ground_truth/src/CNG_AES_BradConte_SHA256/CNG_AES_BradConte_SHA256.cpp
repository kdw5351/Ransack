// CNG_AES_BradConte_SHA256.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_WIN)
#include "common/CNG_AES.inc"
#elif defined(GT_UNIT_PRIMITIVES)
#include "common/BradConte_SHA256.inc"
#else
#include "common/driver.h"

bool cng_aes(const Input&, Output&);
bool bcon_sha(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return cng_aes(in, first) && bcon_sha(aux, second);
}

#include "common/main.inc"
#endif
