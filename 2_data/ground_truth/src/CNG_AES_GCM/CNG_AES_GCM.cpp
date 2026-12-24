// CNG_AES_GCM.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_MESSAGE)
#include "common/CNG_AES_GCM.inc"
#else
#include "common/driver.h"

bool cng_message(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return cng_message(in, first);
}

#include "common/main.inc"
#endif
