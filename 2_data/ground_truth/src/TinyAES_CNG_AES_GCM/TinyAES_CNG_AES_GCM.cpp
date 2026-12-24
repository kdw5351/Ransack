// TinyAES_CNG_AES_GCM.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_PRIMITIVES)
#include "common/TinyAES_CBC.inc"
#elif defined(GT_UNIT_MESSAGE)
#include "common/CNG_AES_GCM.inc"
#else
#include "common/driver.h"

bool tiny_aes(const Input&, Output&);
bool cng_message(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return tiny_aes(in, first) && cng_message(aux, second);
}

#include "common/main.inc"
#endif
