// CryptoAPI_AES_TinyAES.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_WIN)
#include "common/CryptoAPI_AES.inc"
#elif defined(GT_UNIT_PRIMITIVES)
#include "common/TinyAES_CBC.inc"
#else
#include "common/driver.h"

bool capi_aes(const Input&, Output&);
bool tiny_aes(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return capi_aes(in, first) && tiny_aes(aux, second);
}

#include "common/main.inc"
#endif
