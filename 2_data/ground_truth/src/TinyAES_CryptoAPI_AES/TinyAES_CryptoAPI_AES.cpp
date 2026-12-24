// TinyAES_CryptoAPI_AES.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_PRIMITIVES)
#include "common/TinyAES_CBC.inc"
#elif defined(GT_UNIT_WIN)
#include "common/CryptoAPI_AES.inc"
#else
#include "common/driver.h"

bool tiny_aes(const Input&, Output&);
bool capi_aes(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return tiny_aes(in, first) && capi_aes(aux, second);
}

#include "common/main.inc"
#endif
