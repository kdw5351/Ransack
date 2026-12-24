// MbedTLS_DES. Historical single DES-CBC, no padding, on the CryptoAPI_DES test vectors.
#include "common/driver.h"
#include <mbedtls/des.h>

static bool execute(const Input& in, const Input&, bool alternate,
                    Output& first, Output&) {
    if (alternate || !((&in == &target[0] && in.size == 64) ||
                       (&in == &target[1] && in.size == 4096))) return false;
    unsigned char iv[8];
    std::memcpy(iv, in.param, sizeof iv);
    mbedtls_des_context context;
    mbedtls_des_init(&context);
    const bool ok = mbedtls_des_setkey_enc(&context, in.key) == 0 &&
        mbedtls_des_crypt_cbc(&context, MBEDTLS_DES_ENCRYPT, in.size,
                              iv, in.data, first.data) == 0;
    mbedtls_des_free(&context);
    if (!ok) return false;
    first.size = in.size;
    return true;
}

#include "common/main.inc"
