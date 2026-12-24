// MbedTLS_AES. AES-256-CBC, no padding. The two built-in vectors match TinyAES_CBC.
#include "common/driver.h"
#include <mbedtls/aes.h>

static bool execute(const Input& in, const Input&, bool alternate,
                    Output& first, Output&) {
    if (alternate || !((&in == &target[0] && in.size == 64) ||
                       (&in == &target[1] && in.size == 4096))) return false;
    unsigned char iv[16];
    std::memcpy(iv, in.param, sizeof iv);
    mbedtls_aes_context context;
    mbedtls_aes_init(&context);
    const bool ok = mbedtls_aes_setkey_enc(&context, in.key, 256) == 0 &&
        mbedtls_aes_crypt_cbc(&context, MBEDTLS_AES_ENCRYPT, in.size,
                              iv, in.data, first.data) == 0;
    mbedtls_aes_free(&context);
    if (!ok) return false;
    first.size = in.size;
    return true;
}

#include "common/main.inc"
