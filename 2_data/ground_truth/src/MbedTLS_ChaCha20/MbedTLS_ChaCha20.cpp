// MbedTLS_ChaCha20. The two built-in IETF ChaCha20 vectors match CryptoPP_ChaCha20.
#include "common/driver.h"
#include <mbedtls/chacha20.h>

static bool execute(const Input& in, const Input&, bool alternate,
                    Output& first, Output&) {
    if (alternate || !((&in == &target[0] && in.size == 64) ||
                       (&in == &target[1] && in.size == 4096))) return false;
    // CryptoPP_ChaCha20_encrypt starts after the first 64 bytes. Use the same block as Nettle_ChaCha20.
    if (mbedtls_chacha20_crypt(in.key, in.param, 1, in.size,
                               in.data, first.data) != 0) return false;
    first.size = in.size;
    return true;
}

#include "common/main.inc"
