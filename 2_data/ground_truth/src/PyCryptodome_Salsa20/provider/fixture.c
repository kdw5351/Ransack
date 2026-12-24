// Local fixed-vector bridge. Do not export a Python module or a PE crypto API.
#define NO_CPYTHON_MODULE
#define HAVE_STDINT_H
#define PYCRYPTO_LITTLE_ENDIAN
#include "common.h"
#undef EXPORT_SYM
#define EXPORT_SYM static
#include "Salsa20.c"

int salsa20_fixture(const uint8_t* data, const uint8_t* key,
                    const uint8_t* nonce, uint8_t* result, uint32_t vector_size) {
    uint8_t k[32], n[8];
    stream_state* state = NULL;
    int status;
    if (vector_size != 64 && vector_size != 4096) return -1;
    memcpy(k, key, sizeof k);
    memcpy(n, nonce, sizeof n);
    status = Salsa20_stream_init(k, sizeof k, n, sizeof n, &state);
    if (status) return status;
    status = Salsa20_stream_encrypt(state, data, result, vector_size);
    Salsa20_stream_destroy(state);
    return status;
}
