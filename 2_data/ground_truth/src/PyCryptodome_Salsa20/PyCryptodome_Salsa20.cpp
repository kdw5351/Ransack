// PyCryptodome_Salsa20. Embedded 64-byte self-check and 4 KiB benchmark input.
#include "common/driver.h"

extern "C" int salsa20_fixture(const uint8_t* data, const uint8_t* key,
                               const uint8_t* nonce, uint8_t* result, uint32_t vector_size);

static bool execute(const Input& in, const Input&, bool alternate,
                    Output& first, Output&) {
    if (alternate || !((&in == &target[0] && in.size == 64) ||
                       (&in == &target[1] && in.size == sizeof in.data))) return false;
    if (salsa20_fixture(in.data, in.key, in.param, first.data, in.size) != 0) return false;
    first.size = in.size;
    return true;
}

#include "common/main.inc"
