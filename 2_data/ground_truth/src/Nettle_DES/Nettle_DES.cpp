// Nettle_DES. Single DES in CBC mode, no padding, fixed legacy test values.
#include "common/driver.h"
#include <des.h>
#include <cbc.h>

static bool execute(const Input& in, const Input&, bool alternate,
                    Output& first, Output&) {
    if (alternate || (in.size != 64 && in.size != sizeof in.data)
        || in.size % DES_BLOCK_SIZE != 0) return false;
    struct CBC_CTX(struct des_ctx, DES_BLOCK_SIZE) cbc{};
    if (!des_set_key(&cbc.ctx, in.key)) return false;
    CBC_SET_IV(&cbc, in.param);
    CBC_ENCRYPT(&cbc, des_encrypt, in.size, first.data, in.data);
    first.size = in.size;
    return true;
}

#include "common/main.inc"
