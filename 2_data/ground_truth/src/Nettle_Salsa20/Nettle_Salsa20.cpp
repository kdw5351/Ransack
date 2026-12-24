// Nettle_Salsa20. The inherited Salsa20 vector starts at block 0.
#include "common/driver.h"
#include <salsa20.h>

static bool execute(const Input& in, const Input&, bool alternate,
                    Output& first, Output&) {
    if (alternate || (in.size != 64 && in.size != sizeof in.data)) return false;
    salsa20_ctx ctx{};
    salsa20_256_set_key(&ctx, in.key);
    salsa20_set_nonce(&ctx, in.param);
    salsa20_crypt(&ctx, in.size, first.data, in.data);
    first.size = in.size;
    return true;
}

#include "common/main.inc"
