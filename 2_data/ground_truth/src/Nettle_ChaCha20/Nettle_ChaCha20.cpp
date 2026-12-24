// Nettle_ChaCha20. The IETF fixture starts at block 1 (Crypto++ Seek(64)).
#include "common/driver.h"
#include <chacha.h>

static bool execute(const Input& in, const Input&, bool alternate,
                    Output& first, Output&) {
    if (alternate || (in.size != 64 && in.size != sizeof in.data)) return false;
    const uint8_t block_one[CHACHA_COUNTER32_SIZE] = {1, 0, 0, 0};
    chacha_ctx ctx{};
    chacha_set_key(&ctx, in.key);
    chacha_set_nonce96(&ctx, in.param);
    chacha_set_counter32(&ctx, block_one);
    chacha_crypt32(&ctx, in.size, first.data, in.data);
    first.size = in.size;
    return true;
}

#include "common/main.inc"
