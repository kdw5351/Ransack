#include "fixture.h"
#include <cstring>

// Separate translation units keep the operations observable on optimized builds.
extern "C" {
#include "aes.h"
}
bool tiny_aes(const Input& in, Output& out) {
    if (in.size % 16 || in.size > sizeof in.data) return false;
    AES_ctx ctx{};
    AES_init_ctx_iv(&ctx, in.key, in.param);
    std::memcpy(out.data, in.data, in.size);
    AES_CBC_encrypt_buffer(&ctx, out.data, in.size);
    out.size = in.size;
    return true;
}
