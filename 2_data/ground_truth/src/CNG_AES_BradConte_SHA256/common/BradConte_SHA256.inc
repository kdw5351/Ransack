#include "fixture.h"
#include <cstring>

// Separate translation units keep the operations observable on optimized builds.

extern "C" {
#include "sha256.h"
}
bool bcon_sha(const Input& in, Output& out) {
    SHA256_CTX ctx{};
    sha256_init(&ctx);
    sha256_update(&ctx, in.data, in.size);
    sha256_final(&ctx, out.data);
    out.size = 32;
    return true;
}
