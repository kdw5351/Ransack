// TinyAES_or_CNG_SHA256.exe (mode 1, mode 3)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_PRIMITIVES)
#include "common/TinyAES_CBC.inc"
#elif defined(GT_UNIT_WIN)
#include "common/fixture.h"

#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <cstring>

namespace {
template <typename T, auto Release>
struct Handle {
    T value{};
    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() {
        if (value) Release(value);
    }
};

void close_algorithm(BCRYPT_ALG_HANDLE h) { BCryptCloseAlgorithmProvider(h, 0); }
using Algorithm = Handle<BCRYPT_ALG_HANDLE, close_algorithm>;
}  // namespace

bool cng_sha(const Input& in, Output& out) {
    if (in.size > sizeof(in.data)) return false;
    Algorithm algorithm;
    Handle<BCRYPT_HASH_HANDLE, BCryptDestroyHash> hash;
    if (BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_SHA256_ALGORITHM,
                                    nullptr, 0) < 0
        || BCryptCreateHash(algorithm.value, &hash.value, nullptr, 0, nullptr, 0, 0) < 0
        || BCryptHashData(hash.value, const_cast<PUCHAR>(in.data), in.size, 0) < 0
        || BCryptFinishHash(hash.value, out.data, 32, 0) < 0) return false;
    out.size = 32;
    return true;
}
#else
#include "common/driver.h"

bool tiny_aes(const Input&, Output&);
bool cng_sha(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    return alternate ? cng_sha(in, first) : tiny_aes(in, first);
}

#define APP_SELECT
#include "common/main.inc"
#endif
