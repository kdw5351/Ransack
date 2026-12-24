#include "fixture.h"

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

bool cng_aes(const Input& in, Output& out) {
    if (!in.size || in.size > sizeof(in.data) || in.size % 16) return false;
    Algorithm algorithm;
    if (BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_AES_ALGORITHM,
                                    nullptr, 0) < 0) return false;
    wchar_t mode[] = BCRYPT_CHAIN_MODE_CBC;
    if (BCryptSetProperty(algorithm.value, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(mode), sizeof(mode), 0) < 0)
        return false;
    Handle<BCRYPT_KEY_HANDLE, BCryptDestroyKey> key;
    if (BCryptGenerateSymmetricKey(algorithm.value, &key.value, nullptr, 0,
                                   const_cast<PUCHAR>(in.key), sizeof(in.key), 0) < 0)
        return false;

    // BCryptEncrypt updates its IV in place. Preserve the original test input.
    BYTE iv[16];
    std::memcpy(iv, in.param, sizeof(iv));
    ULONG written = 0;
    if (BCryptEncrypt(key.value, const_cast<PUCHAR>(in.data), in.size, nullptr,
                      iv, sizeof(iv), out.data, in.size, &written, 0) < 0
        || written != in.size) return false;
    out.size = written;
    return true;
}
