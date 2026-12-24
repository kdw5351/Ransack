// Legacy algorithm for a fixed benchmark only. No data is read from disk.
#include "driver.h"
#include <Windows.h>
#include <bcrypt.h>

namespace {
struct Context {
    BCRYPT_ALG_HANDLE provider{};
    BCRYPT_KEY_HANDLE key{};
    ~Context() {
        if (key) BCryptDestroyKey(key);
        if (provider) BCryptCloseAlgorithmProvider(provider, 0);
    }
};
}

static bool execute(const Input& in, const Input&, bool, Output& first, Output&) {
    if (in.size != 64 && in.size != 4096) return false;
    Context context;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&context.provider,
            BCRYPT_3DES_ALGORITHM, nullptr, 0))) return false;
    WCHAR mode[] = BCRYPT_CHAIN_MODE_CBC;
    if (!BCRYPT_SUCCESS(BCryptSetProperty(context.provider, BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(mode), sizeof(mode), 0))) return false;
    BYTE key[24], iv[8];
    std::memcpy(key, in.key, sizeof(key));
    std::memcpy(iv, in.param, sizeof(iv));
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(context.provider, &context.key,
            nullptr, 0, key, sizeof(key), 0))) return false;
    ULONG written = 0;
    if (!BCRYPT_SUCCESS(BCryptEncrypt(context.key, const_cast<PUCHAR>(in.data), in.size,
            nullptr, iv, sizeof(iv), first.data, in.size, &written, 0))
        || written != in.size) return false;
    first.size = written;
    return true;
}

#include "main.inc"
