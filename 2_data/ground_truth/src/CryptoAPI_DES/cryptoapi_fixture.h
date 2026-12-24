#pragma once

// Legacy algorithms for known-answer tests only. All inputs are compiled in.
#include "driver.h"
#include <Windows.h>
#include <wincrypt.h>

namespace {
struct Context {
    HCRYPTPROV provider{};
    HCRYPTKEY key{};
    ~Context() {
        if (key) CryptDestroyKey(key);
        if (provider) CryptReleaseContext(provider, 0);
    }
};

template<ALG_ID Algorithm>
bool run_vector(const Input& in, Output& out) {
    static_assert(Algorithm == CALG_DES || Algorithm == CALG_RC2 || Algorithm == CALG_RC4);
    if ((in.size != 64 && in.size != 4096) || in.size % 8) return false;
    constexpr DWORD length = Algorithm == CALG_DES ? 8 : 16;
    struct PlaintextBlob {
        BLOBHEADER header;
        DWORD size;
        BYTE bytes[length];
    } blob{{PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, Algorithm}, length, {}};
    std::memcpy(blob.bytes, in.key, length);
    Context context;
    if (!CryptAcquireContextW(&context.provider, nullptr, MS_ENH_RSA_AES_PROV_W,
                              PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return false;
    if (!CryptImportKey(context.provider, reinterpret_cast<BYTE*>(&blob), sizeof(blob),
                        0, 0, &context.key)) return false;
    if constexpr (Algorithm == CALG_RC2) {
        const DWORD bits = 128;
        if (!CryptSetKeyParam(context.key, KP_EFFECTIVE_KEYLEN,
                              reinterpret_cast<const BYTE*>(&bits), 0)) return false;
    }
    if constexpr (Algorithm != CALG_RC4) {
        const DWORD mode = CRYPT_MODE_CBC;
        if (!CryptSetKeyParam(context.key, KP_MODE, reinterpret_cast<const BYTE*>(&mode), 0)
            || !CryptSetKeyParam(context.key, KP_IV, in.param, 0)) return false;
    }
    std::memcpy(out.data, in.data, in.size);
    DWORD count = in.size;
    // Complete blocks, as in the original CBC fixture. No padding.
    if (!CryptEncrypt(context.key, 0, FALSE, 0, out.data, &count, in.size)
        || count != in.size) return false;
    out.size = count;
    return true;
}
}  // namespace
