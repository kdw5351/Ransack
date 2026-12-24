#include "fixture.h"

#include <windows.h>
#include <bcrypt.h>
#include <cstring>

namespace {
struct MessageHandles {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    MessageHandles() = default;
    MessageHandles(const MessageHandles&) = delete;
    MessageHandles& operator=(const MessageHandles&) = delete;
    ~MessageHandles() {
        if (key) BCryptDestroyKey(key);
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    }
};
}  // namespace

bool cng_message(const Input& in, Output& out) {
    if (in.size < 8 || in.size > sizeof(in.data)) return false;
    MessageHandles handles;
    if (BCryptOpenAlgorithmProvider(&handles.algorithm, BCRYPT_AES_ALGORITHM,
                                    nullptr, 0) < 0) return false;
    wchar_t mode[] = BCRYPT_CHAIN_MODE_GCM;
    if (BCryptSetProperty(handles.algorithm, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(mode), sizeof(mode), 0) < 0)
        return false;
    if (BCryptGenerateSymmetricKey(handles.algorithm, &handles.key, nullptr, 0,
                                   const_cast<PUCHAR>(in.key), sizeof(in.key), 0) < 0)
        return false;

    BYTE aad[] = {'m', 's', 'g', '-', 'v', '1'};
    BYTE nonce[12];
    BYTE tag[16]{};
    std::memcpy(nonce, in.param, sizeof(nonce));
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = nonce;
    auth.cbNonce = sizeof(nonce);
    auth.pbAuthData = aad;
    auth.cbAuthData = sizeof(aad);
    auth.pbTag = tag;
    auth.cbTag = sizeof(tag);

    ULONG written = 0;
    if (BCryptEncrypt(handles.key, const_cast<PUCHAR>(in.data), in.size, &auth,
                      nullptr, 0, out.data, in.size, &written, 0) < 0
        || written != in.size) return false;
    std::memcpy(out.data + written, tag, sizeof(tag));
    out.size = written + static_cast<uint32_t>(sizeof(tag));
    return true;
}
