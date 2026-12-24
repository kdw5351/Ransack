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

void close_provider(HCRYPTPROV h) { CryptReleaseContext(h, 0); }
using Provider = Handle<HCRYPTPROV, close_provider>;

bool open_provider(Provider& provider) {
    return CryptAcquireContextW(&provider.value, nullptr, MS_ENH_RSA_AES_PROV_W,
                                PROV_RSA_AES, CRYPT_VERIFYCONTEXT) != FALSE;
}

}  // namespace

bool capi_aes(const Input& in, Output& out) {
    if (!in.size || in.size > sizeof(in.data) || in.size % 16) return false;
    Provider provider;
    if (!open_provider(provider)) return false;

    struct PlainKey {
        BLOBHEADER header;
        DWORD length;
        BYTE bytes[32];
    };
    static_assert(sizeof(PlainKey) == 44);
    PlainKey blob{{PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_AES_256}, 32, {}};
    std::memcpy(blob.bytes, in.key, sizeof(blob.bytes));
    Handle<HCRYPTKEY, CryptDestroyKey> key;
    if (!CryptImportKey(provider.value, reinterpret_cast<const BYTE*>(&blob),
                        sizeof(blob), 0, 0, &key.value)) return false;
    const DWORD mode = CRYPT_MODE_CBC;
    if (!CryptSetKeyParam(key.value, KP_MODE, reinterpret_cast<const BYTE*>(&mode), 0)
        || !CryptSetKeyParam(key.value, KP_IV, in.param, 0)) return false;

    // The fixture has complete blocks. Final=FALSE avoids a padding block.
    std::memcpy(out.data, in.data, in.size);
    DWORD written = in.size;
    if (!CryptEncrypt(key.value, 0, FALSE, 0, out.data, &written, in.size)
        || written != in.size) return false;
    out.size = written;
    return true;
}
