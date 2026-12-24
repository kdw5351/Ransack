// Single DES-CBC interoperability case for the embedded CryptoAPI_DES vectors only.
#include "common/driver.h"
#include <des.h>
#include <modes.h>

static bool execute(const Input& v, const Input&, bool, Output& answer, Output&) {
    if ((&v != &target[0] && &v != &target[1]) || v.size > sizeof v.data ||
        v.size % CryptoPP::DES::BLOCKSIZE != 0) return false;

    CryptoPP::CBC_Mode<CryptoPP::DES>::Encryption des;
    des.SetKeyWithIV(v.key, 8, v.param, 8);
    des.ProcessData(answer.data, v.data, v.size);
    answer.size = v.size;
    return true;
}
#include "common/main.inc"
