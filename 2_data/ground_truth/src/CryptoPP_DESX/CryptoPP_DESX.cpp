// Fixed known-answer check. TestData/3desval.dat (3)
#include "../kat_workload.h"
#include <algparam.h>
#include <des.h>
int main() {
    using namespace CryptoPP;
    alignas(4) static const unsigned char katKey[] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    };
    alignas(4) static const unsigned char katPlaintext[] = {
        0x94, 0xdb, 0xe0, 0x82, 0x54, 0x9a, 0x14, 0xef,
    };
    alignas(4) static const unsigned char katCiphertext[] = {
        0x90, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    };
    DES_XEX3::Encryption fixture;
    fixture.SetKey(katKey, sizeof(katKey));
    if (fixture.BlockSize() != sizeof(katCiphertext)) return 2;
    static_assert(sizeof(katPlaintext) == sizeof(katCiphertext), "known answer length");
    return check_workload(katCiphertext, [&](auto& observed, unsigned) {
        fixture.ProcessBlock(katPlaintext, observed);
    });
}
