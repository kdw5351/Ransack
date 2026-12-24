// Crypto++ 8.9, TestVectors/tea.txt, record 32. Fixed known-answer check.
#include "../kat_workload.h"
#include <algparam.h>
#include <argnames.h>
#include <tea.h>
int main() {
    using namespace CryptoPP;
    static const unsigned char katKey[] = {0x69, 0xc5, 0x3e, 0x0f, 0x60, 0x38, 0x8a, 0xda, 0xdf, 0x70, 0xa1, 0xf5, 0xd9, 0xcb, 0x4e, 0x09};
    static const unsigned char katPlaintext[] = {0x92, 0x63, 0x62, 0x33, 0x75, 0x9c, 0xa8, 0xe2};
    static const unsigned char katCiphertext[] = {0x7d, 0x2c, 0x6c, 0x57, 0x7a, 0x6a, 0xdb, 0x4d};
    TEA::Encryption fixture;
    fixture.SetKey(katKey, sizeof(katKey), MakeParameters(Name::Rounds(), 32));
    static_assert(sizeof(katPlaintext) == sizeof(katCiphertext), "known answer length");
    return check_workload(katCiphertext, [&](auto& observed, unsigned) {
        fixture.ProcessBlock(katPlaintext, observed);
    });
}
