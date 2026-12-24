// Crypto++ 8.9, TestVectors/tea.txt, record 128. Fixed known-answer check.
#include "../kat_workload.h"
#include <algparam.h>
#include <argnames.h>
#include <tea.h>
int main() {
    using namespace CryptoPP;
    static const unsigned char katKey[] = {0x62, 0xee, 0x20, 0x9f, 0x06, 0x9b, 0x7a, 0xfc, 0x37, 0x6a, 0x89, 0x36, 0xcd, 0xc9, 0xe9, 0x23};
    static const unsigned char katPlaintext[] = {0x2e, 0x6c, 0x1f, 0xe7, 0xf5, 0x57, 0x1f, 0x9d};
    static const unsigned char katCiphertext[] = {0x7a, 0x01, 0xcb, 0xc9, 0xb0, 0x3d, 0x60, 0x68};
    XTEA::Encryption fixture;
    fixture.SetKey(katKey, sizeof(katKey), MakeParameters(Name::Rounds(), 64));
    static_assert(sizeof(katPlaintext) == sizeof(katCiphertext), "known answer length");
    return check_workload(katCiphertext, [&](auto& observed, unsigned) {
        fixture.ProcessBlock(katPlaintext, observed);
    });
}
