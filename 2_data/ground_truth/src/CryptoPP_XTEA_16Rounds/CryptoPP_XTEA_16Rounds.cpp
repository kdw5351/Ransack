// Crypto++ 8.9, TestVectors/tea.txt, record 80. Fixed known-answer check.
#include "../kat_workload.h"
#include <algparam.h>
#include <argnames.h>
#include <tea.h>
int main() {
    using namespace CryptoPP;
    static const unsigned char katKey[] = {0x6a, 0x1d, 0x78, 0xc8, 0x08, 0xc8, 0x6d, 0x67, 0x2a, 0x65, 0xbf, 0xbe, 0xb4, 0xbd, 0x6e, 0x46};
    static const unsigned char katPlaintext[] = {0x40, 0x67, 0x2b, 0xcc, 0x3a, 0xd1, 0xff, 0x17};
    static const unsigned char katCiphertext[] = {0x1d, 0x8e, 0x69, 0x92, 0x9a, 0x47, 0x89, 0x05};
    XTEA::Encryption fixture;
    fixture.SetKey(katKey, sizeof(katKey), MakeParameters(Name::Rounds(), 16));
    static_assert(sizeof(katPlaintext) == sizeof(katCiphertext), "known answer length");
    return check_workload(katCiphertext, [&](auto& observed, unsigned) {
        fixture.ProcessBlock(katPlaintext, observed);
    });
}
