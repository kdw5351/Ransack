// Crypto++ 8.9, TestVectors/tea.txt, record 96. Fixed known-answer check.
#include "../kat_workload.h"
#include <algparam.h>
#include <argnames.h>
#include <tea.h>
int main() {
    using namespace CryptoPP;
    static const unsigned char katKey[] = {0x27, 0xf9, 0x17, 0xb1, 0xc1, 0xda, 0x89, 0x93, 0x60, 0xe2, 0xac, 0xaa, 0xa6, 0xeb, 0x92, 0x3d};
    static const unsigned char katPlaintext[] = {0xaf, 0x20, 0xa3, 0x90, 0x54, 0x75, 0x71, 0xaa};
    static const unsigned char katCiphertext[] = {0xd2, 0x64, 0x28, 0xaf, 0x0a, 0x20, 0x22, 0x83};
    XTEA::Encryption fixture;
    fixture.SetKey(katKey, sizeof(katKey), MakeParameters(Name::Rounds(), 32));
    static_assert(sizeof(katPlaintext) == sizeof(katCiphertext), "known answer length");
    return check_workload(katCiphertext, [&](auto& observed, unsigned) {
        fixture.ProcessBlock(katPlaintext, observed);
    });
}
