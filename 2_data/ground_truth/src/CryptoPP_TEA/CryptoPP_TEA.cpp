// The same two synthetic inputs as Reference_TEA. Standard TEA, 32 cycles.
#include "common/driver.h"
#include <tea.h>

static bool execute(const Input& v, const Input&, bool, Output& answer, Output&) {
    constexpr auto width = CryptoPP::TEA::BLOCKSIZE;
    if ((&v != &target[0] && &v != &target[1]) || v.size > sizeof v.data ||
        v.size % width != 0) return false;

    CryptoPP::TEA::Encryption tea(v.key, 16);
    for (uint32_t pos = 0; pos < v.size; pos += width)
        tea.ProcessBlock(v.data + pos, answer.data + pos);
    answer.size = v.size;
    return true;
}
#include "common/main.inc"
