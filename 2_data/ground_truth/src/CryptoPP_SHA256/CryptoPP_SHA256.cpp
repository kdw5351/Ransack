// CryptoPP_SHA256.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_CRYPTOPP)
#include "common/fixture.h"
#include <sha.h>

bool cpp_provider(const Input& in, Output& out) {
    out.size = in.size;
    CryptoPP::SHA256 op;
    op.CalculateDigest(out.data, in.data, in.size);
    out.size = op.DigestSize();
    return true;
}
#else
#include "common/driver.h"

bool cpp_provider(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    if (alternate) {
        first.size = in.size;
        std::memcpy(first.data, in.data, in.size);
        return true;
    }
    return cpp_provider(in, first);
}

#define ALLOW_BYPASS
#include "common/main.inc"
#endif
