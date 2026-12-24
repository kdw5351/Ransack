#include "cryptoapi_fixture.h"

static bool execute(const Input& in, const Input&, bool, Output& first, Output&) {
    return run_vector<CALG_RC2>(in, first);
}

#include "main.inc"
