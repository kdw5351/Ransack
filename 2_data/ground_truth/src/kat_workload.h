#pragma once
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <fcntl.h>
#include <io.h>

// Run only complete known-answer vectors. Each invocation must reproduce the answer.
template<std::size_t N, class Trial>
int check_workload(const unsigned char (&expected)[N], Trial trial) {
    constexpr unsigned target_bytes = 4096;
    static_assert(N > 0 && N <= target_bytes, "unexpected vector size");
    unsigned completed = 0;
    while (completed * N < target_bytes) {
        alignas(4) unsigned char observed[N] = {};
        trial(observed, completed);
        if (std::memcmp(observed, expected, N) != 0) return 1;
        ++completed;
    }
    if (_setmode(_fileno(stdout), _O_BINARY) == -1) return 3;
    const std::uint32_t done[] = {0x3154414bu, N, completed, unsigned(completed * N)};
    return std::fwrite(done, sizeof(done), 1, stdout) == 1 && std::fflush(stdout) == 0 ? 0 : 3;
}
