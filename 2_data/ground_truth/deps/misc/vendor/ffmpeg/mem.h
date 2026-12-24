// Local allocation shim for the isolated MSVC build of libavutil/tea.c.
#pragma once
#include <stdlib.h>

static __inline void* av_mallocz(size_t size) {
    return calloc(1, size);
}
