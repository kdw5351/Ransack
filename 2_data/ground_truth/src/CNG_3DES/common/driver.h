#pragma once
// Targets never open files, accept user data or read stdin. The only argument
// selects one of the compiled synthetic vectors. The harness owns all files.
#include "fixture.h"
#include "vectors.h"
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <io.h>
