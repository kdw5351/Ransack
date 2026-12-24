# Fixed-vector x86 providers

Both fixtures select an embedded 64-byte self-check in mode 0 and a 4 KiB input in mode 1. The common
driver and the corresponding vector headers are byte-for-byte copies. Build
each driver against its own C provider with the adjacent `build_unit.py`.
The build helper compiles and links only. Check the outputs separately against
the benchmark's existing reference answers.

## Libavutil_TEA

The upstream files are [FFmpeg n7.1.1](https://github.com/FFmpeg/FFmpeg/tree/n7.1.1/libavutil)
`libavutil/tea.c`, `libavutil/tea.h`, and [COPYING.LGPLv2.1](https://github.com/FFmpeg/FFmpeg/blob/n7.1.1/COPYING.LGPLv2.1).
The TEA files carry the LGPL 2.1-or-later notice. The local `ffmpeg/mem.h` and
`ffmpeg/intreadwrite.h` only supply zeroed allocation and unaligned big-endian
word access for MSVC x86. The driver uses 64 libavutil rounds (32 cycles),
512 independent eight-byte blocks and the first 16 key bytes, matching the
Reference_TEA vectors.

## PyCryptodome_Salsa20

The upstream files are [PyCryptodome v3.23.0](https://github.com/Legrandin/pycryptodome/tree/v3.23.0/src)
`src/Salsa20.c`, `src/common.h`, `src/endianess.h`, `src/errors.h`, and
[LICENSE.rst](https://github.com/Legrandin/pycryptodome/blob/v3.23.0/LICENSE.rst).
See their individual public-domain and BSD notices. The local
`pycryptodome/fixture.c` builds the portable C implementation without Python
bindings and keeps its library entry points private. It selects standard
20-round Salsa20 with a 32-byte key and an eight-byte nonce matching the
CryptoPP_Salsa20 vectors.

`UPSTREAM.sha256` lists the downloaded files only. The local MSVC shims and
driver code are excluded.
