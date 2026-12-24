# Mbed TLS test dependency

This directory contains an unmodified subset of [Mbed TLS v2.28.9](https://github.com/Mbed-TLS/mbedtls/releases/tag/v2.28.9), copyright The Mbed TLS Contributors. The upstream files carry the Apache-2.0 OR GPL-2.0-or-later license. The [upstream license](LICENSE) includes both texts.

[origin.json](origin.json) lists the upstream archive URL, its SHA-256 and the SHA-256 of every extracted file. The archive digest also agrees with [OpenWrt's record for version 2.28.9](https://lists.infradead.org/pipermail/lede-commits/2025-May/025394.html).

The local header in [config](config/mbedtls/config.h) selects one primitive per fixed-vector program. The three programs use only the selected upstream C module and the platform utility module. No TLS or network stack is built.

The fixtures reuse the two embedded test inputs from TinyAES_CBC, CryptoPP_ChaCha20 and CryptoAPI_DES, respectively. Mode 1 selects the 4 KiB benchmark. Mode 0 selects the 64-byte check. Single DES is included for historical comparison.
