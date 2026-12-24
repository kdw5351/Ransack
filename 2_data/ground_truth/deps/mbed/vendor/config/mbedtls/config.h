// Local benchmark configuration for the unmodified Mbed TLS v2.28.9 subset.
#pragma once
#if (defined(MBEDTLS_AES_C) + defined(MBEDTLS_CHACHA20_C) + defined(MBEDTLS_DES_C)) != 1
#error Select one Mbed TLS benchmark primitive
#endif
#if defined(MBEDTLS_AES_C) || defined(MBEDTLS_DES_C)
#define MBEDTLS_CIPHER_MODE_CBC
#endif
