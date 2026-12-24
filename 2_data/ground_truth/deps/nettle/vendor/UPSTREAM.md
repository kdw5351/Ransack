# GNU Nettle 3.10.1

The benchmark uses the portable C implementations in the [GNU release archive](https://ftp.gnu.org/gnu/nettle/nettle-3.10.1.tar.gz).
The SHA-256 digest of the downloaded archive was
`b0fcdd7fc0cdea6e80dcf1dd85ba794af0d5b4a57e26397eee3bc193272d9132`.

`SHA256SUMS` identifies the 35 files copied byte for byte from the top level
of this release. The supplied license texts are COPYING.LESSERv3, COPYINGv3,
and COPYINGv2. Individual files retain their notices. See descore.README for
the earlier DES implementation.

The adjacent build_unit.py lists each fixture's C translation units. It
uses the portable C backends and no generated config.h or assembly. The
Windows driver and fixed vectors are kept in the three program directories.

| Program | Vector source | Parameters |
|---|---|---|
| Nettle_ChaCha20 | CryptoPP_ChaCha20 | IETF, 96-bit nonce, initial counter 1 |
| Nettle_Salsa20 | CryptoPP_Salsa20 | 256-bit key, 64-bit nonce, initial counter 0 |
| Nettle_DES | CryptoAPI_DES | Single DES, CBC, whole blocks without padding |

The driver accepts only mode 0 (64 bytes) and mode 1 (4 KiB). All input
values are built into each test executable.
