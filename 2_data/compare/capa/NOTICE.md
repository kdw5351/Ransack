# capa rule attribution

The 120 JSON reports were generated with [Mandiant capa 9.4.0](https://github.com/mandiant/capa/releases/tag/v9.4.0) and the [capa-rules v9.4.0 release](https://github.com/mandiant/capa-rules/tree/v9.4.0). Both projects use the [Apache License, Version 2.0](LICENSE.txt).

The reports embed 42 distinct rules in `rules.*.source`. Each rule retains its upstream author credits. All 1,613 occurrences match the UTF-8 bytes of the upstream YAML files at [commit `2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80`](https://github.com/mandiant/capa-rules/tree/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80).

For this release, we replaced local paths in report metadata with relative paths and updated the report digests in the corresponding `.status` files. The embedded rule text is unchanged.

## Embedded rules

Each link points to the exact source revision. The count gives the number of binary reports containing that rule.

| Upstream file | Reports |
|---|---:|
| [anti-analysis/obfuscation/string/stackstring/contain-obfuscated-stackstrings.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/anti-analysis/obfuscation/string/stackstring/contain-obfuscated-stackstrings.yml) | 3 |
| [anti-analysis/packer/generic/packed-with-generic-packer.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/anti-analysis/packer/generic/packed-with-generic-packer.yml) | 33 |
| [anti-analysis/packer/upx/packed-with-upx.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/anti-analysis/packer/upx/packed-with-upx.yml) | 33 |
| [anti-analysis/reference-analysis-tools-strings.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/anti-analysis/reference-analysis-tools-strings.yml) | 87 |
| [data-manipulation/checksum/crc32/hash-data-with-crc32.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/checksum/crc32/hash-data-with-crc32.yml) | 2 |
| [data-manipulation/encoding/encode-data-using-add-xor-sub-operations.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encoding/encode-data-using-add-xor-sub-operations.yml) | 2 |
| [data-manipulation/encoding/xor/encode-data-using-xor.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encoding/xor/encode-data-using-xor.yml) | 76 |
| [data-manipulation/encryption/aes/encrypt-data-using-aes-via-winapi.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/aes/encrypt-data-using-aes-via-winapi.yml) | 3 |
| [data-manipulation/encryption/aes/manually-build-aes-constants.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/aes/manually-build-aes-constants.yml) | 4 |
| [data-manipulation/encryption/create-new-key-via-cryptacquirecontext.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/create-new-key-via-cryptacquirecontext.yml) | 6 |
| [data-manipulation/encryption/des/encrypt-data-using-des-via-winapi.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/des/encrypt-data-using-des-via-winapi.yml) | 1 |
| [data-manipulation/encryption/des/encrypt-data-using-des.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/des/encrypt-data-using-des.yml) | 7 |
| [data-manipulation/encryption/encrypt-or-decrypt-via-wincrypt.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/encrypt-or-decrypt-via-wincrypt.yml) | 6 |
| [data-manipulation/encryption/rc4/encrypt-data-using-rc4-via-winapi.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/rc4/encrypt-data-using-rc4-via-winapi.yml) | 1 |
| [data-manipulation/encryption/tea/encrypt-data-using-tea.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/tea/encrypt-data-using-tea.yml) | 7 |
| [data-manipulation/encryption/xtea/encrypt-data-using-xtea.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/encryption/xtea/encrypt-data-using-xtea.yml) | 3 |
| [data-manipulation/hashing/sha256/hash-data-using-sha256.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/data-manipulation/hashing/sha256/hash-data-using-sha256.yml) | 3 |
| [host-interaction/environment-variable/query-environment-variable.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/host-interaction/environment-variable/query-environment-variable.yml) | 87 |
| [host-interaction/file-system/files/list/enumerate-files-on-windows.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/host-interaction/file-system/files/list/enumerate-files-on-windows.yml) | 87 |
| [host-interaction/file-system/meta/get-file-size.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/host-interaction/file-system/meta/get-file-size.yml) | 87 |
| [host-interaction/file-system/write/write-file-on-windows.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/host-interaction/file-system/write/write-file-on-windows.yml) | 87 |
| [host-interaction/process/get-process-heap-flags.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/host-interaction/process/get-process-heap-flags.yml) | 1 |
| [host-interaction/process/get-process-heap-force-flags.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/host-interaction/process/get-process-heap-force-flags.yml) | 1 |
| [host-interaction/process/terminate/terminate-process.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/host-interaction/process/terminate/terminate-process.yml) | 87 |
| [internal/limitation/static/internal-packer-file-limitation.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/internal/limitation/static/internal-packer-file-limitation.yml) | 33 |
| [lib/allocate-or-change-rw-memory.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/lib/allocate-or-change-rw-memory.yml) | 87 |
| [lib/change-memory-protection.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/lib/change-memory-protection.yml) | 87 |
| [lib/contain-loop.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/lib/contain-loop.yml) | 120 |
| [lib/create-or-open-file.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/lib/create-or-open-file.yml) | 87 |
| [lib/peb-access.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/lib/peb-access.yml) | 87 |
| [linking/runtime-linking/access-peb-ldr_data.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/linking/runtime-linking/access-peb-ldr_data.yml) | 35 |
| [linking/runtime-linking/get-kernel32-base-address.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/linking/runtime-linking/get-kernel32-base-address.yml) | 1 |
| [linking/runtime-linking/link-function-at-runtime-on-windows.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/linking/runtime-linking/link-function-at-runtime-on-windows.yml) | 87 |
| [linking/static/cryptopp/linked-against-crypto.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/linking/static/cryptopp/linked-against-crypto.yml) | 35 |
| [load-code/pe/enumerate-pe-sections.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/load-code/pe/enumerate-pe-sections.yml) | 87 |
| [load-code/pe/parse-pe-header.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/load-code/pe/parse-pe-header.yml) | 87 |
| [load-code/pe/resolve-function-by-parsing-pe-exports.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/load-code/pe/resolve-function-by-parsing-pe-exports.yml) | 20 |
| [nursery/encrypt-data-using-aes.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/nursery/encrypt-data-using-aes.yml) | 11 |
| [nursery/encrypt-data-using-salsa20-or-chacha.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/nursery/encrypt-data-using-salsa20-or-chacha.yml) | 16 |
| [nursery/encrypt-or-decrypt-data-via-bcrypt.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/nursery/encrypt-or-decrypt-data-via-bcrypt.yml) | 7 |
| [nursery/hash-data-via-bcrypt.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/nursery/hash-data-via-bcrypt.yml) | 1 |
| [nursery/reference-aes-constants.yml](https://github.com/mandiant/capa-rules/blob/2af9fbfc1c9b4634dbeb76b5d34fca9389fa7f80/nursery/reference-aes-constants.yml) | 11 |
