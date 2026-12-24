# Ground-truth benchmark

Tables 4 and 6 use [128 execution paths](manifest/paths-128-structural.csv) across 120 32-bit Windows binaries. Table 5 uses a [separate sample set](../case_review/README.md).

| Condition | Modification | Binaries | Cipher paths | Controls | Total paths |
|---|---|---:|---:|---:|---:|
| [plain](binaries/plain/) | Original build | 33 | 29 | 8 | 37 |
| [upx](binaries/upx/) | UPX packing | 33 | 29 | 8 | 37 |
| [structural](binaries/structural/) | Modified control flow in the cipher implementation | 15 | 15 | 0 | 15 |
| [noinline](binaries/noinline/) | Inlining disabled with MSVC `/Ob0` | 15 | 15 | 0 | 15 |
| [round](binaries/round/) | Round code moved to a helper function | 5 | 5 | 0 | 5 |
| [parts](binaries/parts/) | Round code split across helper functions | 5 | 5 | 0 | 5 |
| [variant](binaries/variant/) | Repeated known-answer tests | 14 | 14 | 0 | 14 |
| **Total** | | **120** | **112** | **16** | **128** |

Four original programs support both a cipher path and a control path. The original and UPX builds each include three SHA-256 controls, two checksum controls, and three paths that bypass encryption.

The [base design](manifest/paths-37.csv) marks three native implementations each of AES, ChaCha20, Salsa20, TEA, and DES with `native_comparison=1`. Each family uses different implementations for the two function splits. Compare each split with its own original. The two groups alone cannot isolate the effect of split depth.

## Cipher variants

Ten programs vary the round count for ChaCha, Salsa20, XTEA, or TEA. Their names specify the count, as in [CryptoPP_ChaCha_8Rounds](src/CryptoPP_ChaCha_8Rounds/CryptoPP_ChaCha_8Rounds.cpp). Four more use public test vectors for XXTEA, XChaCha20, XSalsa20, and DESX. These 14 programs run without additional build modifications.

The [test harness](src/kat_workload.h) repeats a complete embedded vector until the process has handled at least 4 KiB. It resets stream ciphers before each repetition and stops at the first mismatch. The manifest records lengths and expected hashes for one vector. The [workload file](manifest/variant-workload.csv) gives the total per run.

| Family | Vector bytes | Repetitions | Total bytes |
|---|---:|---:|---:|
| ChaCha, Salsa20 | 64 | 64 | 4,096 |
| XTEA, TEA, DESX | 8 | 512 | 4,096 |
| XXTEA | 28 | 147 | 4,116 |
| XChaCha20 | 304 | 14 | 4,256 |
| XSalsa20 | 238 | 18 | 4,284 |

On success, the program writes `KAT1` followed by three little-endian 32-bit integers giving the vector length, repetition count, and total bytes.

## Manifests and sources

- [Execution paths](manifest/paths-128-structural.csv) link each `run_id` to its [trace](../ransack_ground_truth/manifest.csv). Use `plan_id` to pair builds and `case_id` to group modes of the same program.
- `image` and `pe_sha256` identify the binary. `source_path` and `source_sha256` identify its entry file or the replacement implementation for a modified build. Paths are relative to this directory.
- [Reference checks](manifest/checks.csv) distinguish 37 primary outputs (`target`) from five auxiliary outputs (`aux`). Controls have an empty `expected` field. The `operation` field records what they do.
- [Build records](manifest/builds.csv) specify MSVC 19.44.35230.0, toolset 14.44.35207, and Windows SDK 10.0.26100.0. [SHA256SUMS](manifest/SHA256SUMS) covers the [binaries](binaries/), [program sources](src/), dependencies, and manifests.

Third-party sources and notices accompany [Crypto++](deps/CryptoPP/), [Mbed TLS](deps/mbed/vendor/README.md), [Nettle](deps/nettle/vendor/UPSTREAM.md), [FFmpeg and PyCryptodome](deps/misc/vendor/README.md).
