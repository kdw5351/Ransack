# Sample Report — `trace_TeslaCrypt_12_32bit_live`

> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `teslacrypt` |
| session | `trace_TeslaCrypt_12_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (2/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 22.2 |

### Cryptographic findings

**Identified algorithms**  AES, ChaCha

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Repeated main-image block (crypto.aes_ttable): Four word tables with byte-lane extraction and XOR mixing | — | — |
| ChaCha | cipher | supported | Connected packed 32-bit quarter-round in all SIMD lanes on cycle<br/>Connected quarter-round arithmetic on cycle<br/>Repeated main-image block (crypto.chacha_simd): Connected packed 32-bit quarter-round in all SIMD lanes in repeated block<br/>Repeated main-image block (crypto.chacha_quarter): Connected quarter-round arithmetic in repeated block<br/>Round count unverified.<br/>Designation — ChaCha20 (candidate, constant)<br/>Candidate only — Loop rule chacha_quarter<br/>Candidate only — Constant: chacha20_constant_le_split | 92–96, 100–102, 105, 109–110 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 22, 56, 64–65, 81, 84, 113, +10 more | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **Matched cases** `RC-05`, `RC-06`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 1 |
| Cipher operation evidence | AES, ChaCha |
| Key material or setup only | — |
| Buffer material observed | no |
| Symmetric key candidate | no |
| Candidate linked to cipher use by tag | no |
| Target key match | unassessed |

A complete candidate may serve an auxiliary operation. A target match requires an independent reference key for the evaluated path.

## 3. Cryptographic Behavior (API trace)

| RNG observation | Count |
|---|---:|
| API attempts | 1 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 1 |
| Confirmed status / unknown status | 1 / 0 |
| Direct bytes with known length | 20 |
| Missing lengths / delegated calls | 0 / 0 |
| Source pairs with key generation or derivation | 0 |

Direct bytes exclude delegated calls. RC-05 records output for review. It does not establish seed predictability, key use or file recovery.

No link to key generation was observed.

Encryption API attempts across API layers **0**. One operation can trigger multiple calls. An attempt does not establish success.

| metric | count | source |
|---|---:|---|
| Encryption API attempts | 0 | Observed calls across layers |
| Asym blobs captured | 0 | MS Learn BCryptExportKey; PKCS#1 |
| Distinct buffers in the symmetric inventory | 0 | RFC 5246 / FIPS-197 |
| Maximum key graph depth | 0 | All edge types |
| Symmetric sinks without observed RNG ancestry | no eligible tags | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 21 |
| reads | 0 |
| renames | 0 |
| deletes | 3 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 67 | 1609828 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `crypto` | 25 | 680062 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `file_io` | 20 | 30280 | Filesystem read/write pair (encrypted file output) |
| `control_flow` | 6 | 78137 | Control flow dispatch (indirect call, virtual table, jump table) |
| `memory_copy` | 4 | 5995 | Memory copy / move primitives (memcpy, RtlMoveMemory) |
| `memory_scan` | 1 | 316 | Memory-scanning loops (search a region for a pattern or marker) |

## 6. Top 10 scored loops

0/161 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.chacha_quarter` | 21696 | `0x3d702a` | `642ba6ff9c11` | `teslacrypt_12.exe` |
| 2 | 5 | `crypto.chacha_quarter` | 5150 | `0x3d6f08` | `f7f7615f0b0e` | `teslacrypt_12.exe` |
| 3 | 5 | `crypto.chacha_quarter` | 24 | `0x3d752e` | `642ba6ff9c11` | `teslacrypt_12.exe` |
| 4 | 5 | `crypto.chacha_quarter` | 6 | `0x3d6f4b` | `5eaa78326fa8` | `teslacrypt_12.exe` |
| 5 | 5 | `crypto.chacha_quarter` | 21696 | `0x424448` | `4584cb537c5f` | `teslacrypt_12.exe` |
| 6 | 5 | `crypto.chacha_quarter` | 5150 | `0x4243c8` | `e37989b90436` | `teslacrypt_12.exe` |
| 7 | 5 | `crypto.chacha_quarter` | 24 | `0x424e38` | `3d033a810e8e` | `teslacrypt_12.exe` |
| 8 | 4 | `crypto.chacha_simd` | 7272 | `0x3d6b03` | `705a1988f085` | `teslacrypt_12.exe` |
| 9 | 4 | `crypto.chacha_simd` | 3606 | `0x3d6080` | `95d8d9021466` | `teslacrypt_12.exe` |
| 10 | 4 | `crypto.chacha_simd` | 704 | `0x3d5f11` | `7ff1d43e8274` | `teslacrypt_12.exe` |

## 7. References — Per-Claim Citation Map

All technical claims in this dossier are grounded in international standards, peer-reviewed papers, official vendor documentation, or published decryptor/analysis from recognised vendors.

- **Luk C-K. et al., Pin: Building Customized Program Analysis Tools with Dynamic Instrumentation** (2005) — ACM PLDI 2005 — <https://doi.org/10.1145/1065010.1065034>
- **NIST FIPS 197** — Advanced Encryption Standard (AES).
- **RFC 7539** — ChaCha20 and Poly1305 for IETF Protocols.
- **FIPS 180-4** — Secure Hash Standard (SHS).
- **Kolodenker E. et al., PayBreak: Defense Against Cryptographic Ransomware** (AsiaCCS 2017).
- **Continella A. et al., ShieldFS: A Self-healing, Ransomware-aware Filesystem** (ACSAC 2016).
- **Halderman et al., Lest We Remember: Cold-Boot Attacks on Encryption Keys** (USENIX Sec 2008).

---
_Generated by the Ransack report generator from pipeline outputs. See also `flow_report.md` and `report.md`._
