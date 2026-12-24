# Sample Report — `trace_LockCrypt_1_32bit_live`

> **Partial input** `proc_6692` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `lockcrypt` |
| session | `trace_LockCrypt_1_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 3 |
| runtime_sec | 400 |

### Cryptographic findings

**Identified algorithms**  AES, SHA-2

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 55 | — |
| Montgomery | arithmetic | candidate | Loop rule bignum_montgomery | 90 | — |
| SHA-2 | hash | supported | CNG provider and completed hash: SHA-256<br/>Designation — SHA-256 (supported, completed digest) | — | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 15, 45, 74 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 40, 44, 48, 54, 56, 60, +5 more | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **Matched cases** `RC-05`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 77867 |
| Cipher operation evidence | AES |
| Key material or setup only | — |
| Buffer material observed | no |
| Symmetric key candidate | no |
| Candidate linked to cipher use by tag | no |
| Target key match | unassessed |

A complete candidate may serve an auxiliary operation. A target match requires an independent reference key for the evaluated path.

## 3. Cryptographic Behavior (API trace)

| RNG observation | Count |
|---|---:|
| API attempts | 77867 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 77867 |
| Confirmed status / unknown status | 77867 / 0 |
| Direct bytes with known length | 5178222 |
| Missing lengths / delegated calls | 0 / 19466 |
| Source pairs with key generation or derivation | 0 |

Direct bytes exclude delegated calls. RC-05 records output for review. It does not establish seed predictability, key use or file recovery.

No link to key generation was observed.

Encryption API attempts across API layers **0**. One operation can trigger multiple calls. An attempt does not establish success.

| metric | count | source |
|---|---:|---|
| Encryption API attempts | 0 | Observed calls across layers |
| Asym blobs captured | 0 | MS Learn BCryptExportKey; PKCS#1 |
| Distinct buffers in the symmetric inventory | 0 | RFC 5246 / FIPS-197 |
| Maximum key graph depth | 3 | All edge types |
| Symmetric sinks without observed RNG ancestry | no eligible tags | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 127106 |
| reads | 164560 |
| renames | 19492 |
| deletes | 34 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 72 | 439 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `crypto` | 14 | 79 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `file_io` | 12 | 62 | Filesystem read/write pair (encrypted file output) |
| `control_flow` | 8 | 43 | Control flow dispatch (indirect call, virtual table, jump table) |
| `encoding` | 7 | 34 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `memory_copy` | 1 | 5 | Memory copy / move primitives (memcpy, RtlMoveMemory) |
| `memory_scan` | 1 | 5 | Memory-scanning loops (search a region for a pattern or marker) |

## 6. Top 10 scored loops

139/139 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.xor_rotate` | 5 | `0x42aba5` | `e5561be9c22c` | `lockcrypt_1.exe` |
| 2 | 4 | `crypto.xor_rotate` | 5 | `0x4092c5` | `6c0af9654a87` | `lockcrypt_1.exe` |
| 3 | 4 | `crypto.aes_ttable` | 5 | `0x40a430` | `81144cc87238` | `lockcrypt_1.exe` |
| 4 | 4 | `crypto.xor_rotate` | 5 | `0x405ff3` | `74601ef2b5b6` | `lockcrypt_1.exe` |
| 5 | 4 | `crypto.bignum_montgomery` | 5 | `0x406c75` | `02ee6286dd85` | `lockcrypt_1.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0x40238e` | `cd51709955af` | `lockcrypt_1.exe` |
| 7 | 3 | `crypto.xor_stream` | 5 | `0x410f5c` | `4d22848b8ff2` | `lockcrypt_1.exe` |
| 8 | 3 | `crypto.xor_stream` | 5 | `0x409250` | `776989b3745e` | `lockcrypt_1.exe` |
| 9 | 3 | `crypto.xor_stream` | 5 | `0x40ac91` | `c3bd4d8967b1` | `lockcrypt_1.exe` |
| 10 | 3 | `crypto.xor_stream` | 5 | `0x408d10` | `8ac52b2ce556` | `lockcrypt_1.exe` |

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
