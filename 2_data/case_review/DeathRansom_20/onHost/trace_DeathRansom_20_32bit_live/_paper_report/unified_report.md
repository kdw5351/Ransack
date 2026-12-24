# Sample Report — `trace_DeathRansom_20_32bit_live`

> **Partial input** `proc_796` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `deathransom` |
| session | `trace_DeathRansom_20_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 3 |
| runtime_sec | 411 |

### Cryptographic findings

**Identified algorithms**  AES, SHA-2

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 38 | — |
| Montgomery | arithmetic | candidate | Loop rule bignum_montgomery | 67 | — |
| SHA-2 | hash | supported | CNG provider and completed hash: SHA-256<br/>Designation — SHA-256 (supported, completed digest) | — | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 28, 57 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 23, 27, 31, 37, 39, 43, +5 more | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **Matched cases** `RC-05`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 48176 |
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
| API attempts | 48176 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 48176 |
| Confirmed status / unknown status | 48176 / 0 |
| Direct bytes with known length | 3203704 |
| Missing lengths / delegated calls | 0 / 12044 |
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
| writes | 78533 |
| reads | 100606 |
| renames | 11822 |
| deletes | 34 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 60 | 369 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `crypto` | 13 | 74 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `file_io` | 11 | 56 | Filesystem read/write pair (encrypted file output) |
| `control_flow` | 7 | 34 | Control flow dispatch (indirect call, virtual table, jump table) |
| `encoding` | 7 | 34 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `memory_copy` | 1 | 55 | Memory copy / move primitives (memcpy, RtlMoveMemory) |
| `memory_scan` | 1 | 5 | Memory-scanning loops (search a region for a pattern or marker) |

## 6. Top 10 scored loops

121/121 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.xor_rotate` | 5 | `0x5792c5` | `a4974ab2ba08` | `deathransom_20.exe` |
| 2 | 4 | `crypto.aes_ttable` | 5 | `0x57a430` | `5a2207490b99` | `deathransom_20.exe` |
| 3 | 4 | `crypto.xor_rotate` | 5 | `0x575ff3` | `feaa03ef99a3` | `deathransom_20.exe` |
| 4 | 4 | `crypto.bignum_montgomery` | 5 | `0x576c75` | `e48ed8dd370b` | `deathransom_20.exe` |
| 5 | 3 | `crypto.xor_stream` | 5 | `0x580f5c` | `d85274ede173` | `deathransom_20.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0x579250` | `3d08c3760dd6` | `deathransom_20.exe` |
| 7 | 3 | `crypto.xor_stream` | 5 | `0x57ac91` | `6fdb9ca60709` | `deathransom_20.exe` |
| 8 | 3 | `crypto.xor_stream` | 5 | `0x578d10` | `c0d468045f14` | `deathransom_20.exe` |
| 9 | 3 | `crypto.xor_stream` | 5 | `0x578d08` | `14be476d2f98` | `deathransom_20.exe` |
| 10 | 3 | `crypto.xor_stream` | 5 | `0x57179e` | `378629c9982f` | `deathransom_20.exe` |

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
