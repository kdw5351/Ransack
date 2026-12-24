# Sample Report — `trace_BlackSuit_2_64bit_live`

> **Partial input** `proc_3660` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `blacksuit` |
| session | `trace_BlackSuit_2_64bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (2/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 238 |

### Cryptographic findings

**Identified algorithms**  AES

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 3089 | — |
| ModExp | arithmetic | candidate | Loop rule bignum_modexp | 2426 | — |
| Montgomery | arithmetic | candidate | Loop rule bignum_montgomery | 11, 181, 1295, 1301, 2623 | — |
| TEA | cipher | candidate | Loop rule tea_round | 2764–2765 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 321 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 22, 41, 54, 56, 79, 121–122, +89 more | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **Matched cases** `RC-05`, `RC-06`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 1 |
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
| API attempts | 1 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 1 |
| Confirmed status / unknown status | 1 / 0 |
| Direct bytes with known length | 16 |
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
| reads | 15 |
| renames | 10 |
| deletes | 0 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 601 | 13062 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 449 | 2537 | Filesystem read/write pair (encrypted file output) |
| `crypto` | 85 | 646 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `encoding` | 70 | 418 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `memory_copy` | 64 | 386 | Memory copy / move primitives (memcpy, RtlMoveMemory) |
| `control_flow` | 58 | 606 | Control flow dispatch (indirect call, virtual table, jump table) |
| `memory_pack` | 15 | 90 | Memory pack/unpack & bit-shuffle (packer stub, struct serialisation) |
| `anti_forensic` | 2 | 9 | Anti-forensic loops (secure-wipe, shadow-copy deletion, log clearing) |
| `memory_scan` | 2 | 10 | Memory-scanning loops (search a region for a pattern or marker) |
| `degenerate` | 1 | 11 | Single-instruction or empty body (NOP probe) |

## 6. Top 10 scored loops

3292/3292 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.tea_round` | 4 | `0x19f9860` | `175fb1dceae4` | `blacksuit_2.exe` |
| 2 | 5 | `crypto.tea_round` | 4 | `0x19f9800` | `175fb1dceae4` | `blacksuit_2.exe` |
| 3 | 4 | `crypto.bignum_montgomery` | 5 | `0x189fc70` | `b1e669ad18bc` | `blacksuit_2.exe` |
| 4 | 4 | `crypto.bignum_montgomery` | 4 | `0xc6cae0` | `3bb3cc7896cc` | `blacksuit_2.exe` |
| 5 | 4 | `crypto.bignum_montgomery` | 4 | `0xbd5a80` | `489cce842f90` | `blacksuit_2.exe` |
| 6 | 4 | `crypto.bignum_montgomery` | 5 | `0xc6c760` | `8008e1bfd1f7` | `blacksuit_2.exe` |
| 7 | 4 | `crypto.bignum_montgomery` | 4 | `0x189fc70` | `b1e669ad18bc` | `blacksuit_2.exe` |
| 8 | 4 | `crypto.aes_ttable` | 5 | `0x1854d38` | `c635c2248035` | `blacksuit_2.exe` |
| 9 | 4 | `crypto.xor_rotate` | 5 | `0xbe5cc3` | `430c592ac004` | `blacksuit_2.exe` |
| 10 | 3 | `crypto.xor_stream` | 5 | `0x15c1d90` | `0015b9010414` | `blacksuit_2.exe` |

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
