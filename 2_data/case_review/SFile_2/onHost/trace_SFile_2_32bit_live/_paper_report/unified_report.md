# Sample Report — `trace_SFile_2_32bit_live`

> **Partial input** `proc_6392` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `sfile` |
| session | `trace_SFile_2_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 1 |
| runtime_sec | 340 |

### Cryptographic findings

**Identified algorithms**  AES

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 18 | — |
| Montgomery | arithmetic | candidate | Loop rule bignum_montgomery | 49–50 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 14 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 3, 5, 7, 13, 17, 19–20, +3 more | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **Matched cases** `RC-05`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 21 |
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
| API attempts | 21 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 21 |
| Confirmed status / unknown status | 21 / 0 |
| Direct bytes with known length | 1788 |
| Missing lengths / delegated calls | 0 / 6 |
| Source pairs with key generation or derivation | 0 |

Direct bytes exclude delegated calls. RC-05 records output for review. It does not establish seed predictability, key use or file recovery.

No link to key generation was observed.

Encryption API attempts across API layers **0**. One operation can trigger multiple calls. An attempt does not establish success.

| metric | count | source |
|---|---:|---|
| Encryption API attempts | 0 | Observed calls across layers |
| Asym blobs captured | 0 | MS Learn BCryptExportKey; PKCS#1 |
| Distinct buffers in the symmetric inventory | 0 | RFC 5246 / FIPS-197 |
| Maximum key graph depth | 1 | All edge types |
| Symmetric sinks without observed RNG ancestry | no eligible tags | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 825624 |
| reads | 0 |
| renames | 0 |
| deletes | 17702 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 36 | 303 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 14 | 72 | Filesystem read/write pair (encrypted file output) |
| `crypto` | 13 | 67 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `encoding` | 5 | 24 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `control_flow` | 1 | 4 | Control flow dispatch (indirect call, virtual table, jump table) |

## 6. Top 10 scored loops

98/98 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.xor_rotate` | 5 | `0xfb1fd5` | `e13dfd83e3e0` | `sfile_2.exe` |
| 2 | 4 | `crypto.aes_ttable` | 5 | `0xfb3513` | `61e63552054e` | `sfile_2.exe` |
| 3 | 4 | `crypto.bignum_montgomery` | 4 | `0xfbf5a0` | `7e43e907b63e` | `sfile_2.exe` |
| 4 | 4 | `crypto.bignum_montgomery` | 5 | `0xfbf3b5` | `7e43e907b63e` | `sfile_2.exe` |
| 5 | 3 | `crypto.xor_stream` | 5 | `0xfb1f60` | `dece0d3be658` | `sfile_2.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0xfb61e2` | `2454a2949372` | `sfile_2.exe` |
| 7 | 3 | `crypto.xor_stream` | 5 | `0xfb61e0` | `b016c31f7a70` | `sfile_2.exe` |
| 8 | 3 | `crypto.xor_stream` | 4 | `0xfb61c0` | `4dda932b2bd0` | `sfile_2.exe` |
| 9 | 3 | `crypto.xor_stream` | 5 | `0xfce146` | `e5ba68415b00` | `sfile_2.exe` |
| 10 | 3 | `crypto.xor_stream` | 5 | `0xfb4c10` | `1c684abe0c96` | `sfile_2.exe` |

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
