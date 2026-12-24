# Sample Report — `trace_Xorist_21_64bit_live`

> **Partial input** `proc_1116` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `xorist` |
| session | `trace_Xorist_21_64bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 150 |

### Cryptographic findings

**Identified algorithms**  TEA

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| TEA | cipher | inferred | Family-specific round dependencies on cycle | 8 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 1–3 | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **Matched cases** `RC-06`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 0 |
| Cipher operation evidence | TEA |
| Key material or setup only | — |
| Buffer material observed | no |
| Symmetric key candidate | no |
| Candidate linked to cipher use by tag | no |
| Target key match | unassessed |

A complete candidate may serve an auxiliary operation. A target match requires an independent reference key for the evaluated path.

## 3. Cryptographic Behavior (API trace)

| RNG observation | Count |
|---|---:|
| API attempts | 0 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 0 |
| Confirmed status / unknown status | 0 / 0 |
| Direct bytes with known length | 0 |
| Missing lengths / delegated calls | 0 / 0 |
| Source pairs with key generation or derivation | 0 |

Direct bytes exclude delegated calls. RC-05 records output for review. It does not establish seed predictability, key use or file recovery.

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
| writes | 22059 |
| reads | 7353 |
| renames | 2451 |
| deletes | 0 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `crypto` | 4 | 20 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `fallback` | 3 | 45 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `anti_forensic` | 1 | 5 | Anti-forensic loops (secure-wipe, shadow-copy deletion, log clearing) |
| `file_io` | 1 | 4 | Filesystem read/write pair (encrypted file output) |

## 6. Top 10 scored loops

9/9 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.tea_round` | 5 | `0x4019c8` | `285591fa38be` | `xorist_21.exe` |
| 2 | 3 | `crypto.xor_stream` | 5 | `0x401b36` | `5f490295d230` | `xorist_21.exe` |
| 3 | 3 | `crypto.xor_stream` | 5 | `0x401b57` | `b9014a8cf64e` | `xorist_21.exe` |
| 4 | 3 | `crypto.xor_stream` | 5 | `0x401b7a` | `d652f4fabfc1` | `xorist_21.exe` |
| 5 | 2 | `shred.random_overwrite` | 5 | `0x401c81` | `2cbf90a9cf75` | `xorist_21.exe` |
| 6 | 2 | `fs.read_write_pair` | 4 | `0x4016ab` | `c397691cc51b` | `xorist_21.exe` |
| 7 | 1 | `unknown.utility` | 5 | `0x401baf` | `861f0c4ba694` | `xorist_21.exe` |
| 8 | 1 | `unknown.utility` | 35 | `0x40176f` | `df0b7803a4db` | `xorist_21.exe` |
| 9 | 1 | `unknown.utility` | 5 | `0x401955` | `44b49d638193` | `xorist_21.exe` |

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
