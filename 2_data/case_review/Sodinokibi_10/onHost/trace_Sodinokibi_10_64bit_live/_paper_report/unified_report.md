# Sample Report — `trace_Sodinokibi_10_64bit_live`

> **Partial input** `proc_5664` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `sodinokibi` |
| session | `trace_Sodinokibi_10_64bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **NO_RC_MATCH** (0/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 335 |

### Cryptographic findings

**Identified algorithms**  AES, Salsa20, TEA

**Implementation only, execution unverified**  TEA

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 38 | — |
| CRC32 | operation | candidate | Loop rule crc32_table | 12 | — |
| Salsa20 | cipher | supported | Connected quarter-round arithmetic on cycle<br/>Round count unverified. | 83 | — |
| TEA | cipher | inferred | 16-bit TEA-like forward core. Two linked updates, common sum, 16-bit reciprocal state updates, no separate key terms proven. Location: executable.target.<br/>Structure only. Operation unverified.<br/>Designation — 16-bit TEA-like (inferred, round core) | 31 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 56 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 3, 31, 33, 35–37, 40, 43, +3 more | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **RC checklist** No predicate matched the available evidence.
- **Cipher loop label observed** yes
- **RC and write API observed in one process** no
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 0 |
| Cipher operation evidence | AES, Salsa20 |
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
| writes | 29667 |
| reads | 27201 |
| renames | 4787 |
| deletes | 0 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 53 | 757 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `crypto` | 15 | 71 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `file_io` | 15 | 66 | Filesystem read/write pair (encrypted file output) |
| `control_flow` | 7 | 32 | Control flow dispatch (indirect call, virtual table, jump table) |
| `encoding` | 1 | 5 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `memory_pack` | 1 | 5 | Memory pack/unpack & bit-shuffle (packer stub, struct serialisation) |

## 6. Top 10 scored loops

102/102 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.crc32_table` | 5 | `0x572c0b` | `6d85803e29e9` | `sodinokibi_10.exe` |
| 2 | 4 | `crypto.aes_ttable` | 5 | `0x574904` | `b256bb55d6f1` | `sodinokibi_10.exe` |
| 3 | 4 | `crypto.xor_rotate` | 4 | `0x574e16` | `88a543f3b423` | `sodinokibi_10.exe` |
| 4 | 4 | `crypto.salsa20_quarter` | 5 | `0x574598` | `2e26385ec62f` | `sodinokibi_10.exe` |
| 5 | 3 | `crypto.xor_stream` | 5 | `0x572b0b` | `10e151120263` | `sodinokibi_10.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0x571ca2` | `723cd7bff44d` | `sodinokibi_10.exe` |
| 7 | 3 | `crypto.xor_stream` | 4 | `0x571ddf` | `9a519bb3fc64` | `sodinokibi_10.exe` |
| 8 | 3 | `crypto.xor_stream` | 5 | `0x571d0b` | `0d2145d97504` | `sodinokibi_10.exe` |
| 9 | 3 | `crypto.xor_stream` | 5 | `0x575030` | `9fed85efecca` | `sodinokibi_10.exe` |
| 10 | 3 | `crypto.xor_stream` | 5 | `0x572d9e` | `bacc70f83837` | `sodinokibi_10.exe` |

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
