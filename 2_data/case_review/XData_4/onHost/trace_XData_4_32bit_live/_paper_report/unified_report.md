# Sample Report — `trace_XData_4_32bit_live`

> **Partial input** `proc_3272` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `xdata` |
| session | `trace_XData_4_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 2 |
| runtime_sec | 400 |

### Cryptographic findings

**Identified algorithms**  AES, MD5

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 64 | — |
| Hash operation | operation | supported | Hash API observed, digest family not specified | — | — |
| MD5 | hash | supported | CNG provider and completed hash: MD5 | — | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 1, 12–13, 44, 63 | — |

| ID | Origin | Bytes | Relation |
|---|---|---:|---|
| K01 | CryptGenRandom | 64 | digest, derivation or random output without a cipher binding |

**Unassigned key IDs**  K01

Key IDs refer to observations in this trace. A link alone does not establish which files a key encrypted.

## 2. Recovery evidence

- **Matched cases** `RC-05`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 24881 |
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
| API attempts | 24881 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 24881 |
| Confirmed status / unknown status | 24881 / 0 |
| Direct bytes with known length | 1179128 |
| Missing lengths / delegated calls | 0 / 8292 |
| Source pairs with key generation or derivation | 0 |

Direct bytes exclude delegated calls. RC-05 records output for review. It does not establish seed predictability, key use or file recovery.

No link to key generation was observed.

Encryption API attempts across API layers **0**. One operation can trigger multiple calls. An attempt does not establish success.

| metric | count | source |
|---|---:|---|
| Encryption API attempts | 0 | Observed calls across layers |
| Asym blobs captured | 0 | MS Learn BCryptExportKey; PKCS#1 |
| Distinct buffers in the symmetric inventory | 0 | RFC 5246 / FIPS-197 |
| Maximum key graph depth | 2 | All edge types |
| Symmetric sinks without observed RNG ancestry | no eligible tags | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 2643 |
| reads | 2244 |
| renames | 1716 |
| deletes | 4 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 39 | 406 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 12 | 65 | Filesystem read/write pair (encrypted file output) |
| `crypto` | 6 | 29 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `control_flow` | 5 | 39 | Control flow dispatch (indirect call, virtual table, jump table) |

## 6. Top 10 scored loops

92/92 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.aes_ttable` | 5 | `0x404900` | `11406811770b` | `xdata_4.exe` |
| 2 | 3 | `crypto.xor_stream` | 5 | `0x408bde` | `a229caa65f0c` | `xdata_4.exe` |
| 3 | 3 | `crypto.xor_stream` | 5 | `0x40cce0` | `dd427b9ca9bb` | `xdata_4.exe` |
| 4 | 3 | `crypto.xor_stream` | 5 | `0x408046` | `62b389425569` | `xdata_4.exe` |
| 5 | 3 | `crypto.xor_stream` | 4 | `0x406cc3` | `aa7b41ceeee8` | `xdata_4.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0x404622` | `a925d440483f` | `xdata_4.exe` |
| 7 | 2 | `counter.cmp_jb_walk` | 4 | `0x405903` | `fd8ea1556e63` | `xdata_4.exe` |
| 8 | 2 | `fs.read_write_pair` | 5 | `0x407566` | `5b2c2c0021e4` | `xdata_4.exe` |
| 9 | 2 | `counter.cmp_jb_walk` | 4 | `0x407f10` | `d2ac8d7e2904` | `xdata_4.exe` |
| 10 | 2 | `counter.cmp_jb_walk` | 5 | `0x4060c0` | `09d57cf43f82` | `xdata_4.exe` |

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
