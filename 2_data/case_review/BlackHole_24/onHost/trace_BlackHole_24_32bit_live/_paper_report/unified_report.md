# Sample Report — `trace_BlackHole_24_32bit_live`

> **Partial input** `proc_744` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `blackhole` |
| session | `trace_BlackHole_24_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 2 |
| runtime_sec | 386 |

### Cryptographic findings

**Identified algorithms**  AES, MD5, TEA

**Implementation only, execution unverified**  TEA

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 370, 387, 485 | — |
| Hash operation | operation | supported | Hash API observed, digest family not specified | — | — |
| MD5 | hash | supported | CNG provider and completed hash: MD5 | — | — |
| RSA | cipher | candidate | Constant: openssl_rsa_no_padding<br/>Constant: openssl_rsa_pkcs1_pss_padding | 417 | — |
| TEA | cipher | inferred | TEA-like (reordered) forward core. Two linked updates, common sum, altered addition and XOR order with four distinct operands. Location: library.unknown.<br/>XETA-like forward core. Two linked updates, common sum, state and sum XOR before indexed addition. Location: library.unknown.<br/>TEA-like (reordered) reverse core. Two linked updates, common sum, altered addition and XOR order with four distinct operands. Location: library.unknown.<br/>XETA-like reverse core. Two linked updates, common sum, state and sum XOR before indexed addition. Location: library.unknown.<br/>Structure only. Operation unverified.<br/>Designation — TEA-like (reordered) (inferred, round core)<br/>Designation — XETA-like (inferred, round core) | 182, 252, 376, 478 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 2, 382, 458 | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **Matched cases** `RC-05`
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
| Direct bytes with known length | 10 |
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
| Maximum key graph depth | 2 | All edge types |
| Symmetric sinks without observed RNG ancestry | no eligible tags | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 21 |
| reads | 20 |
| renames | 0 |
| deletes | 0 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 276 | 2013 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 74 | 736 | Filesystem read/write pair (encrypted file output) |
| `control_flow` | 25 | 769 | Control flow dispatch (indirect call, virtual table, jump table) |
| `encoding` | 22 | 185 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `crypto` | 4 | 30 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `anti_analysis` | 1 | 8 | Anti-debug / anti-VM loops (sleep, timing checks, IsDebuggerPresent) |

## 6. Top 10 scored loops

488/488 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.aes_ttable` | 5 | `0x711a54e6` | `d88be4c4a677` | `v220110518.epe` |
| 2 | 4 | `crypto.aes_ttable` | 5 | `0x7119f1d2` | `d88be4c4a677` | `v220110518.epe` |
| 3 | 4 | `crypto.aes_ttable` | 5 | `0x711a57a3` | `d88be4c4a677` | `v220110518.epe` |
| 4 | 3 | `crypto.xor_stream` | 5 | `0x6472b5` | `61e9f01191eb` | `blackhole_24.exe` |
| 5 | 3 | `crypto.xor_stream` | 5 | `0x470e01` | `c8a4a7547be9` | `blackhole_24.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0x40cf72` | `404e6b53bd54` | `blackhole_24.exe` |
| 7 | 2 | `fs.read_write_pair` | 5 | `0x711ac3bf` | `6e7c687dc2d0` | `v220110518.epe` |
| 8 | 2 | `control.indirect_call` | 4 | `0x7113f5c4` | `d3c6d016418e` | `v220110518.epe` |
| 9 | 2 | `fs.read_write_pair` | 5 | `0x7113a345` | `08cb813122b5` | `v220110518.epe` |
| 10 | 2 | `fs.read_write_pair` | 4 | `0x7113fb5c` | `8392020f5126` | `v220110518.epe` |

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
