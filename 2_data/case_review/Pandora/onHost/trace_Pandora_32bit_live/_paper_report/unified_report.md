# Sample Report — `trace_Pandora_32bit_live`

> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `pandora` |
| session | `trace_Pandora_32bit_live` |
| execution_quality | **encrypt_api_observed** |
| recovery tier | **RC_MATCHED** (4/7 RC cases matched) |
| Encryption API attempts | 3 |
| File validation | unassessed |
| Maximum key graph depth | 3 |
| runtime_sec | 29.92 |

### Cryptographic findings

**Identified algorithms**  3DES, MD5, RC4

**Implementation only, execution unverified**  RC4

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| 3DES | cipher | supported | Import header CALG_3DES_112<br/>Designation — 3DES_112 (supported, import header) | — | B01 |
| Hash operation | operation | supported | Hash API observed, digest family not specified | — | — |
| MD5 | hash | supported | CNG provider and completed hash: MD5 | — | — |
| RC4 | cipher | inferred | Dependent byte indices, reciprocal state swap and indexed output XOR on cycle<br/>Repeated main-image block (crypto.rc4_round): Dependent byte indices, reciprocal state swap and indexed output XOR in repeated block<br/>Structure only. Operation unverified. | 142 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 87, 119 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 1–2, 4, 6, 14, 18, 22, +57 more | — |

| ID | Origin | Bytes | Relation |
|---|---|---:|---|
| B01 | import header | 16 | import header with tagged handle use · 3DES_112 · observed use CryptDecrypt, CryptEncrypt |
| K01 | CryptGenRandom | 8 | digest, derivation or random output without a cipher binding |
| K02 | BCryptGenerateSymmetricKey | 16 | no unique producer and use |
| K03 | BCryptGenerateSymmetricKey | 16 | tagged use, family unresolved · observed use BCryptDecrypt, BCryptEncrypt · compatible sizes only (3DES, AES, RC2, RC4) |

**Unassigned key IDs**  K01, K02, K03

Key IDs refer to observations in this trace. A link alone does not establish which files a key encrypted.

## 2. Recovery evidence

- **Matched cases** `RC-04`, `RC-05`, `RC-06`, `RC-07`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** no
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 5 |
| Cipher operation evidence | 3DES |
| Key material or setup only | — |
| Buffer material observed | yes |
| Symmetric key candidate | yes |
| Candidate linked to cipher use by tag | yes |
| Target key match | unassessed |

A complete candidate may serve an auxiliary operation. A target match requires an independent reference key for the evaluated path.

## 3. Cryptographic Behavior (API trace)

| RNG observation | Count |
|---|---:|
| API attempts | 5 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 5 |
| Confirmed status / unknown status | 5 / 0 |
| Direct bytes with known length | 36 |
| Missing lengths / delegated calls | 0 / 1 |
| Source pairs with key generation or derivation | 0 |

Direct bytes exclude delegated calls. RC-05 records output for review. It does not establish seed predictability, key use or file recovery.

No link to key generation was observed.

Encryption API attempts across API layers **3** (`BCryptEncrypt`=1, `CPEncrypt`=1, `CryptEncrypt`=1). One operation can trigger multiple calls. An attempt does not establish success.

| metric | count | source |
|---|---:|---|
| Encryption API attempts | 3 | Observed calls across layers |
| Asym blobs captured | 0 | MS Learn BCryptExportKey; PKCS#1 |
| Distinct buffers in the symmetric inventory | 1 | RFC 5246 / FIPS-197 |
| Maximum key graph depth | 3 | All edge types |
| Symmetric sinks without observed RNG ancestry | 3/3 | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 0 |
| reads | 36 |
| renames | 0 |
| deletes | 0 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 79 | 7202938 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 29 | 6642380 | Filesystem read/write pair (encrypted file output) |
| `crypto` | 28 | 6100102 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `control_flow` | 7 | 173896 | Control flow dispatch (indirect call, virtual table, jump table) |
| `encoding` | 3 | 72823 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `anti_forensic` | 1 | 14 | Anti-forensic loops (secure-wipe, shadow-copy deletion, log clearing) |

## 6. Top 10 scored loops

0/395 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.xor_rotate` | 1512 | `0xab6c6d` | `9f3a30dde628` | `pandora.exe` |
| 2 | 4 | `crypto.rc4_round` | 92946 | `0xad1ae2` | `ab7be8ed9c1d` | `pandora.exe` |
| 3 | 4 | `crypto.xor_rotate` | 449 | `0xae40ba` | `76d8270a9fc0` | `pandora.exe` |
| 4 | 3 | `crypto.xor_stream` | 1573 | `0xe24658` | `79858fa6cf90` | `pandora.exe` |
| 5 | 3 | `crypto.xor_stream` | 53947 | `0xbd1475` | `5cd90439e599` | `pandora.exe` |
| 6 | 3 | `crypto.xor_stream` | 169 | `0xacc6ab` | `9663807f2a14` | `pandora.exe` |
| 7 | 3 | `crypto.xor_stream` | 1526 | `0xacc6c8` | `d58be421ebe3` | `pandora.exe` |
| 8 | 3 | `crypto.xor_stream` | 339 | `0xacc6ab` | `9663807f2a14` | `pandora.exe` |
| 9 | 3 | `crypto.xor_stream` | 170 | `0xacc730` | `839d0742c897` | `pandora.exe` |
| 10 | 3 | `crypto.xor_stream` | 5482500 | `0xacc773` | `f2de4bc071f1` | `pandora.exe` |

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
