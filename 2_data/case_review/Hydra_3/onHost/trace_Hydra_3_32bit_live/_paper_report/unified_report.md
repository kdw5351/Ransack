# Sample Report — `trace_Hydra_3_32bit_live`

> **Partial input** `proc_6848` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `hydra` |
| session | `trace_Hydra_3_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 1 |
| runtime_sec | 395 |

### Cryptographic findings

**Identified algorithms**  AES, Salsa20

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 974 | — |
| Montgomery | arithmetic | candidate | Loop rule bignum_montgomery | 106–107, 109–111, 131, 196, 959, 1022, +17 more | — |
| Salsa20 | cipher | supported | Connected quarter-round arithmetic on cycle<br/>Round count unverified. | 961–962 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 20, 26, 29, 87, 92, 148–157, +648 more | — |

| ID | Origin | Bytes | Relation |
|---|---|---:|---|
| K01 | CryptGenRandom | 32 | digest, derivation or random output without a cipher binding |
| K02 | CryptGenRandom | 24 | digest, derivation or random output without a cipher binding |
| K03 | CryptGenRandom | 16 | digest, derivation or random output without a cipher binding |

**Unassigned key IDs**  K01, K02, K03

Key IDs refer to observations in this trace. A link alone does not establish which files a key encrypted.

## 2. Recovery evidence

- **Matched cases** `RC-05`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 513566 |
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
| API attempts | 513566 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 513566 |
| Confirmed status / unknown status | 513566 / 0 |
| Direct bytes with known length | 166019722 |
| Missing lengths / delegated calls | 0 / 171188 |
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
| writes | 510801 |
| reads | 34884 |
| renames | 6348 |
| deletes | 6350 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `file_io` | 414 | 3778 | Filesystem read/write pair (encrypted file output) |
| `fallback` | 282 | 2590 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `crypto` | 73 | 3182 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `encoding` | 54 | 532 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `control_flow` | 47 | 288 | Control flow dispatch (indirect call, virtual table, jump table) |
| `anti_analysis` | 1 | 5886 | Anti-debug / anti-VM loops (sleep, timing checks, IsDebuggerPresent) |
| `anti_forensic` | 1 | 5 | Anti-forensic loops (secure-wipe, shadow-copy deletion, log clearing) |
| `memory_pack` | 1 | 7 | Memory pack/unpack & bit-shuffle (packer stub, struct serialisation) |

## 6. Top 10 scored loops

1608/1608 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.bignum_montgomery` | 4 | `0x4d24f8` | `c22ea6b1528f` | `hydra_3.exe` |
| 2 | 4 | `crypto.bignum_montgomery` | 5 | `0x42f91e` | `89ac0d39f108` | `hydra_3.exe` |
| 3 | 4 | `crypto.bignum_montgomery` | 6 | `0x42f9d3` | `d044b4839f8a` | `hydra_3.exe` |
| 4 | 4 | `crypto.bignum_montgomery` | 7 | `0x42f9ed` | `a2439a5b6a17` | `hydra_3.exe` |
| 5 | 4 | `crypto.bignum_montgomery` | 8 | `0x42f719` | `5a1677145e27` | `hydra_3.exe` |
| 6 | 4 | `crypto.bignum_montgomery` | 9 | `0x42f73c` | `de6f02ddce89` | `hydra_3.exe` |
| 7 | 4 | `crypto.bignum_montgomery` | 5 | `0x42f84a` | `7094f14de4d2` | `hydra_3.exe` |
| 8 | 4 | `crypto.bignum_montgomery` | 5 | `0x42f89f` | `9c52d73cd3d2` | `hydra_3.exe` |
| 9 | 4 | `crypto.bignum_montgomery` | 6 | `0x42f8ca` | `1e7370ff6d48` | `hydra_3.exe` |
| 10 | 4 | `crypto.bignum_montgomery` | 5 | `0x42f73c` | `de6f02ddce89` | `hydra_3.exe` |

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
