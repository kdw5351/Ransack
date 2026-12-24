# Sample Report — `trace_Crysis_17_32bit_live`

> **Partial input** `proc_4572` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `crysis` |
| session | `trace_Crysis_17_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **NO_RC_MATCH** (0/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 428 |

### Cryptographic findings

**Identified algorithms**  AES

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 93 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 3, 9, 13, 15, 17, 21, +6 more | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **RC checklist** No predicate matched the available evidence.
- **Cipher loop label observed** yes
- **RC and write API observed in one process** no
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 0 |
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
| writes | 52063 |
| reads | 51529 |
| renames | 392 |
| deletes | 16498 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 32 | 434 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 22 | 378 | Filesystem read/write pair (encrypted file output) |
| `crypto` | 12 | 219 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `encoding` | 5 | 29 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |

## 6. Top 10 scored loops

122/122 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.aes_ttable` | 98 | `0x403b34` | `31aee2248279` | `crysis_17.exe` |
| 2 | 3 | `crypto.xor_stream` | 5 | `0x406036` | `b6595f9d687b` | `crysis_17.exe` |
| 3 | 3 | `crypto.xor_stream` | 5 | `0x4061d9` | `e93c7c24a6ac` | `crysis_17.exe` |
| 4 | 3 | `crypto.xor_stream` | 5 | `0x40635f` | `e93c7c24a6ac` | `crysis_17.exe` |
| 5 | 3 | `crypto.xor_stream` | 5 | `0x405a86` | `9d9baa2979ea` | `crysis_17.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0x405999` | `a14c362e5437` | `crysis_17.exe` |
| 7 | 3 | `crypto.xor_stream` | 5 | `0x404cbd` | `b16f78f0c926` | `crysis_17.exe` |
| 8 | 3 | `crypto.xor_stream` | 5 | `0x404349` | `99b457aa7d6d` | `crysis_17.exe` |
| 9 | 3 | `crypto.xor_stream` | 5 | `0x40496a` | `618ec4e6b990` | `crysis_17.exe` |
| 10 | 3 | `crypto.xor_stream` | 5 | `0x405853` | `71dea8ef92f0` | `crysis_17.exe` |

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
