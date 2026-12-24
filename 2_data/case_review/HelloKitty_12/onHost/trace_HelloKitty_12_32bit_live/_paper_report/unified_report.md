# Sample Report — `trace_HelloKitty_12_32bit_live`

> **Partial input** `proc_6928` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `hellokitty` |
| session | `trace_HelloKitty_12_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **NO_RC_MATCH** (0/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 3 |
| runtime_sec | 51 |

### Cryptographic findings

**Identified algorithms**  AES, SHA-2, Salsa20

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Key expansion and in-place byte substitution share an indexed table in separate loops (static offsets, table contents unobserved) | 47, 51 | — |
| SHA-2 | hash | supported | SHA-2 rotations with Choice and Majority feeding additions<br/>CNG provider and completed hash: SHA-256<br/>Designation — SHA-256 (supported, completed digest) | 30 | — |
| Salsa20 | cipher | supported | Connected quarter-round arithmetic on cycle<br/>Round count unverified. | 45 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 29 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 23, 27, 44, 49–50, 52, 54–56, +5 more | — |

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
| Maximum key graph depth | 3 | All edge types |
| Symmetric sinks without observed RNG ancestry | no eligible tags | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 27796 |
| reads | 2658 |
| renames | 88 |
| deletes | 36 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 46 | 265 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `crypto` | 16 | 85 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `file_io` | 6 | 27 | Filesystem read/write pair (encrypted file output) |
| `control_flow` | 2 | 10 | Control flow dispatch (indirect call, virtual table, jump table) |
| `encoding` | 1 | 5 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `memory_scan` | 1 | 5 | Memory-scanning loops (search a region for a pattern or marker) |

## 6. Top 10 scored loops

81/81 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.sha2_round` | 5 | `0xb314f0` | `3fdc56e2c338` | `hellokitty_12.exe` |
| 2 | 4 | `crypto.xor_rotate` | 5 | `0xb31472` | `b6b61e312072` | `hellokitty_12.exe` |
| 3 | 4 | `crypto.salsa20_quarter` | 5 | `0xb34ed0` | `1b1831c60a81` | `hellokitty_12.exe` |
| 4 | 3 | `crypto.xor_stream` | 5 | `0xb3aede` | `1e1585835f9c` | `hellokitty_12.exe` |
| 5 | 3 | `crypto.xor_stream` | 5 | `0xb35b13` | `c29fc81de80e` | `hellokitty_12.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0xb35380` | `7844f84734ac` | `hellokitty_12.exe` |
| 7 | 3 | `crypto.xor_stream` | 5 | `0xb319e0` | `2774d1f09ede` | `hellokitty_12.exe` |
| 8 | 3 | `crypto.xor_stream` | 5 | `0xb311e5` | `af026677148e` | `hellokitty_12.exe` |
| 9 | 3 | `crypto.xor_stream` | 5 | `0xb31335` | `6a7ce2963f1f` | `hellokitty_12.exe` |
| 10 | 3 | `crypto.xor_stream` | 5 | `0xb31291` | `ab1db8790a0b` | `hellokitty_12.exe` |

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
