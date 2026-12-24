# Sample Report — `trace_Black_30_32bit_live`

> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `black` |
| session | `trace_Black_30_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **NO_RC_MATCH** (0/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 34.66 |

### Cryptographic findings

**Identified algorithms**  Blowfish, SHA-2

**Implementation only, execution unverified**  Blowfish

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| Blowfish | cipher | inferred | Repeated main-image block (crypto.blowfish_round): Linked Feistel updates with four byte-indexed add/XOR/add tables in repeated block<br/>Structure only. Operation unverified. | — | — |
| SHA-2 | hash | inferred | SHA-2 rotations with Choice and Majority feeding additions<br/>Repeated unmapped block (crypto.sha2_round): SHA-2 rotations with Choice and Majority feeding additions | 82 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 4 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 2–3, 12, 14, 185, 284, 313, +1 more | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **RC checklist** No predicate matched the available evidence.
- **Cipher loop label observed** no
- **RC and write API observed in one process** no
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 0 |
| Cipher operation evidence | — |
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
| writes | 15 |
| reads | 19 |
| renames | 0 |
| deletes | 6 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 189 | 7013454 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 66 | 385303 | Filesystem read/write pair (encrypted file output) |
| `control_flow` | 22 | 106105 | Control flow dispatch (indirect call, virtual table, jump table) |
| `crypto` | 9 | 47397 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `memory_pack` | 2 | 250 | Memory pack/unpack & bit-shuffle (packer stub, struct serialisation) |
| `memory_scan` | 2 | 328 | Memory-scanning loops (search a region for a pattern or marker) |
| `encoding` | 1 | 398158 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |

## 6. Top 10 scored loops

0/371 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.sha2_round` | 36309 | `0x13a0ff8c` | `10c3cc1d49b9` | `shellcode` |
| 2 | 4 | `crypto.xor_rotate` | 487 | `0x53e342` | `9a21d69a0d93` | `black_30.exe` |
| 3 | 3 | `crypto.xor_stream` | 9209 | `0x53e663` | `6e5fc395b380` | `black_30.exe` |
| 4 | 3 | `crypto.xor_stream` | 131 | `0x53e663` | `6e5fc395b380` | `black_30.exe` |
| 5 | 3 | `crypto.xor_stream` | 86 | `0x484d3c` | `6dcb89611152` | `black_30.exe` |
| 6 | 3 | `crypto.xor_stream` | 589 | `0x53e20b` | `08c737ba6c5d` | `black_30.exe` |
| 7 | 3 | `crypto.xor_stream` | 10 | `0x4015d0` | `eb914c6d1d65` | `black_30.exe` |
| 8 | 3 | `crypto.xor_stream` | 544 | `0x53e2a6` | `31641b278a28` | `black_30.exe` |
| 9 | 3 | `crypto.xor_stream` | 16 | `0x46e32d` | `417a0d15d5ab` | `black_30.exe` |
| 10 | 3 | `crypto.xor_stream` | 16 | `0x46e23d` | `53ecaa5cd653` | `black_30.exe` |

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
