# Sample Report — `trace_CTBlocker_32bit_live`

> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `ctblocker` |
| session | `trace_CTBlocker_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **NO_RC_MATCH** (0/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 201.55 |

### Cryptographic findings

**Identified algorithms**  AES, SHA-2

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing<br/>Repeated unmapped block (crypto.aes_ttable): Four word tables with byte-lane extraction and XOR mixing | 54 | — |
| SHA-2 | hash | inferred | SHA-2 rotations with Choice and Majority feeding additions<br/>Repeated unmapped block (crypto.sha2_round): SHA-2 rotations with Choice and Majority feeding additions | 58 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 1 | — |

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
| writes | 3 |
| reads | 6 |
| renames | 0 |
| deletes | 0 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 56 | 7051021 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 6 | 217 | Filesystem read/write pair (encrypted file output) |
| `control_flow` | 5 | 1123320 | Control flow dispatch (indirect call, virtual table, jump table) |
| `encoding` | 4 | 534341 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `crypto` | 3 | 4795 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `degenerate` | 2 | 13516568 | Single-instruction or empty body (NOP probe) |
| `memory_pack` | 1 | 31 | Memory pack/unpack & bit-shuffle (packer stub, struct serialisation) |
| `memory_scan` | 1 | 316 | Memory-scanning loops (search a region for a pattern or marker) |

## 6. Top 10 scored loops

0/88 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.sha2_round` | 15 | `0x120e591b` | `a1216c323841` | `shellcode` |
| 2 | 4 | `crypto.xor_rotate` | 412 | `0x404bf1` | `b1a6405259d1` | `ctblocker.exe` |
| 3 | 4 | `crypto.aes_ttable` | 4368 | `0x120a1bdc` | `40b25b3b8a33` | `shellcode` |
| 4 | 2 | `counter.cmp_jb_walk` | 100149 | `0x11eaf067` | `90bd476da889` | `shellcode` |
| 5 | 2 | `encoding.base64_pack` | 515921 | `0x11eaf150` | `0c104adb7b01` | `shellcode` |
| 6 | 2 | `fs.read_write_pair` | 12 | `0x11eaf5ab` | `b14a4673bf09` | `shellcode` |
| 7 | 2 | `counter.cmp_jb_walk` | 1023144 | `0x11eaf6ec` | `55cbc4165951` | `shellcode` |
| 8 | 2 | `fs.read_write_pair` | 5 | `0x12031525` | `d64316539f5e` | `shellcode` |
| 9 | 2 | `memory.bitfield_assemble` | 31 | `0x1207b9ed` | `a84bf4238aa4` | `shellcode` |
| 10 | 2 | `fs.read_write_pair` | 39 | `0x1209b332` | `f94320bec4d2` | `shellcode` |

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
