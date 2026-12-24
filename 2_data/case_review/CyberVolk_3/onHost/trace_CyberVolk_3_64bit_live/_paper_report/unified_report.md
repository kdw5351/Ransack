# Sample Report — `trace_CyberVolk_3_64bit_live`

> **Partial input** `proc_5132` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `cybervolk` |
| session | `trace_CyberVolk_3_64bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 330 |

### Cryptographic findings

**Identified algorithms**  AES

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 50 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 46 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 22, 28, 39, 109, 111, 142 | — |

**Unassigned key IDs**  —

## 2. Recovery evidence

- **Matched cases** `RC-05`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 3 |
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
| API attempts | 3 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 3 |
| Confirmed status / unknown status | 3 / 0 |
| Direct bytes with known length | 12 |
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
| Maximum key graph depth | 0 | All edge types |
| Symmetric sinks without observed RNG ancestry | no eligible tags | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 13752 |
| reads | 8231 |
| renames | 0 |
| deletes | 1416 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 61 | 462 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 21 | 103 | Filesystem read/write pair (encrypted file output) |
| `crypto` | 8 | 35 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `encoding` | 8 | 40 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `control_flow` | 7 | 34 | Control flow dispatch (indirect call, virtual table, jump table) |
| `memory_copy` | 1 | 5 | Memory copy / move primitives (memcpy, RtlMoveMemory) |
| `memory_pack` | 1 | 5 | Memory pack/unpack & bit-shuffle (packer stub, struct serialisation) |
| `memory_scan` | 1 | 5 | Memory-scanning loops (search a region for a pattern or marker) |

## 6. Top 10 scored loops

144/144 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.xor_rotate` | 5 | `0x41b410` | `47307238af83` | `cybervolk_3.exe` |
| 2 | 4 | `crypto.aes_ttable` | 5 | `0x41cc65` | `2b2a079476ff` | `cybervolk_3.exe` |
| 3 | 3 | `crypto.xor_stream` | 4 | `0x406b98` | `fbe14fd584ff` | `cybervolk_3.exe` |
| 4 | 3 | `crypto.xor_stream` | 4 | `0x42079d` | `8e5cdfe75d71` | `cybervolk_3.exe` |
| 5 | 3 | `crypto.xor_stream` | 4 | `0x401e2e` | `c50ab79a2c54` | `cybervolk_3.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0x40d56f` | `ed24edfd45a0` | `cybervolk_3.exe` |
| 7 | 3 | `crypto.xor_stream` | 4 | `0x40ffb2` | `a35a0bf97f35` | `cybervolk_3.exe` |
| 8 | 3 | `crypto.xor_stream` | 4 | `0x4054e5` | `2af7c0eeed8c` | `cybervolk_3.exe` |
| 9 | 2 | `fs.read_write_pair` | 5 | `0x4096cf` | `8f25c1e5f95d` | `cybervolk_3.exe` |
| 10 | 2 | `fs.read_write_pair` | 4 | `0x40d8e9` | `a832a107a207` | `cybervolk_3.exe` |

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
