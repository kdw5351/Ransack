# Sample Report — `trace_petya_64bit_live`

> **Partial input** `proc_632` · io_events. Observed counts may be incomplete.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `petya` |
| session | `trace_petya_64bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **NO_RC_MATCH** (0/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 0 |
| runtime_sec | 21 |

### Cryptographic findings

**Identified algorithms**  AES

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Four word tables with byte-lane extraction and XOR mixing | 112 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 16 | — |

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
| writes | 2 |
| reads | 11 |
| renames | 0 |
| deletes | 0 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 24 | 134 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `encoding` | 3 | 15 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `crypto` | 2 | 10 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `file_io` | 1 | 5 | Filesystem read/write pair (encrypted file output) |
| `memory_scan` | 1 | 5 | Memory-scanning loops (search a region for a pattern or marker) |

## 6. Top 10 scored loops

34/34 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 4 | `crypto.aes_ttable` | 5 | `0x11503063` | `0d3ba5ec9e65` | `shellcode` |
| 2 | 3 | `crypto.xor_stream` | 5 | `0xbe852e` | `1de209132205` | `petya.exe` |
| 3 | 2 | `encoding.base64_pack` | 5 | `0x1150b481` | `5862bdee2766` | `shellcode` |
| 4 | 2 | `encoding.base64_pack` | 5 | `0xbe49a0` | `259e41ab8683` | `petya.exe` |
| 5 | 2 | `fs.read_write_pair` | 5 | `0xbeae51` | `cdc00205fa66` | `petya.exe` |
| 6 | 2 | `memory.byte_or_scan` | 5 | `0xbeb7d4` | `7d09020ea108` | `petya.exe` |
| 7 | 1 | `unknown.utility` | 5 | `0xbe9379` | `d20c6639c3b6` | `petya.exe` |
| 8 | 1 | `unknown.utility` | 5 | `0xbefbf6` | `feaf518a1be2` | `petya.exe` |
| 9 | 1 | `unknown.utility` | 5 | `0x11501f20` | `164afef2a97e` | `shellcode` |
| 10 | 1 | `unknown.utility` | 5 | `0x11501f60` | `97326045e8ae` | `shellcode` |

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
