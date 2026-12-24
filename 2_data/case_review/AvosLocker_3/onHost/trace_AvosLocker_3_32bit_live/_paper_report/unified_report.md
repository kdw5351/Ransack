# Sample Report — `trace_AvosLocker_3_32bit_live`

> **Partial input** `proc_7100` · io_events. Observed counts may be incomplete.
> Unverified structures (38) and possible wrapping inputs (0) do not qualify as key evidence on their own.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `avoslocker` |
| session | `trace_AvosLocker_3_32bit_live` |
| execution_quality | **encrypt_api_and_write_observed** |
| recovery tier | **RC_MATCHED** (1/7 RC cases matched) |
| Encryption API attempts | 190 |
| File validation | unassessed |
| Maximum key graph depth | 12 |
| runtime_sec | 386 |

### Cryptographic findings

**Identified algorithms**  AES, RSA, SHA-2

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | inferred | Key expansion and in-place byte substitution share an indexed table in separate loops (static offsets, table contents unobserved) | 239, 248 | — |
| RSA | cipher | supported | RSA public structure, use unknown | — | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B17, B18, B19, B20, B21, B22, B23, B24, B25, B26, B27, B28, B29, B30, B31, B32, B33, B34, B35, B36, B37, B38, B39 |
| SHA-2 | hash | supported | SHA-2 rotations with Choice and Majority feeding additions<br/>CNG provider and completed hash: SHA-256<br/>Designation — SHA-256 (supported, completed digest) | 194, 198 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 193, 197 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 22, 29, 32, 35, 72, 108, +49 more | — |

| ID | Origin | Bytes | Relation |
|---|---|---:|---|
| B01 | RSA public structure | 256 | RSA structure, use not established |
| B02 | RSA public structure | 256 | RSA structure, use not established |
| B03 | RSA public structure | 256 | RSA structure, use not established |
| B04 | RSA public structure | 256 | RSA structure, use not established |
| B05 | RSA public structure | 256 | RSA structure, use not established |
| B06 | RSA public structure | 256 | RSA structure, use not established |
| B07 | RSA public structure | 256 | RSA structure, use not established |
| B08 | RSA public structure | 256 | RSA structure, use not established |
| B09 | RSA public structure | 256 | RSA structure, use not established |
| B10 | RSA public structure | 256 | RSA structure, use not established |
| B11 | RSA public structure | 256 | RSA structure, use not established |
| B12 | RSA public structure | 256 | RSA structure, use not established |
| B13 | RSA public structure | 256 | RSA structure, use not established |
| B14 | RSA public structure | 256 | RSA structure, use not established |
| B15 | RSA public structure | 256 | RSA structure, use not established |
| B16 | RSA public structure | 256 | RSA structure, use not established |
| B17 | RSA public structure | 256 | RSA structure, use not established |
| B18 | RSA public structure | 256 | RSA structure, use not established |
| B19 | RSA public structure | 256 | RSA structure, use not established |
| B20 | RSA public structure | 256 | RSA structure, use not established |
| B21 | RSA public structure | 256 | RSA structure, use not established |
| B22 | RSA public structure | 256 | RSA structure, use not established |
| B23 | RSA public structure | 256 | RSA structure, use not established |
| B24 | RSA public structure | 256 | RSA structure, use not established |
| B25 | RSA public structure | 256 | RSA structure, use not established |
| B26 | RSA public structure | 256 | RSA structure, use not established |
| B27 | RSA public structure | 256 | RSA structure, use not established |
| B28 | RSA public structure | 256 | RSA structure, use not established |
| B29 | RSA public structure | 256 | RSA structure, use not established |
| B30 | RSA public structure | 256 | RSA structure, use not established |
| B31 | RSA public structure | 256 | RSA structure, use not established |
| B32 | RSA public structure | 256 | RSA structure, use not established |
| B33 | RSA public structure | 256 | RSA structure, use not established |
| B34 | RSA public structure | 256 | RSA structure, use not established |
| B35 | RSA public structure | 256 | RSA structure, use not established |
| B36 | RSA public structure | 256 | RSA structure, use not established |
| B37 | RSA public structure | 256 | RSA structure, use not established |
| B38 | RSA public structure | 256 | RSA structure, use not established |
| B39 | RSA public structure | 256 | RSA structure, use not established |

**Unassigned key IDs**  —

Key IDs refer to observations in this trace. A link alone does not establish which files a key encrypted.

## 2. Recovery evidence

- **Matched cases** `RC-05`
- **Cipher loop label observed** no
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 194 |
| Cipher operation evidence | AES |
| Key material or setup only | RSA |
| Buffer material observed | no |
| Symmetric key candidate | no |
| Candidate linked to cipher use by tag | no |
| Target key match | unassessed |

A complete candidate may serve an auxiliary operation. A target match requires an independent reference key for the evaluated path.

## 3. Cryptographic Behavior (API trace)

| RNG observation | Count |
|---|---:|
| API attempts | 194 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 194 |
| Confirmed status / unknown status | 194 / 0 |
| Direct bytes with known length | 40706 |
| Missing lengths / delegated calls | 0 / 39 |
| Source pairs with key generation or derivation | 0 |

Direct bytes exclude delegated calls. RC-05 records output for review. It does not establish seed predictability, key use or file recovery.

No link to key generation was observed.

Encryption API attempts across API layers **190** (`BCryptEncrypt`=38, `CPEncrypt`=76, `CryptEncrypt`=76). One operation can trigger multiple calls. An attempt does not establish success.

| metric | count | source |
|---|---:|---|
| Encryption API attempts | 190 | Observed calls across layers |
| Asym blobs captured | 0 | MS Learn BCryptExportKey; PKCS#1 |
| Distinct buffers in the symmetric inventory | 0 | RFC 5246 / FIPS-197 |
| Maximum key graph depth | 12 | All edge types |
| Symmetric sinks without observed RNG ancestry | 114/114 | RC-04 indicator (Bajpai & Enbody 2020) |

## 4. File Operations

| op | count |
|---|---:|
| writes | 3228568 |
| reads | 3228292 |
| renames | 37 |
| deletes | 0 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 83 | 2705 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 39 | 238 | Filesystem read/write pair (encrypted file output) |
| `crypto` | 26 | 327 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `control_flow` | 8 | 37 | Control flow dispatch (indirect call, virtual table, jump table) |
| `memory_pack` | 5 | 22 | Memory pack/unpack & bit-shuffle (packer stub, struct serialisation) |
| `encoding` | 1 | 5 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `memory_scan` | 1 | 5 | Memory-scanning loops (search a region for a pattern or marker) |

## 6. Top 10 scored loops

288/288 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.sha2_round` | 5 | `0xdde89a` | `f825a8022a1c` | `avoslocker_3.exe` |
| 2 | 5 | `crypto.sha2_round` | 5 | `0xddb5c1` | `f825a8022a1c` | `avoslocker_3.exe` |
| 3 | 4 | `crypto.xor_rotate` | 5 | `0xdde802` | `2d3495b406a4` | `avoslocker_3.exe` |
| 4 | 4 | `crypto.xor_rotate` | 5 | `0xddb529` | `2d3495b406a4` | `avoslocker_3.exe` |
| 5 | 3 | `crypto.xor_stream` | 5 | `0xdd8f1d` | `6c910ebada00` | `avoslocker_3.exe` |
| 6 | 3 | `crypto.xor_stream` | 5 | `0xdd711a` | `c0a9d81be53d` | `avoslocker_3.exe` |
| 7 | 3 | `crypto.xor_stream` | 5 | `0xdd8fdd` | `9070404097c4` | `avoslocker_3.exe` |
| 8 | 3 | `crypto.xor_stream` | 5 | `0xdd40c8` | `6c910ebada00` | `avoslocker_3.exe` |
| 9 | 3 | `crypto.xor_stream` | 5 | `0xdd4b21` | `0c4734d2e6f1` | `avoslocker_3.exe` |
| 10 | 3 | `crypto.xor_stream` | 5 | `0xdd4e14` | `0c4734d2e6f1` | `avoslocker_3.exe` |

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
