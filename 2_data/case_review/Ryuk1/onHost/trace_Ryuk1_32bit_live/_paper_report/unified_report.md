# Sample Report — `trace_Ryuk1_32bit_live`

> **Partial input** `proc_5804` · io_events. Observed counts may be incomplete.
> Unverified structures (14561) and possible wrapping inputs (0) do not qualify as key evidence on their own.


> The report summarizes API observations, key evidence, recovery leads and loop labels.

## 1. Identity

| field | value |
|---|---|
| family tag | `ryuk1` |
| session | `trace_Ryuk1_32bit_live` |
| execution_quality | **activity_observed** |
| recovery tier | **RC_MATCHED** (2/7 RC cases matched) |
| Encryption API attempts | 0 |
| File validation | unassessed |
| Maximum key graph depth | 1 |
| runtime_sec | 300 |

### Cryptographic findings

**Identified algorithms**  AES, ChaCha

**Implementation only, execution unverified**  ChaCha

| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |
|---|---|---|---|---|---|
| AES | cipher | supported | AES encryption instruction on cycle | 99 | — |
| ChaCha | cipher | inferred | Connected packed 32-bit quarter-round in all SIMD lanes on cycle<br/>Structure only. Operation unverified.<br/>Round count unverified.<br/>Designation — ChaCha20 (candidate, constant)<br/>Candidate only — Loop rule chacha_quarter<br/>Candidate only — Quarter-round arithmetic without four retained outputs<br/>Candidate only — Constant: chacha20_constant_le_split | 323 | — |
| Montgomery | arithmetic | candidate | Loop rule bignum_montgomery | 111, 137, 140–141, 143, 157–159, 171 | — |
| XOR rotate | operation | candidate | Loop rule xor_rotate | 2 | — |
| XOR stream | operation | candidate | Loop rule xor_stream | 5, 11, 13, 65, 82, 98, +16 more | — |

| ID | Origin | Bytes | Relation |
|---|---|---:|---|
| K01 | CryptGenRandom | 32 | digest, derivation or random output without a cipher binding |

**Unassigned key IDs**  K01

Key IDs refer to observations in this trace. A link alone does not establish which files a key encrypted.

## 2. Recovery evidence

- **Matched cases** `RC-05`, `RC-06`
- **Cipher loop label observed** yes
- **RC and write API observed in one process** yes
- **File recovery validation** unassessed

| Observation | Result |
|---|---|
| RNG calls with observed output | 104341 |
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
| API attempts | 104341 |
| Failed calls / invalid lengths / remaining attempts without observed output | 0 / 0 / 0 |
| Calls with observed output | 104341 |
| Confirmed status / unknown status | 104341 / 0 |
| Direct bytes with known length | 1930300 |
| Missing lengths / delegated calls | 0 / 26085 |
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
| writes | 127444 |
| reads | 25732 |
| renames | 17764 |
| deletes | 34 |

## 5. Loop Behavior Category Breakdown

> 14-category classification from Ransack loop classifier, spec-grounded via the loop-pattern and cipher-constant catalogs.

| Category | Clusters | Observed iterations | Meaning |
|---|---:|---:|---|
| `fallback` | 128 | 1276 | Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility) |
| `file_io` | 81 | 445 | Filesystem read/write pair (encrypted file output) |
| `crypto` | 34 | 166 | Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress) |
| `control_flow` | 15 | 137 | Control flow dispatch (indirect call, virtual table, jump table) |
| `encoding` | 7 | 33 | Encoding / transcoding loops (base64, hex, URL, custom alphabet) |
| `memory_copy` | 5 | 25 | Memory copy / move primitives (memcpy, RtlMoveMemory) |
| `anti_forensic` | 1 | 4 | Anti-forensic loops (secure-wipe, shadow-copy deletion, log clearing) |
| `stack_op` | 1 | 4 | Stack-manipulation loops (push/pop runs, frame setup) |

## 6. Top 10 scored loops

428/428 loops have only a capture-time count. These counts are lower bounds. Loop scores exclude iteration frequency.

| rank | score | label | observed iters | header IP | cluster id | module |
|---:|---:|---|---:|---|---|---|
| 1 | 5 | `crypto.chacha_quarter` | 5 | `0x7ff6de02d100` | `3123ff6ce96e` | `ryuk1.exe` |
| 2 | 5 | `crypto.chacha_quarter` | 4 | `0x7ff6de02cf57` | `e848e574e8a1` | `ryuk1.exe` |
| 3 | 5 | `crypto.aes_ni` | 5 | `0x7ff6de03f600` | `6b50acadce5c` | `ryuk1.exe` |
| 4 | 4 | `crypto.bignum_montgomery` | 4 | `0x7ff6de00e880` | `1f8cb2cb2e41` | `ryuk1.exe` |
| 5 | 4 | `crypto.bignum_montgomery` | 5 | `0x7ff6de00bcf0` | `a2ecca862ed6` | `ryuk1.exe` |
| 6 | 4 | `crypto.bignum_montgomery` | 4 | `0x7ff6de010dc0` | `ad795d3deb09` | `ryuk1.exe` |
| 7 | 4 | `crypto.bignum_montgomery` | 4 | `0x7ff6de012d60` | `a020dfe47057` | `ryuk1.exe` |
| 8 | 4 | `crypto.bignum_montgomery` | 4 | `0x7ff6de00c0c0` | `8e9e068ec70c` | `ryuk1.exe` |
| 9 | 4 | `crypto.bignum_montgomery` | 4 | `0x7ff6de0124c0` | `4c5043931a2e` | `ryuk1.exe` |
| 10 | 4 | `crypto.bignum_montgomery` | 4 | `0x7ff6de012550` | `ad795d3deb09` | `ryuk1.exe` |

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
