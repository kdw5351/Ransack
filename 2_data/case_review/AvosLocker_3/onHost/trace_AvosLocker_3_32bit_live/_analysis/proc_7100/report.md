# AvosLocker_3.exe

- **Runtime:** ? s · peak WSS ? · 42 DLLs loaded
- **Recovery evidence** 1/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), RSA (supported), SHA-2 (supported), XOR rotate (candidate), XOR stream (candidate).  Key flow: 1068 chain node(s), 114 sink(s), 155 RNG source(s).  288 loops → 163 unique behaviors.  1/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES, RSA

- **AES** (inferred) — Key expansion and in-place byte substitution share an indexed table in separate loops (static offsets, table contents unobserved). Key IDs none
- **RSA** (supported) — RSA public structure, use unknown. Key IDs B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B17, B18, B19, B20, B21, B22, B23, B24, B25, B26, B27, B28, B29, B30, B31, B32, B33, B34, B35, B36, B37, B38, B39
- **SHA-2** (supported) — SHA-2 rotations with Choice and Majority feeding additions; CNG provider and completed hash: SHA-256. Key IDs none
  - Designation — SHA-256 (supported, completed digest)
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none

## Key flow

- chain: **1068 nodes**, 875 edges, 155 src · 114 sinks · 250 embedded roots · depth 12
- Symmetric sinks without observed RNG ancestry **114/114** (1.00)
- RNG attempts: 194, outputs: 194 (unknown status: 0), known direct bytes: 40706
- RC-05 recovery lead only. Output APIs: CPGenRandom, CryptGenRandom, SystemFunction036
- No observed link to key generation.
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=39 (39 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 39 modulus candidate(s)) · 447 snapshots scanned

## Loop behavior

- 288 captured loops → **163 unique clusters** (compaction 0.57)
- largest cluster: **23× `unknown.utility`**
- file ops: open 563 · read 3,228,292 · write 3,228,568 · delete 0 · move 37
- Incomplete I/O capture. Counts through checkpoint 75 only.

## Recovery cases — closest to passing

**Passed:** `RC-05 observed_rng_output`

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |
| `RC-03` | memory_residue_prime_scan_cryptoapi | `residue_class_at_least`: residue=NONE, threshold=MID, matching signatures=[] |
| `RC-04` | untraced_symmetric_key_root | `hardcoded_key_recoverable`: no captured sym key and no static-key fallback (0 unique sym keys; threshold 1; chain embedded_root_count=250; threshold=1; observed RNG calls=194, generation, derivation or import calls=114) |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
