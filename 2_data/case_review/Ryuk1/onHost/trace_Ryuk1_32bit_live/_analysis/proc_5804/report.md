# Ryuk1.exe

- **Runtime:** ? s · peak WSS ? · 52 DLLs loaded
- **Recovery evidence** 2/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (supported), ChaCha (inferred), Montgomery (candidate), XOR rotate (candidate), XOR stream (candidate).  Key flow: 104341 chain node(s), 0 sink(s), 78256 RNG source(s).  428 loops → 272 unique behaviors.  2/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES, ChaCha
Implementation only, execution unverified — ChaCha

- **AES** (supported) — AES encryption instruction on cycle. Key IDs none
- **ChaCha** (inferred) — Connected packed 32-bit quarter-round in all SIMD lanes on cycle. Key IDs none
  - Structure only. Use in an operation is unverified.
  - Round count unverified.
  - Designation — ChaCha20 (candidate, constant)
  - Candidate only — Loop rule chacha_quarter
  - Candidate only — Quarter-round arithmetic without four retained outputs
  - Candidate only — Constant: chacha20_constant_le_split
- **Montgomery** (candidate) — Loop rule bignum_montgomery. Key IDs none
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Unassigned IDs K01

Byte-constant hits: `ChaCha20::chacha20_constant_le_split` ×8

## Key flow

- chain: **104341 nodes**, 26085 edges, 78256 src · 0 sinks · 0 embedded roots · depth 1
- RNG attempts: 104341, outputs: 104341 (unknown status: 0), known direct bytes: 1930300
- RC-05 recovery lead only. Output APIs: CPGenRandom, CryptGenRandom, SystemFunction036
- No observed link to key generation.
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 65536 snapshots scanned

## Loop behavior

- 428 captured loops → **272 unique clusters** (compaction 0.64)
- largest cluster: **28× `unknown.utility`**
- file ops: open 75,051 · read 25,732 · write 127,444 · delete 34 · move 17764
- Incomplete I/O capture. Counts through checkpoint 54 only.

## Recovery cases — closest to passing

**Passed:** `RC-05 observed_rng_output`, `RC-06 decisive_cipher_artifact_captured`

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |
| `RC-03` | memory_residue_prime_scan_cryptoapi | `residue_class_at_least`: residue=NONE, threshold=MID, matching signatures=[] |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
