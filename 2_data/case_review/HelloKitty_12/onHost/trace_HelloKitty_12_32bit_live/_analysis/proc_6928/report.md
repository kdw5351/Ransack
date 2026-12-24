# HelloKitty_12.exe

- **Runtime:** ? s · peak WSS ? · 82 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), SHA-2 (supported), Salsa20 (supported), XOR rotate (candidate), XOR stream (candidate).  Key flow: 32 chain node(s), 0 sink(s), 0 RNG source(s).  81 loops → 72 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES, Salsa20

- **AES** (inferred) — Key expansion and in-place byte substitution share an indexed table in separate loops (static offsets, table contents unobserved). Key IDs none
- **SHA-2** (supported) — SHA-2 rotations with Choice and Majority feeding additions; CNG provider and completed hash: SHA-256. Key IDs none
  - Designation — SHA-256 (supported, completed digest)
- **Salsa20** (supported) — Connected quarter-round arithmetic on cycle. Key IDs none
  - Round count unverified.
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none

## Key flow

- chain: **32 nodes**, 32 edges, 0 src · 0 sinks · 8 embedded roots · depth 3
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 16 snapshots scanned

## Loop behavior

- 81 captured loops → **72 unique clusters** (compaction 0.89)
- largest cluster: **3× `unknown.utility`**
- file ops: open 54,709 · read 2,658 · write 27,796 · delete 36 · move 88
- Incomplete I/O capture. Counts through checkpoint 9 only.

## Recovery cases — closest to passing

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |
| `RC-05` | observed_rng_output | `observed_rng_output`: 0 RNG attempt(s), no output observed |
| `RC-06` | decisive_cipher_artifact_captured | `decisive_cipher_artifact`: decisive artifacts=0: none |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
