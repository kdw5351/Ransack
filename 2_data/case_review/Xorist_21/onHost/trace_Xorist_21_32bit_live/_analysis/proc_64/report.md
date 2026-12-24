# Xorist_21.exe

- **Runtime:** ? s · peak WSS ? · 18 DLLs loaded
- **Recovery evidence** 1/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: TEA (inferred), XOR stream (candidate).  Key flow: no observed tag chain.  9 loops → 9 unique behaviors.  1/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — TEA

- **TEA** (inferred) — Family-specific round dependencies on cycle. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 9 captured loops → **9 unique clusters** (compaction 1.00)
- largest cluster: **1× `crypto.xor_stream`**
- file ops: open 190,097 · read 22,836 · write 68,499 · delete 0 · move 7611
- Incomplete I/O capture. Counts through checkpoint 64 only.

## Recovery cases — closest to passing

**Passed:** `RC-06 decisive_cipher_artifact_captured`

| case | name | blocked by |
|---|---|---|
| `RC-05` | observed_rng_output | `observed_rng_output`: 0 RNG attempt(s), no output observed |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
