# CryptoPP_TEA_32Rounds.exe

- **Runtime:** 22.484 s · peak WSS 80.1 MB · 7 DLLs loaded
- **Recovery evidence** 1/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: TEA (inferred).  Key flow: no observed tag chain.  34 loops → 32 unique behaviors.  1/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — TEA

- **TEA** (inferred) — Family-specific round dependencies on cycle; Repeated main-image block (crypto.tea_round): Family-specific round dependencies in repeated block. Key IDs none
- Repeated blocks 286, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 34 captured loops → **32 unique clusters** (compaction 0.94)
- largest cluster: **2× `unknown.utility`**
- file ops: open 12 · read 0 · write 3 · delete 0 · move 0

## Recovery cases — closest to passing

**Passed:** `RC-06 decisive_cipher_artifact_captured`

| case | name | blocked by |
|---|---|---|
| `RC-05` | observed_rng_output | `observed_rng_output`: 0 RNG attempt(s), no output observed |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
