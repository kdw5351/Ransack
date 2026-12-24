# CryptoPP_ChaCha20.exe

- **Runtime:** 24.282 s · peak WSS 87.6 MB · 7 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: ChaCha (supported), XOR rotate (candidate).  Key flow: no observed tag chain.  57 loops → 51 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — ChaCha

- **ChaCha** (supported) — Connected quarter-round arithmetic on cycle; 16-word state with column and diagonal quarter-round dependencies and feedback through four transformation roles (standard ChaCha rotation schedule observed, round count unverified); Repeated main-image block (crypto.chacha_quarter): Connected quarter-round arithmetic in repeated block. Key IDs none
  - Round count unverified.
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- Repeated blocks 465, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 57 captured loops → **51 unique clusters** (compaction 0.89)
- largest cluster: **2× `counter.cmp_jb_walk`**
- file ops: open 12 · read 0 · write 12 · delete 0 · move 0

## Recovery cases — closest to passing

| case | name | blocked by |
|---|---|---|
| `RC-05` | observed_rng_output | `observed_rng_output`: 0 RNG attempt(s), no output observed |
| `RC-06` | decisive_cipher_artifact_captured | `decisive_cipher_artifact`: decisive artifacts=0: none |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
