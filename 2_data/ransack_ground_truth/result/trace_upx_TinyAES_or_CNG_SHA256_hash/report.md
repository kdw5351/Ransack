# TinyAES_or_CNG_SHA256.exe

- **Runtime:** 24.343 s · peak WSS 67.4 MB · 8 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR
File activity with loop-rule evidence only (crypto.xor_rotate, crypto.xor_stream). Retained in the broad screen only.

Cryptographic findings: SHA-2 (supported), XOR rotate (candidate).  Key flow: 3 chain node(s), 0 sink(s), 0 RNG source(s).  44 loops → 40 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — none

- **SHA-2** (supported) — CNG provider and completed hash: SHA-256. Key IDs none
  - Designation — SHA-256 (supported, completed digest)
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- Repeated blocks 317, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

- chain: **3 nodes**, 3 edges, 0 src · 0 sinks · 1 embedded roots · depth 2
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 44 captured loops → **40 unique clusters** (compaction 0.91)
- largest cluster: **2× `counter.cmp_jb_walk`**
- file ops: open 3 · read 0 · write 9 · delete 0 · move 0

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
