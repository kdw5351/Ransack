# CryptoPP_Salsa20.exe

- **Runtime:** 25.172 s · peak WSS 85.6 MB · 7 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: Salsa20 (inferred), XOR rotate (candidate).  Key flow: no observed tag chain.  41 loops → 38 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — Salsa20

- **Salsa20** (inferred) — Repeated main-image block (crypto.salsa20_quarter): Four linked updates committed to disjoint caller words across direct calls. Key IDs none
  - Round count unverified.
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- Repeated blocks 423, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 41 captured loops → **38 unique clusters** (compaction 0.93)
- largest cluster: **2× `unknown.utility`**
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
