# MbedTLS_ChaCha20.exe

- **Runtime:** 26.312 s · peak WSS 82.4 MB · 7 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: ChaCha (inferred), XOR stream (candidate).  Key flow: no observed tag chain.  35 loops → 34 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — ChaCha

- **ChaCha** (inferred) — Repeated main-image block (crypto.chacha_quarter): ChaCha quarter-round with four symbolic indexed outputs, runtime index distinctness unobserved; Repeated main-image block (crypto.chacha_quarter): Four linked updates committed to disjoint caller words across direct calls. Key IDs none
  - Round count unverified.
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Repeated blocks 335, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 35 captured loops → **34 unique clusters** (compaction 0.97)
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
