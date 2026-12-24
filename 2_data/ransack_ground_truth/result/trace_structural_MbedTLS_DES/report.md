# MbedTLS_DES.exe

- **Runtime:** 26.453 s · peak WSS 82.3 MB · 7 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR
File activity with loop-rule evidence only (crypto.xor_rotate). Retained in the broad screen only.

Cryptographic findings: DES (inferred), XOR rotate (candidate).  Key flow: no observed tag chain.  33 loops → 32 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — DES
Implementation only, execution unverified — DES

- **DES** (inferred) — DES core in repeated main-image blocks. Eight six-bit tables, alternating halves and distinct input words across 16 rounds in a 16-iteration loop. 511 initializer entries for 512 batches implied by the backedge count, 1 unattributed (code evidence only). Traversal order is inferred (RVA 0x15d9, at least 4096 entries per body block, table contents unobserved). Key IDs none
  - Structure only. Use in an operation is unverified.
  - Table contents unverified. Basis — Feistel feedback
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- Repeated blocks 322, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 33 captured loops → **32 unique clusters** (compaction 0.97)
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
