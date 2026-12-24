# Black_30.exe

- **Runtime:** 34.656 s · peak WSS 740.4 MB · 57 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR
File activity with loop-rule evidence only (crypto.xor_chain_double, crypto.xor_rotate, crypto.xor_stream). Retained in the broad screen only.

Cryptographic findings: Blowfish (inferred), SHA-2 (inferred), XOR rotate (candidate), XOR stream (candidate).  Key flow: no observed tag chain.  371 loops → 291 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — Blowfish
Implementation only, execution unverified — Blowfish

- **Blowfish** (inferred) — Repeated main-image block (crypto.blowfish_round): Linked Feistel updates with four byte-indexed add/XOR/add tables in repeated block. Key IDs none
  - Structure only. Use in an operation is unverified.
- **SHA-2** (inferred) — SHA-2 rotations with Choice and Majority feeding additions; Repeated unmapped block (crypto.sha2_round): SHA-2 rotations with Choice and Majority feeding additions. Key IDs none
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Repeated blocks 7422, rejected spans 11, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 371 captured loops → **291 unique clusters** (compaction 0.78)
- largest cluster: **9× `unknown.utility`**
- file ops: open 320 · read 19 · write 15 · delete 6 · move 0

## Recovery cases — closest to passing

| case | name | blocked by |
|---|---|---|
| `RC-05` | observed_rng_output | `observed_rng_output`: 0 RNG attempt(s), no output observed |
| `RC-06` | decisive_cipher_artifact_captured | `decisive_cipher_artifact`: decisive artifacts=0: none |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
