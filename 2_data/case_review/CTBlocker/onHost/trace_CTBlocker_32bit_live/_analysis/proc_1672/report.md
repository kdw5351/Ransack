# CTBlocker.exe

- **Runtime:** 201.547 s · peak WSS 276.5 MB · 39 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), SHA-2 (inferred), XOR rotate (candidate).  Key flow: no observed tag chain.  88 loops → 78 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES

- **AES** (inferred) — Four word tables with byte-lane extraction and XOR mixing; Repeated unmapped block (crypto.aes_ttable): Four word tables with byte-lane extraction and XOR mixing. Key IDs none
- **SHA-2** (inferred) — SHA-2 rotations with Choice and Majority feeding additions; Repeated unmapped block (crypto.sha2_round): SHA-2 rotations with Choice and Majority feeding additions. Key IDs none
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- Repeated blocks 444, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 88 captured loops → **78 unique clusters** (compaction 0.89)
- largest cluster: **4× `unknown.utility`**
- file ops: open 146 · read 6 · write 3 · delete 0 · move 0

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
