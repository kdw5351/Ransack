# Sodinokibi_10.exe

- **Runtime:** ? s · peak WSS ? · 36 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), CRC32 (candidate), Salsa20 (supported), TEA (inferred), XOR rotate (candidate), XOR stream (candidate).  Key flow: no observed tag chain.  102 loops → 92 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES, Salsa20, TEA
Implementation only, execution unverified — TEA

- **AES** (inferred) — Four word tables with byte-lane extraction and XOR mixing. Key IDs none
- **CRC32** (candidate) — Loop rule crc32_table. Key IDs none
- **Salsa20** (supported) — Connected quarter-round arithmetic on cycle. Key IDs none
  - Round count unverified.
- **TEA** (inferred) — 16-bit TEA-like forward core. Two linked updates, common sum, 16-bit reciprocal state updates, no separate key terms proven. Location: executable.target.. Key IDs none
  - Structure only. Use in an operation is unverified.
  - Designation — 16-bit TEA-like (inferred, round core)
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 102 captured loops → **92 unique clusters** (compaction 0.90)
- largest cluster: **6× `unknown.utility`**
- file ops: open 34,934 · read 27,201 · write 29,667 · delete 0 · move 4787
- Incomplete I/O capture. Counts through checkpoint 64 only.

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
