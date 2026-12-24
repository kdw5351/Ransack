# CryptoPP_DES.exe

- **Runtime:** 26.734 s · peak WSS 86.5 MB · 7 DLLs loaded
- **Recovery evidence** 0/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: DES (inferred), ModExp (candidate), XOR stream (candidate).  Key flow: no observed tag chain.  48 loops → 43 unique behaviors.  0/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — DES

- **DES** (inferred) — Repeated main-image block (crypto.des_feistel_round): Eight six-bit word tables from two keyed mixes offset by four bits, alternating caller Feistel updates and adjacent subkey pairs (code structure only, table contents unobserved). Key IDs none
  - Table contents unverified. Basis — linked caller and round structure
- **ModExp** (candidate) — Loop rule bignum_modexp. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Repeated blocks 421, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

## Key flow

*No key-flow graph was observed.*
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)

## Loop behavior

- 48 captured loops → **43 unique clusters** (compaction 0.90)
- largest cluster: **4× `unknown.utility`**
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
