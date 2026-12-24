# TeslaCrypt_12.exe

- **Runtime:** 22.203 s · peak WSS 224.6 MB · 34 DLLs loaded
- **Recovery evidence** 2/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), ChaCha (supported), XOR stream (candidate).  Key flow: 1 chain node(s), 0 sink(s), 1 RNG source(s).  161 loops → 123 unique behaviors.  2/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES, ChaCha

- **AES** (inferred) — Repeated main-image block (crypto.aes_ttable): Four word tables with byte-lane extraction and XOR mixing. Key IDs none
- **ChaCha** (supported) — Connected packed 32-bit quarter-round in all SIMD lanes on cycle; Connected quarter-round arithmetic on cycle; Repeated main-image block (crypto.chacha_simd): Connected packed 32-bit quarter-round in all SIMD lanes in repeated block; Repeated main-image block (crypto.chacha_quarter): Connected quarter-round arithmetic in repeated block. Key IDs none
  - Round count unverified.
  - Designation — ChaCha20 (candidate, constant)
  - Candidate only — Loop rule chacha_quarter
  - Candidate only — Constant: chacha20_constant_le_split
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Repeated blocks 1516, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.

Byte-constant hits: `ChaCha20::chacha20_constant_le_split` ×19

## Key flow

- chain: **1 nodes**, 0 edges, 1 src · 0 sinks · 0 embedded roots · depth 0
- RNG attempts: 1, outputs: 1 (unknown status: 0), known direct bytes: 20
- RC-05 recovery lead only. Output APIs: SystemFunction036
- No observed link to key generation.
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 1 snapshots scanned

## Loop behavior

- 161 captured loops → **123 unique clusters** (compaction 0.76)
- largest cluster: **11× `unknown.utility`**
- file ops: open 98 · read 0 · write 21 · delete 3 · move 0

## Recovery cases — closest to passing

**Passed:** `RC-05 observed_rng_output`, `RC-06 decisive_cipher_artifact_captured`

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |
| `RC-03` | memory_residue_prime_scan_cryptoapi | `has_any_event`: hit: none |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
