# Pandora.exe

- **Runtime:** 29.922 s · peak WSS 858.7 MB · 43 DLLs loaded
- **Recovery evidence** 4/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: 3DES (supported), Hash operation (supported), MD5 (supported), RC4 (inferred), XOR rotate (candidate), XOR stream (candidate).  Key flow: 29 chain node(s), 3 sink(s), 4 RNG source(s).  395 loops → 147 unique behaviors.  4/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — 3DES, RC4
Implementation only, execution unverified — RC4

- **3DES** (supported) — Import header CALG_3DES_112. Key IDs B01
  - Designation — 3DES_112 (supported, import header)
- **Hash operation** (supported) — Hash API observed, digest family not specified. Key IDs none
- **MD5** (supported) — CNG provider and completed hash: MD5. Key IDs none
- **RC4** (inferred) — Dependent byte indices, reciprocal state swap and indexed output XOR on cycle; Repeated main-image block (crypto.rc4_round): Dependent byte indices, reciprocal state swap and indexed output XOR in repeated block. Key IDs none
  - Structure only. Use in an operation is unverified.
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Repeated blocks 3379, rejected spans 29, skipped decodes 1. Counts do not establish call order, key use or file attribution.
- Unassigned IDs K01, K02, K03

## Key flow

- chain: **29 nodes**, 24 edges, 4 src · 3 sinks · 8 embedded roots · depth 3
- Symmetric sinks without observed RNG ancestry **3/3** (1.00)
- RNG attempts: 5, outputs: 5 (unknown status: 0), known direct bytes: 36
- RC-05 recovery lead only. Output APIs: CPGenRandom, CryptGenRandom, SystemFunction036
- No observed link to key generation.
- residue tier: **HIGH** (0 matches across 0 key-birth snapshots)
  - promoted NONE -> HIGH by byte-signature scanners: plaintext_key_blob:1
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 13 snapshots scanned

## Loop behavior

- 395 captured loops → **147 unique clusters** (compaction 0.37)
- largest cluster: **164× `fs.read_write_pair`**
- file ops: open 178 · read 36 · write 0 · delete 0 · move 0

## Recovery cases — closest to passing

**Passed:** `RC-04 untraced_symmetric_key_root`, `RC-05 observed_rng_output`, `RC-06 decisive_cipher_artifact_captured`, `RC-07 captured_symmetric_session_keys`

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=HIGH, threshold=HIGH, matching signatures=[] |
| `RC-03` | memory_residue_prime_scan_cryptoapi | `residue_class_at_least`: residue=HIGH, threshold=MID, matching signatures=[] |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
