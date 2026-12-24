# BlackSuit_2.exe

- **Runtime:** 251.125 s · peak WSS 924.5 MB · 72 DLLs loaded
- **Recovery evidence** 2/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), ModExp (candidate), Montgomery (candidate), TEA (candidate), XOR rotate (candidate), XOR stream (candidate).  Key flow: 1 chain node(s), 0 sink(s), 1 RNG source(s).  3721 loops → 1431 unique behaviors.  2/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES

- **AES** (inferred) — Four word tables with byte-lane extraction and XOR mixing. Key IDs none
- **ModExp** (candidate) — Loop rule bignum_modexp. Key IDs none
- **Montgomery** (candidate) — Loop rule bignum_montgomery. Key IDs none
- **TEA** (candidate) — Loop rule tea_round. Key IDs none
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Repeated blocks excluded due to 21060 omissions.

## Key flow

- chain: **1 nodes**, 0 edges, 1 src · 0 sinks · 0 embedded roots · depth 0
- RNG attempts: 1, outputs: 1 (unknown status: 0), known direct bytes: 16
- RC-05 recovery lead only. Output APIs: SystemFunction036
- No observed link to key generation.
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 1 snapshots scanned

## Loop behavior

- 3721 captured loops → **1431 unique clusters** (compaction 0.38)
- largest cluster: **1548× `unknown.utility`**
- file ops: open 267 · read 15 · write 21 · delete 0 · move 10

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
