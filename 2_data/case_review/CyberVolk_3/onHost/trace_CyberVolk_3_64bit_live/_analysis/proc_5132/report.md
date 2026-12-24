# CyberVolk_3.exe

- **Runtime:** ? s · peak WSS ? · 38 DLLs loaded
- **Recovery evidence** 1/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), XOR rotate (candidate), XOR stream (candidate).  Key flow: 3 chain node(s), 0 sink(s), 3 RNG source(s).  144 loops → 108 unique behaviors.  1/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES

- **AES** (inferred) — Four word tables with byte-lane extraction and XOR mixing. Key IDs none
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none

## Key flow

- chain: **3 nodes**, 0 edges, 3 src · 0 sinks · 0 embedded roots · depth 0
- RNG attempts: 3, outputs: 3 (unknown status: 0), known direct bytes: 12
- RC-05 recovery lead only. Output APIs: SystemFunction036
- No observed link to key generation.
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 3 snapshots scanned

## Loop behavior

- 144 captured loops → **108 unique clusters** (compaction 0.75)
- largest cluster: **17× `unknown.utility`**
- file ops: open 8,057 · read 8,231 · write 13,752 · delete 1416 · move 0
- Incomplete I/O capture. Counts through checkpoint 64 only.

## Recovery cases — closest to passing

**Passed:** `RC-05 observed_rng_output`

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |
| `RC-06` | decisive_cipher_artifact_captured | `decisive_cipher_artifact`: decisive artifacts=0: none |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
