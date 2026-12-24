# XData_4.exe

- **Runtime:** ? s · peak WSS ? · 33 DLLs loaded
- **Recovery evidence** 1/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), Hash operation (supported), MD5 (supported), XOR stream (candidate).  Key flow: 24899 chain node(s), 0 sink(s), 16589 RNG source(s).  92 loops → 62 unique behaviors.  1/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES

- **AES** (inferred) — Four word tables with byte-lane extraction and XOR mixing. Key IDs none
- **Hash operation** (supported) — Hash API observed, digest family not specified. Key IDs none
- **MD5** (supported) — CNG provider and completed hash: MD5. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Unassigned IDs K01

## Key flow

- chain: **24899 nodes**, 8310 edges, 16589 src · 0 sinks · 6 embedded roots · depth 2
- RNG attempts: 24881, outputs: 24881 (unknown status: 0), known direct bytes: 1179128
- RC-05 recovery lead only. Output APIs: CPGenRandom, CryptGenRandom, SystemFunction036
- No observed link to key generation.
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 16604 snapshots scanned

## Loop behavior

- 92 captured loops → **62 unique clusters** (compaction 0.67)
- largest cluster: **5× `unknown.utility`**
- file ops: open 3,719 · read 2,244 · write 2,643 · delete 4 · move 1716
- Incomplete I/O capture. Counts through checkpoint 21 only.

## Recovery cases — closest to passing

**Passed:** `RC-05 observed_rng_output`

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |
| `RC-03` | memory_residue_prime_scan_cryptoapi | `residue_class_at_least`: residue=NONE, threshold=MID, matching signatures=[] |
| `RC-06` | decisive_cipher_artifact_captured | `decisive_cipher_artifact`: decisive artifacts=0: none |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json.zip` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
