# Hydra_3.exe

- **Runtime:** ? s · peak WSS ? · 15 DLLs loaded
- **Recovery evidence** 1/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), Montgomery (candidate), Salsa20 (supported), XOR stream (candidate).  Key flow: 512479 chain node(s), 0 sink(s), 341654 RNG source(s).  1601 loops → 870 unique behaviors.  1/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES, Salsa20

- **AES** (inferred) — Four word tables with byte-lane extraction and XOR mixing. Key IDs none
- **Montgomery** (candidate) — Loop rule bignum_montgomery. Key IDs none
- **Salsa20** (supported) — Connected quarter-round arithmetic on cycle. Key IDs none
  - Round count unverified.
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Unassigned IDs K01, K02, K03

## Key flow

- chain: **512479 nodes**, 170825 edges, 341654 src · 0 sinks · 0 embedded roots · depth 1
- RNG attempts: 512479, outputs: 512479 (unknown status: 0), known direct bytes: 165784682
- RC-05 recovery lead only. Output APIs: CPGenRandom, CryptGenRandom, SystemFunction036
- No observed link to key generation.
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 65534 snapshots scanned

## Loop behavior

- 1601 captured loops → **870 unique clusters** (compaction 0.54)
- largest cluster: **596× `crypto.xor_stream`**
- file ops: open 39,722 · read 34,452 · write 509,811 · delete 6254 · move 6252
- Incomplete I/O capture. Counts through checkpoint 78 only.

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
