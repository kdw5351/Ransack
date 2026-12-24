# BlackHole_24.exe

- **Runtime:** ? s · peak WSS ? · 73 DLLs loaded
- **Recovery evidence** 1/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), Hash operation (supported), MD5 (supported), RSA (candidate), TEA (inferred), XOR stream (candidate).  Key flow: 10 chain node(s), 0 sink(s), 1 RNG source(s).  488 loops → 402 unique behaviors.  1/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES, TEA
Implementation only, execution unverified — TEA

- **AES** (inferred) — Four word tables with byte-lane extraction and XOR mixing. Key IDs none
- **Hash operation** (supported) — Hash API observed, digest family not specified. Key IDs none
- **MD5** (supported) — CNG provider and completed hash: MD5. Key IDs none
- **RSA** (candidate) — Constant: openssl_rsa_no_padding; Constant: openssl_rsa_pkcs1_pss_padding. Key IDs none
- **TEA** (inferred) — TEA-like (reordered) forward core. Two linked updates, common sum, altered addition and XOR order with four distinct operands. Location: library.unknown.; XETA-like forward core. Two linked updates, common sum, state and sum XOR before indexed addition. Location: library.unknown.; TEA-like (reordered) reverse core. Two linked updates, common sum, altered addition and XOR order with four distinct operands. Location: library.unknown.; XETA-like reverse core. Two linked updates, common sum, state and sum XOR before indexed addition. Location: library.unknown.. Key IDs none
  - Structure only. Use in an operation is unverified.
  - Designation — TEA-like (reordered) (inferred, round core)
  - Designation — XETA-like (inferred, round core)
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none

Byte-constant hits: `RSA::openssl_rsa_no_padding` ×1, `RSA::openssl_rsa_pkcs1_pss_padding` ×1

## Key flow

- chain: **10 nodes**, 9 edges, 1 src · 0 sinks · 3 embedded roots · depth 2
- RNG attempts: 1, outputs: 1 (unknown status: 0), known direct bytes: 10
- RC-05 recovery lead only. Output APIs: SystemFunction036
- No observed link to key generation.
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 1 snapshots scanned

## Loop behavior

- 488 captured loops → **402 unique clusters** (compaction 0.82)
- largest cluster: **14× `unknown.utility`**
- file ops: open 877 · read 20 · write 21 · delete 0 · move 0
- Incomplete I/O capture. Counts through checkpoint 16 only.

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
