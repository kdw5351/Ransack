# TinyAES_CryptoAPI_AES.exe

- **Runtime:** 26.297 s · peak WSS 106.5 MB · 14 DLLs loaded
- **Recovery evidence** 4/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (supported), XOR rotate (candidate), XOR stream (candidate).  Key flow: 9 chain node(s), 3 sink(s), 1 RNG source(s).  60 loops → 54 unique behaviors.  4/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES

- **AES** (supported) — Key expansion and in-place byte substitution share an indexed table in separate loops (static offsets, table contents unobserved); AES schedule in this process; Import header CALG_AES_256; BCryptEncrypt input/output match (CBC). Key IDs S01, S02, B01, ref-02
  - Designation — AES-256 (supported, key schedule)
  - Designation — AES-256 (supported, import header)
  - Designation — AES-256-CBC (supported, input/output match)
  - Candidate only — Separate substitution and mixing patterns without a proven state link
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Repeated blocks 394, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.
- Unassigned IDs ref-01

## Key flow

- chain: **9 nodes**, 7 edges, 1 src · 3 sinks · 2 embedded roots · depth 2
- Symmetric sinks without observed RNG ancestry **3/3** (1.00)
- RNG attempts: 1, outputs: 1 (unknown status: 0), known direct bytes: 10
- RC-05 recovery lead only. Output APIs: SystemFunction036
- No observed link to key generation.
- residue tier: **HIGH** (0 matches across 0 key-birth snapshots)
  - promoted NONE -> HIGH by byte-signature scanners: aeskeyfind:2, plaintext_key_blob:1
- byte signatures (verbatim ports of published recovery research): aeskeyfind=2 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 8 snapshots scanned

## Loop behavior

- 60 captured loops → **54 unique clusters** (compaction 0.90)
- largest cluster: **2× `counter.cmp_jb_walk`**
- file ops: open 25 · read 0 · write 15 · delete 0 · move 0

## Recovery cases — closest to passing

**Passed:** `RC-04 untraced_symmetric_key_root`, `RC-05 observed_rng_output`, `RC-06 decisive_cipher_artifact_captured`, `RC-07 captured_symmetric_session_keys`

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=HIGH, threshold=HIGH, matching signatures=[] |
| `RC-03` | memory_residue_prime_scan_cryptoapi | `residue_class_at_least`: residue=HIGH, threshold=MID, matching signatures=[] |
| `RC-01` | rsa_private_blob_exported_full | `private_blob_exported`: private blobs bound to an export output=0 |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
