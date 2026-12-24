# TinyAES_CNG_AES_GCM.exe

- **Runtime:** 24.843 s · peak WSS 91.6 MB · 9 DLLs loaded
- **Recovery evidence** 2/7 predicates matched. This analysis does not validate file recovery.

## TL;DR

Cryptographic findings: AES (inferred), XOR rotate (candidate), XOR stream (candidate).  Key flow: 2 chain node(s), 1 sink(s), 0 RNG source(s).  59 loops → 53 unique behaviors.  2/7 predicates matched. This analysis does not validate file recovery.

## Cipher detection

Identified ciphers — AES

- **AES** (inferred) — Key expansion and in-place byte substitution share an indexed table in separate loops (static offsets, table contents unobserved). Key IDs none
  - Candidate only — Separate substitution and mixing patterns without a proven state link
- **XOR rotate** (candidate) — Loop rule xor_rotate. Key IDs none
- **XOR stream** (candidate) — Loop rule xor_stream. Key IDs none
- Repeated blocks 394, rejected spans 0, skipped decodes 1. Counts do not establish call order, key use or file attribution.
- Unassigned IDs ref-01

## Key flow

- chain: **2 nodes**, 2 edges, 0 src · 1 sinks · 1 embedded roots · depth 1
- Symmetric sinks without observed RNG ancestry **1/1** (1.00)
- residue tier: **NONE** (0 matches across 0 key-birth snapshots)
- byte signatures (verbatim ports of published recovery research): aeskeyfind=0 (Halderman 2008) · bcrypt_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · cryptoapi_rsa_blob=0 (0 public, 0 private, 0 of the private observations linked to exports) · avaddon_session=0 (Yuste 2021) · wanakiwi_prime=0 (Guinet 2017, 0 modulus candidate(s)) · 3 snapshots scanned

## Loop behavior

- 59 captured loops → **53 unique clusters** (compaction 0.90)
- largest cluster: **2× `counter.cmp_jb_walk`**
- file ops: open 16 · read 0 · write 12 · delete 0 · move 0

## Recovery cases — closest to passing

**Passed:** `RC-04 untraced_symmetric_key_root`, `RC-07 captured_symmetric_session_keys`

| case | name | blocked by |
|---|---|---|
| `RC-02` | per_run_rsa_keypair_in_heap | `residue_class_at_least`: residue=NONE, threshold=HIGH, matching signatures=[] |
| `RC-05` | observed_rng_output | `observed_rng_output`: 0 RNG attempt(s), no output observed |
| `RC-06` | decisive_cipher_artifact_captured | `decisive_cipher_artifact`: decisive artifacts=0: none |

## See also

- `_detail/case_study.md` — full per-loop breakdown, cluster table, complete RC matrix, cross-axis verdicts
- `_detail/analysis_report.json` — machine-readable, all evidence streams
- `_detail/behavior_profile.txt` — 5-stage narrative
