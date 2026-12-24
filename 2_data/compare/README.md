# Cross-tool comparison

Table 6 compares YARA-X, capa, PayBreak, CipherTrace, and RANSACK across [128 benchmark paths](../ground_truth/manifest/paths-128-structural.csv). Follow the [reproduction instructions](../README.md) to regenerate the comparison from the archived observations.

## Scoring

[reviews.csv](reviews.csv) contains one decision for each `run_id` and `tool` pair, for a total of 640 rows. The `candidate_families` field separates multiple candidates with a vertical bar. The `reason` field records the basis for each decision.

| Decision | Meaning |
|---|---|
| `no_candidate` | The tool produced no candidate family. |
| `excluded` | No candidate met the evidence criteria. |
| `accepted` | The qualifying family appears in `accepted_family`. |

A family true positive requires a match to the expected family at the primary implementation. A finding confined to an auxiliary operation earns no credit. On a control path, any qualifying cipher family counts as a false positive. Key matches are scored separately.

[YARA-X](YARA-X/), [capa](capa/), [PayBreak](PayBreak/), and [CipherTrace](CipherTrace/) use the reviewed family and `role`. Accepted findings on paths with auxiliary operations must specify `primary` or `auxiliary`. Static findings apply to all modes of a binary. Reviewers assigned families to CipherTrace observations by inspecting the reported code locations. The script ignores `prior_score`.

For each valid, completed PayBreak measurement, zero `public_key_records` in `measured.json` means no primary key match. Otherwise the script reads `target` from the matching `run_id` in `verified.json`. Missing or duplicate verification records stop the calculation.

## RANSACK attribution

[reproduce.py](../reproduce.py) checks [full.json](../ransack_ground_truth/result/full.json) against each run's `_detail/analysis_report.json` and the review decisions. It derives the scores independently of the historical `implementation_tp` and `family_tp` fields.

1. Locate the primary implementation using `primary_evidence`, `primary_basis` for variant operations, or `location` for implementation-only findings.
2. Check tagged API calls, loop IDs in the target executable, or repeated-block offsets in the main image against the reported family. Missing or contradictory locations stop the calculation.
3. Count an operation true positive only when the operation record supports the family at that primary site. Score the primary key with `target` and retain `aux` separately.

[Axis evidence](axis-evidence.json) covers ten paths with auxiliary operations, six with AES and four with SHA-256. The script checks the v33 full report against the archived findings, grades, locations, and operations. It also checks the combined evidence and loop IDs from the two single-axis runs. For these paths, `no-loop` establishes the API site and `no-key-flow` the native site. When both roles appear, the script checks both locations.

In `generated/attribution-128.csv`, `report_grade` summarizes a family across the run and `primary_grade` applies to its primary site. The grades differ only for the original and UPX TinyAES paths with auxiliary CryptoAPI AES. The distinction leaves both true-positive counts and primary key matches unchanged.

## Generated files and identifiers

| File | Rows | Unit |
|---|---:|---|
| `yara-x.csv` | 480 | Binary and rule set |
| `capa.csv` | 120 | Binary |
| `paybreak.csv` | 128 | Execution path |
| `ciphertrace.csv` | 128 | Execution path |
| `ransack.csv` | 128 | Execution path |
| `result.csv` | 512 | Path and baseline tool |

Use `pe_sha256` to join static results and `run_id` for dynamic results. Eight binaries have two modes. Directory names combine `condition` with the executable stem, as in [noinline_CryptoPP_DES](PayBreak/noinline_CryptoPP_DES/measured.json). PayBreak's `trial_sha256` identifies the trial file. The `source`, `retry`, and `detail` paths are relative to this directory.

In `result.csv`, a score of 1 indicates a true positive for `metric=tp` or a false positive for `metric=control_fp`. The `primary` column gives the expected family.

## CipherTrace site review

To recover the 80 reviewed paths, select rows with `selected=1` from each binary's `site-review/benchmark-128.csv`. All rows qualify for 72 binaries, so that file also serves as `paths-80.csv`. Three binaries retain a separate `paths-80.csv` for the selected mode. The other 45 have no selected paths. The [review summary](CipherTrace/site-review-summary.json) records the hashes of the original aggregate files.

## Timing

Table 6 reports the arithmetic mean over 120 binaries. Count each static scan once per binary and sum the dynamic times across its modes. Use `elapsed_s` in each tool's CSV to avoid counting repeated `binary_seconds` values twice.

| Tool | Seconds per observation |
|---|---|
| YARA-X | Mean of six timed scans per rule set in `timing-samples.csv`. Table 6 uses `kionactf`. |
| capa | `elapsed_s` from the binary's `.status` file. |
| PayBreak | `wall_ms` in `measured.json` divided by 1,000. |
| CipherTrace | `capture_s + analysis_s`. Capture times include 125 measurements and three pilot estimates. The seven retried paths use the final analysis. The 80 follow-up replays for site review have separate `replay_s` values. |
| RANSACK | [Capture time](../ransack_ground_truth/manifest.csv) plus `host_elapsed_s` from [full.json](../ransack_ground_truth/result/full.json). This already accounts for `runtime_s`. |

## Source records

The [capa rule index](capa/NOTICE.md) identifies the 42 rules embedded in the 120 reports and links to their [license](capa/LICENSE.txt). All 33 UPX binaries produced the same [warning](capa/upx.stderr). The other 87 produced no standard error output. Two UUIDs in the CipherTrace logs are masked.
