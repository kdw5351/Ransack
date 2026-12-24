# RANSACK evaluation data

This release supports Tables 4–6. The benchmark covers 128 execution paths across 120 Windows binaries. The case review covers 32 traces from 20 ransomware samples.

| Directory | Contents |
|---|---|
| [ground_truth](ground_truth/README.md) | Benchmark sources, binaries, test inputs, and expected results |
| [ransack_ground_truth](ransack_ground_truth/README.md) | Benchmark traces and RANSACK reports indexed by `run_id` |
| [case_review](case_review/README.md) | Table 5 sample index, trace metadata, full reports, and review decisions |
| [compare](compare/README.md) | Observations, scoring criteria, and timing data for all five tools |

## Reproduce the tables

Run these commands from `2_data` with Python 3.10 or later. Only the standard library is required.

~~~sh
python -IB reproduce.py
python -IB reproduce.py --check
~~~

[reproduce.py](reproduce.py) reads the archived observations and review decisions. It writes six CSV files in `compare/` and the following six in `generated/`. The release omits these derived files.

| File | Contents |
|---|---|
| `table4.csv` | Family and operation true positives, control false positives, and primary key matches |
| `table5.csv` | The 29 scored claims from the sample review |
| `table6.csv` | Cross-tool results by implementation, family, and program modification |
| `attribution-128.csv` | Primary and auxiliary sites, evidence grades, and key matches for each path |
| `paired-changes.csv` | Changes between each modified path and its original, paired by `plan_id` |
| `times-120.csv` | Per-binary timings for each tool |

`--check` validates the inputs, recomputes all 12 files in memory, and compares any existing outputs byte for byte. It writes nothing. On a fresh checkout, it validates the inputs and computations without requiring generated files.

## Scope

The script reproduces the table counts from saved observations. It does not execute the binaries, rerun the tools, or repeat the manual review.

We masked local paths and identifiers and removed raw memory buffers and snapshot records. The benchmark retains public test values and loop and block records. The case review also omits code dumps and masks key bytes in reports. The release excludes ransomware executables, VM images, and PANDA recordings. Analyses that require the omitted memory or code cannot be repeated from these files alone.

## Licenses and attribution

The [project license](LICENSE) accompanies the original software. [Benchmark dependencies](ground_truth/README.md#manifests-and-sources) retain their own notices. The [capa attribution index](compare/capa/NOTICE.md) links each embedded rule to its upstream source and includes the [Apache 2.0 license](compare/capa/LICENSE.txt).
