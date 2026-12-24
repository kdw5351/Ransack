# Host-side analysis

The host reads a recorded execution and produces an evidence report for each trace. The [root guide](../README.md#check-the-included-example) covers the Python dependencies and the included example.

## Source layout

`analysis/analyze_trace.py` runs one process. `analysis/loaders.py` reads its trace and
`analysis/profiles.py` defines the ablation switches. The pipeline uses these packages.

| Package under `analysis/` | Responsibility |
|---|---|
| `common/` | Catalogs, algorithm names and file I/O summaries |
| `loop/` | Loop and repeated-block analysis |
| `loop/instructions/` | Disassembly, control paths and local value flow |
| `loop/calls/` | Evidence across observed calls |
| `loop/verifiers/` | Structural checks for instruction patterns |
| `key_flow/` | API events, handle lifetimes, memory and key evidence |
| `cross_axis/` | Local corroboration and process-level file correlation |
| `findings/` | Algorithm findings, recovery cases and per-process reports |

The JSON catalogs live in [assets](../assets/). The top-level `report/` package
combines process reports and renders the trace and batch summaries.

## Analyse traces

Run these commands from the repository root. The first analyses one trace. The second analyses the immediate `trace_*` subdirectories of a directory and writes a second copy of each report bundle under `reports/`.

```powershell
python onHost/run.py onHost/example_trace
python onHost/run.py --all onHost/traces --skip-done --out-mirror reports
```

Use the directory containing the `proc_<pid>/` directories as the input. Extract archived traces in a controlled workspace first. The analyser writes results into the trace directory, so keep a separate original when preserving evidence.

| Option | Behaviour |
|---|---|
| `<trace_dir>` | Analyse a single trace. |
| `--all <root>` | Analyse each immediate `trace_*` directory under the root. |
| `--out-mirror <dir>` | Copy each report bundle to `<dir>/<trace>/_paper_report/`. In batch mode the mirror also receives `paper_aggregate.md`. |
| `--skip-done` | Reuse complete, compatible results with matching input metadata. Reanalyse partial and capped streams. |
| `--quiet` | Suppress normal stage output and retain failure logs. |
| `--no-loop` | Keep cryptographic API events, memory evidence and key flow. Skip loop dumps and repeated blocks. |
| `--no-key-flow` | Keep loop dumps, repeated blocks and code constants. Skip cryptographic API events, memory evidence and the key graph. |

Use either switch for an ablation. Omit both for the full analysis. All three runs read the same file I/O. Both ablations disable cross-axis corroboration. Treat measurements from a disabled channel as unavailable.

```powershell
python onHost/run.py onHost/example_trace --no-loop
python onHost/run.py onHost/example_trace --no-key-flow
```

Each ablation appends its switch name to the output directories, for example `_analysis-no-loop/` and `_paper_report-no-loop/`. Mirrored ablations use a separate `no-loop/` or `no-key-flow/` subdirectory. Cached reports from different runs are kept separate.

By default, `run.py` analyses the input again. The cache checks file paths, sizes and modification times. Omit `--skip-done` if an edit could preserve all three. The `partial_inputs` entries in `sample_view.json` identify affected streams by process. Check `partial` for known damage and `limit_reached` for a capacity boundary.

## Read the output

`main.py` writes `_analysis/summary.json` and per-process details under `_analysis/proc_<pid>/_detail/`. `report/generate.py` builds the following files in `_paper_report/`.

| File | Contents |
|---|---|
| `README.md` | Index, findings and validation status. |
| `unified_report.md` | Overview of the execution and its evidence. |
| `flow_report.md` | Relationships between cryptographic operations, keys and loops. |
| `report.md` | Recovery cases and supporting observations. |
| `sample_view.json` | Machine-readable findings, key references and process-level observations. |

A failed analysis stops report generation for that trace. In quiet mode, inspect `_analysis/_stage1.log` or `_analysis/_stage2.log`. Reports can contain key material, memory excerpts and local paths. Review them before sharing.

## Identify algorithms

The inventory preserves the evidence for each algorithm in `cryptographic_findings`. The fields `identified_ciphers` and `identified_hashes` list distinct families. `identified_algorithms` combines the two. A family can have multiple supporting sites in the same trace.

Use `operation_ciphers` for families with operation evidence. `code_only_ciphers` covers implementations with no operation evidence, even when setup was also observed. `material_only_ciphers` covers setup or material alone. The inclusive inventory preserves all three. Matching a benchmark's primary operation additionally requires attribution to the intended path.

`loop_attempts` counts snapshot records. `loop_count` and `loops_total` count usable snapshots. Incomplete copies and invalid or missing bytes have separate counts. A legacy record with consistent bytes can contribute without an explicit completion flag.

- **API evidence.** The analyser distinguishes attempted calls, provider selections and effective operations. Known failures, size queries and metadata-only updates cannot identify an algorithm by themselves. A named CNG digest requires a successful provider open, hash creation and finalisation along the same live handle chain. A digest length alone leaves the family unknown.
- **Loop evidence.** Pattern matches propose candidate sites. A round finding requires valid code and a reachable path from the loop header to a returning branch. Structural checks examine state updates and data dependencies. Cross-loop inference requires compatible thread and image metadata. An unrelated API call in the same process cannot assign its family to a loop.
- **AES table lookups.** Both loop and repeated-block analysis require a local dependency from table lookups to XOR calculations. A store followed by independent XOR instructions cannot establish a round. The check covers the observed local path and cannot prove a whole-program dependency.
- **AES instructions.** Follow state definitions through the final round and its output. Reloading a key from an unchanged location does not advance the key schedule.
- **Repeated blocks.** Version 4 stores the summary and per-block index in `blocks_1.json`. Keep it and `blocks_1.bin` in the process directory. The reader checks offsets, sizes, image identities, counts and decoded instructions. The suffix is the per-process file sequence. The reader also accepts one older pair named `repeated_blocks.{json,bin}`. It reads versions 1-3 using the original CSV alongside JSON and BIN. Versions 3 and 4 cover multiple images and anonymous code on x86 and x64. Traces without this stream are still supported. Adjacency and equal counts alone cannot establish execution order.
- **Code presence.** A complete cipher implementation in a captured code window can identify the family even when the observed path does not cover the implementation. `code_only_ciphers` records these cases. A key schedule alone cannot establish a cipher transformation. AES decryption instructions can identify AES without establishing that encryption occurred.

For AES round sequences in a code window, the analyser checks for a consistent control-flow path and round-key progression. The check cannot reconstruct dynamic register values.

Each family counts once per trace in `algorithm_counts`. The aggregate also reports `code_only_cipher_counts`. Individual findings remain available for inspection.

## Interpret keys and file activity

`key_references` associates candidate material with its origin. `tagged_uses` records observed uses within a compatible session and handle lifetime. An observed use can survive even when the cipher remains unknown. `unassigned_key_refs` lists references without an established algorithm association. The size-based possibilities in `family_candidates` remain hints, even when the list contains a single family.

Mode setup associates a CBC, CTR or ECB context with an existing cipher object. Initial vectors and counters cannot supply key candidates. The analyser rejects conflicting process, thread or session metadata and short copies. Legacy snapshots require an unambiguous association with the recorded event.

For an unresolved CNG key, the analyser can compare captured input and output from one unambiguous generation and encryption pair. The check requires matching tags, handle lifetime, thread, addresses, lengths and ordered snapshots. A unique match can identify AES or 3DES. `operation_check` records the pattern and supporting observations. This check does not establish authentication or bind a key to a file.

The analyser reads the latest valid cumulative I/O checkpoint for each process. A partial checkpoint remains marked incomplete. Older traces may use individual events. Mixing raw and aggregate I/O in the same process is rejected. Counts describe API entries and can include several layers for a single file operation.

A process satisfies `correlated` when a file read or write coincides with an effective encryption API event or a supported or inferred cipher observation. A raw loop-rule match, code presence alone and standalone key material are insufficient. `broad_correlated` also retains leads from key material and the first three loop-rule matches, including XOR patterns. `correlation_evidence` records the reasons for each process. Neither screen establishes a causal link to a file. Keep historical cohorts fixed by their saved identifiers when comparing versions.

## Interpret recovery cases

The analyser checks seven combinations of evidence. Use a match to decide what to verify next. The `unverified_hints` counts include incomplete structures and possible wrapping inputs. These observations alone cannot establish key evidence.

The analyser evaluates each case within one process. Each matched ID counts once per trace. The `recovery.process_matches` map lists the matching IDs for each PID of a multi-process trace. `rc_with_write` requires a match and a write in the same process. The detailed graph, residue and loop examples still refer to `detail_process`.

Per-trace totals deduplicate symmetric key values across processes and sum process-local sinks. The ancestry ratio divides the total number of eligible tags without observed RNG ancestry by all eligible tags. If there are none, it is null. `detail_totals` describes only the process shown in the graph.

The `rng` object reports API attempts, observed outputs, return-status coverage and source-to-key-generation pairs. The counters `failed_calls`, `invalid_length_calls` and `unobserved_calls` separate failed attempts, invalid lengths and other missing outputs. Older events can lack return status. A source can reach several key-generation tags within one session. The report lists up to four example pairs per process. The `direct_bytes` total sums known source lengths and excludes delegated outputs to avoid counting them twice. An older report with only call counts cannot establish output. Reanalyse its trace to apply the current predicate.

Direction-specific encryption totals count observed calls across API layers, including attempts that failed. Multiple calls can belong to one operation. Graph depth covers the full key-flow graph.

| Case | Evidence to examine |
|---|---|
| RC-01 | A validated RSA private blob linked to an export output. A recorded failure disqualifies the call. Older traces may omit return status. |
| RC-02 | A validated RSA private structure or a factor consistent with an observed modulus. |
| RC-03 | CryptoAPI activity and residue suitable for checking candidate RSA factors. |
| RC-04 | At least 80% of distinct, valid symmetric sink tags lack observed RNG ancestry. A key candidate or an untraced root with no observed generation or import must also be present. This is a lead about missing ancestry. |
| RC-05 | A random output was observed. Review any connection to key generation. This lead alone establishes neither predictability nor a key match. |
| RC-06 | A distinctive cipher constant, a key-residue signature or a constant corroborated by a matching round pattern. |
| RC-07 | A complete symmetric-key candidate, an observed cipher operation and metadata in the same process. Check tagged uses separately to establish a connection. |

A missing observation can reflect a capture gap. A match establishes only that the recorded evidence met the case criteria. File validation remains unassessed until a separate recovery procedure checks the output. The [family-specific tools](../recovery_tools/README.md) document examples and their additional requirements.
