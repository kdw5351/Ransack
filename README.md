# Ransack

Ransack helps incident responders and researchers assess file recovery from a recorded Windows execution. The Pin tool captures cryptographic API calls, loops, repeated blocks, memory snapshots and file I/O counts. The offline analyser reports each identified algorithm, the evidence behind it and any associated key references.

Seven recovery cases (RC-01 through RC-07) indicate which retained artifacts merit further investigation. Establishing that a key belongs to a particular file and validating the recovered output require separate checks.

![Ransack pipeline](design.png)

## Check the included example

From the repository root, use Python 3.10 or later to analyse the [included trace](onHost/example_trace/). This example needs only the host dependencies.

```powershell
python -m pip install -r requirements.txt
python onHost/run.py onHost/example_trace
```

Compare `onHost/example_trace/_paper_report/README.md` with the [reference report](onHost/example_trace/expected/README.md). Timestamps and durations estimated from file modification times may vary.

## How To Use

### Build the collector

The Windows build uses the Intel Pin 3.31 Windows clang kit, LLVM (`clang-cl.exe` and `lld-link.exe`) and the Windows SDK. Place the complete Pin kit in `pin/` at the repository root. To use another location, supply `--pin-root`. Replace `{SDK_UM}` with the Windows SDK `Lib/<version>/um` directory containing both `x86` and `x64`.

```powershell
python onVM/ransomflow/build.py --sdk-um "{SDK_UM}"
```

Use `--llvm-bin` if LLVM is outside PATH and `--resource-dir` for a separate Clang resource directory. The build produces `ransomflow.dll` for x86 and `ransomflow_x64.dll` for x64 under `onVM/ransomflow/Build/`.

### Capture in an isolated Windows VM

Use a disposable VM you are authorised to operate. Disable shared folders, clipboard integration and unnecessary networking. Never run untrusted inputs on the analysis host.

Copy the complete `pin/` and `assets/` directories together with `onVM/run.ps1` and both DLLs into the same relative layout in the guest. From that root, replace `{PROGRAM}` with the path to an authorised program in the VM.

```powershell
.\onVM\run.ps1 -SampleExe "{PROGRAM}"
```

The launcher selects the matching architecture and writes `onVM/traces/trace_<name>/`. It preserves existing results. Use `-OutputDir` to choose a fresh parent directory. See the [capture settings and completion checks](onVM/README.md#runtime-contract).

### Analyse on the host

Transfer the complete `trace_<name>/` directory, including each `proc_<pid>/` subdirectory, to the host. Install the dependencies shown above. From the repository root, use either a single trace path or a directory containing multiple traces.

```powershell
python onHost/run.py "onHost/traces/trace_<name>"
python onHost/run.py --all onHost/traces --skip-done --out-mirror reports
```

Each trace receives intermediate results in `_analysis/` and a report bundle in `_paper_report/`. Open the bundle's `README.md` first. The [host guide](onHost/README.md) covers report fields, evidence limits and reuse of previous results.

## Repository contents

| Directory | Contents |
|---|---|
| [onVM](onVM/) | Windows collector source, build scripts and guest launcher. |
| [onHost](onHost/) | Offline analysis, reporting and an example with reference output. |
| [assets](assets/) | Six JSON catalogues and [rule provenance](assets/rule_evidence/). |
| [recovery_tools](recovery_tools/) | Family-specific recovery tools, analyst notes, historical results and small synthetic validation subsets for 13 families. |
| [2_data](2_data/README.md) | Ground-truth benchmark, RANSACK traces and reports, sample review, cross-tool comparison, and a script that reproduces Tables 4–6. |
| [data/samples.csv](data/samples.csv) | SHA-256 digests of the 6,818 samples selected for the archived reports. |
| [data/reports](data/reports/) | 7,096 historical summaries in 6,326 sample directories. Of those directories, 770 contain separate 32-bit and 64-bit summaries. |
| [data/sample_trace](data/sample_trace/) | 13 ZIP archives containing historical traces. |

The archived reports predate the current analyser. A sample with two architecture-specific summaries counts once at the sample level. Current results can differ when you analyse an older trace again.

The [recovery studies](recovery_tools/README.md) describe what each tool needed beyond the captured evidence. Twelve families used byte-for-byte comparison with retained originals. Makop used internal file-structure checks. The included synthetic subsets exercise the tools on a small selection of inputs. The original evaluation corpora are outside this release.

> [!CAUTION]
> Treat trace archives, extracted files and reports as sensitive. They may contain executable code fragments, memory contents, keys, plaintext and identifying file paths. Restrict access and review material before sharing it.
