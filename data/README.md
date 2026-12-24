# Corpus reports and sample traces

This directory contains records from the ransomware corpus study and the recovery studies. The benchmark, sample review, and cross-tool comparison are in [2_data](../2_data/README.md).

- [samples.csv](samples.csv) lists the SHA-256 digest and execution outcome of the 6,818 samples selected for the archived reports. For the 6,326 samples with captured evidence, `report` gives the matching directory.
- [reports](reports/) contains 7,096 `sample_view.json` summaries for the 6,326 samples that yielded captured evidence. Of these samples, 770 have separate 32-bit and 64-bit summaries. The summaries predate the current analyser, so analysing an older trace again can give different results.
- [sample_trace](sample_trace/) contains 13 ZIP archives with traces for the samples targeted by the [recovery tools](../recovery_tools/README.md). Each file name includes the sample's SHA-256 digest.

Complete report sets for the thirteen recovery studies are stored under `../recovery_tools/<family>/analysis_report/`.

Sample names in `samples.csv` apply only to `reports/` and `sample_trace/`. The [sample review](../2_data/case_review/README.md) numbers its samples separately, so the same name can refer to a different binary. Compare samples by SHA-256, not by name.

The release omits ransomware binaries and the full corpus of raw traces and memory snapshots.
