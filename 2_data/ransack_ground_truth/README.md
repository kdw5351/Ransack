# RANSACK benchmark traces and reports

Join the [trace manifest](manifest.csv) to the [benchmark paths](../ground_truth/manifest/paths-128-structural.csv) by `run_id`. The 128 runs include 114 standard paths and 14 cipher variant tests.

Each run has matching `trace_<run_id>` directories under [traces](traces/) and [result](result/). For example, the [CryptoAPI AES trace](traces/trace_plain_CryptoAPI_AES/) corresponds to this [report](result/trace_plain_CryptoAPI_AES/report.md). Suffixes such as `_encrypt`, `_bypass`, and `_hash` distinguish execution modes.

## Reading the results

- [full.csv](result/full.csv) and [full.json](result/full.json) use `report` paths relative to `result/`. Each result directory contains `report.md` and `_detail/analysis_report.json`.
- In the detailed JSON, `_meta.main_exe` and `_meta.trace_dir` are relative to [2_data](../). Identifiers such as `ref-01` are local to a run. Use `pe_sha256` to identify the binary.
- The [trace index](index.json) lists per-file SHA-256 digests. The manifest's file counts and `trace_bytes` describe the released files. `cache_bytes` records the size at capture time.
- The `results` digest in [full.provenance.json](result/full.provenance.json) identifies the released `full.json`. Historical report hashes refer to the original analysis.

## Anonymization

We masked VM user paths and host directories. To remove machine names and environment variables, we excluded 156 raw memory buffers (`crypto_*.bin`) and 26 snapshot logs (`key_residue_snapshots_*.jsonl`) across 26 paths.

The release retains loop and block records, public test values, and the original key-match decisions. Snapshot names in the reports refer to the original captures. The [table calculations](../README.md) use the saved reports. Repeating the memory analysis would require the omitted buffers.
