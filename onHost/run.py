"""Analyse captured traces and generate Markdown and JSON reports.

Runs Stage 1 (main.py) then Stage 2 (report/generate.py) on the
given trace directory. Reanalyse raw inputs on every normal invocation.
Use --skip-done to reuse complete results if input names, sizes and
modification times are unchanged. Run without it after restoring timestamps.

Usage:
    python onHost/run.py <trace_dir> [--no-loop | --no-key-flow]
    python onHost/run.py --all <root>                  # every trace_* child
    python onHost/run.py --all <root> --skip-done      # reuse complete outputs
    python onHost/run.py --all <root> --out-mirror <dir>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from analysis.profiles import add_ablation_options, output_name

ANALYZE_MAIN = HERE / "main.py"
REPORT_GEN   = HERE / "report" / "generate.py"
_CACHE = "run-inputs-v26.sha256"


def _py() -> str:
    return sys.executable


# In quiet mode, preserve failed stage output on disk and stderr.
def _dump_captured(stage_name: str, trace: Path, r: subprocess.CompletedProcess, profile=None) -> None:
    log_dir = trace / output_name("_analysis", profile)
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / f"_{stage_name}.log"
        with log_path.open("wb") as fh:
            if r.stdout:
                fh.write(b"--- stdout ---\n")
                fh.write(r.stdout if isinstance(r.stdout, bytes) else r.stdout.encode("utf-8", "replace"))
            if r.stderr:
                fh.write(b"\n--- stderr ---\n")
                fh.write(r.stderr if isinstance(r.stderr, bytes) else r.stderr.encode("utf-8", "replace"))
    except OSError:
        log_path = None
    sys.stderr.write(f"[{stage_name}] FAILED rc={r.returncode} on {trace.name}\n")
    for label, blob in (("stdout", r.stdout), ("stderr", r.stderr)):
        if not blob:
            continue
        text = blob.decode("utf-8", "replace") if isinstance(blob, bytes) else blob
        tail = "\n".join(text.splitlines()[-40:])
        sys.stderr.write(f"--- {label} tail ---\n{tail}\n")
    if log_path:
        sys.stderr.write(f"(full output: {log_path})\n")
    sys.stderr.flush()


def stage1(trace: Path, verbose: bool = True, profile=None) -> int:
    if verbose:
        print(f"[stage 1] analyze -> {trace.name}", flush=True)
    t0 = time.perf_counter()
    cmd = [_py(), str(ANALYZE_MAIN), str(trace)]
    if profile:
        cmd.append("--" + profile)
    r = subprocess.run(cmd, capture_output=not verbose)
    if verbose:
        print(f"[stage 1] done in {time.perf_counter()-t0:.1f}s "
              f"(rc={r.returncode})", flush=True)
    if not verbose and r.returncode != 0:
        _dump_captured("stage1", trace, r, profile)
    return r.returncode


def stage2(trace: Path, mirror: Path | None, verbose: bool = True,
           defer_aggregate: bool = False, profile=None) -> int:
    cmd = [_py(), str(REPORT_GEN), "--one", str(trace)]
    if profile:
        cmd.append("--" + profile)
    if mirror:
        cmd += ["--out-mirror", str(mirror.parent if profile else mirror)]
        if defer_aggregate:
            cmd.append("--defer-aggregate")
    if verbose:
        print(f"[stage 2] report  -> {trace.name}", flush=True)
    t0 = time.perf_counter()
    r = subprocess.run(cmd, capture_output=not verbose)
    if verbose:
        print(f"[stage 2] done in {time.perf_counter()-t0:.1f}s "
              f"(rc={r.returncode})", flush=True)
    if not verbose and r.returncode != 0:
        _dump_captured("stage2", trace, r, profile)
    return r.returncode


def _input_stamp(trace: Path, profile=None) -> str | None:
    """Check flat collector files and analysis dependencies without reading payloads."""
    stamp = hashlib.sha256()
    if profile:
        stamp.update(profile.encode("ascii") + b"\0")
    try:
        # Only source packages recurse. Collector payloads keep their flat layout.
        packages = (HERE / "analysis", HERE / "report")
        sources = {p.parent for root in packages for p in root.rglob("*.py")}
        dirs = [trace, *sorted(p for p in trace.glob("proc_*") if p.name[5:].isdigit() and p.is_dir()),
                HERE, *sorted(sources.union(packages)), HERE.parent / "assets", HERE / "assets"]
        for directory in dirs:
            if not directory.is_dir():
                continue
            stamp.update(os.fsencode(directory.resolve()) + b"\0")
            with os.scandir(directory) as entries:
                records = []
                for entry in entries:
                    # The version-aware block digest covers the legacy CSV index.
                    if (entry.name in ("sample_view.json", "repeated_blocks.csv") or
                            not entry.name.endswith((".json", ".jsonl", ".bin", ".csv", ".py")) or
                            not entry.is_file()):
                        continue
                    info = entry.stat()
                    records.append((entry.name, info.st_size, info.st_mtime_ns))
            for record in sorted(records):
                stamp.update(repr(record).encode("utf-8") + b"\0")
        return stamp.hexdigest()
    except (OSError, ValueError):
        return None


def _analysis_stamp(summary: Path, inputs: str) -> str:
    """Bind the input snapshot to the successful stage 1 invocation."""
    info = summary.stat()
    return hashlib.sha256(f"{inputs}:{info.st_size}:{info.st_mtime_ns}".encode()).hexdigest()


def _complete_analysis(trace: Path, inputs: str | None = None, profile=None) -> bool:
    """main.py writes a partial summary even if one PID failed."""
    analysis = trace / output_name("_analysis", profile)
    summary = analysis / "summary.json"
    failed = analysis / "summary.failed.json"
    if not summary.is_file():
        return False
    try:
        inputs = inputs or _input_stamp(trace, profile)
        if not inputs or (analysis / _CACHE).read_text("ascii") != _analysis_stamp(summary, inputs):
            return False
        if failed.is_file() and failed.stat().st_mtime_ns >= summary.stat().st_mtime_ns:
            return False
        pids = {str(int(p.name[5:])): p for p in trace.glob("proc_*")
                if p.name[5:].isdigit() and p.is_dir()}
        from analysis.findings.algorithm_findings import VERSION
        from analysis.loaders import read_io_checkpoint
        from analysis.loop.repeated_blocks import content_digest
        data = json.loads(summary.read_text(encoding="utf-8"))
        if data.get("_meta", {}).get("ablation_profile") != profile:
            return False
        if data.get("_meta", {}).get("findings_version") != VERSION:
            return False
        cached = data.get("procs")
        if not pids or not isinstance(cached, dict) or pids.keys() != cached.keys():
            return False
        for pid, proc_dir in pids.items():
            detail = analysis / f"proc_{pid}" / "_detail" / "analysis_report.json"
            if (not detail.is_file() or not detail.stat().st_size
                    or detail.stat().st_mtime_ns > summary.stat().st_mtime_ns):
                return False
            # Interrupted runs can leave PID reports from different versions.
            report = json.loads(detail.read_bytes())
            if report.get("ablation_profile") != profile:
                return False
            if report.get("findings_version") != VERSION:
                return False
            if not isinstance(report.get("cryptographic_findings"), list):
                return False
            limits = report.get("stream_limits")
            streams = {"io_events", "images"}
            if profile != "no-key-flow":
                streams.update(("crypto_events", "key_residue_snapshots"))
            if (not isinstance(limits, dict)
                    or not streams <= limits.keys()
                    or any(not isinstance(s, dict) or s.get("partial") is not False
                           or s.get("limit_reached") is not False for s in limits.values())):
                return False
            _, checkpoint = read_io_checkpoint(proc_dir)
            stored = limits["io_events"]
            if (checkpoint != cached[pid].get("io_checkpoint")
                    or checkpoint != (stored if stored.get("format") == "io_summary_v1" else None)
                    or (checkpoint and checkpoint["partial"])):
                return False
            digest = None if profile == "no-loop" else content_digest(proc_dir)
            if digest == "invalid":
                return False
            for record in (cached[pid], report):
                repeated = record.get("repeated_blocks")
                if digest is None:
                    if repeated is not None:
                        return False
                elif (not isinstance(repeated, dict) or repeated.get("status") != "ok"
                      or repeated.get("content_sha256") != digest):
                    return False
        return True
    except (OSError, ValueError, AttributeError, TypeError, KeyError, RecursionError):
        return False


def _reports_ready(directory: Path, since: int, source: Path | None = None, profile=None) -> bool:
    """Do not reuse a partial bundle or reports from before the last analysis."""
    for name in ("README.md", "flow_report.md", "report.md", "unified_report.md",
                 "sample_view.json"):
        path = directory / name
        try:
            info = path.stat()
        except OSError:
            return False
        if not path.is_file() or not info.st_size or info.st_mtime_ns < since:
            return False
    from analysis.findings.algorithm_findings import VERSION
    from report.schema import REPORT_SEMANTICS
    try:
        view = json.loads((directory / "sample_view.json").read_bytes())
        if view.get("ablation_profile") != profile:
            return False
        if source is not None:
            if Path(view["trace_root"]).resolve() != source.resolve() or view["session_id"] != source.name:
                return False
            local = source / output_name("_paper_report", profile)
            if local.resolve() != directory.resolve():
                for name in ("README.md", "flow_report.md", "report.md", "unified_report.md",
                             "sample_view.json"):
                    if (directory / name).read_bytes() != (local / name).read_bytes():
                        return False
        return (view.get("report_semantics") == REPORT_SEMANTICS
                and view.get("findings_version") == VERSION
                and isinstance(view.get("cryptographic_findings"), list)
                and "loops_crypto_all" in view["totals"]
                and "target_key_match" in view["paper_metrics"])
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return False


def process_one(trace: Path, mirror: Path | None = None,
                skip_done: bool = False, verbose: bool = True,
                defer_aggregate: bool = False, profile=None) -> bool:
    if not trace.is_dir():
        print(f"  not a directory: {trace}", file=sys.stderr)
        return False
    summary = trace / output_name("_analysis", profile) / "summary.json"
    inputs = _input_stamp(trace, profile)
    if skip_done and inputs and _complete_analysis(trace, inputs, profile):
        targets = [trace / output_name("_paper_report", profile)]
        if mirror is not None:
            targets.append(mirror / trace.name / output_name("_paper_report", profile))
        since = summary.stat().st_mtime_ns
        if all(_reports_ready(directory, since, trace, profile) for directory in targets):
            if verbose:
                print(f"  skip (done): {trace.name}", flush=True)
            return True
        if verbose:
            print(f"[stage 1] skipped (already analysed): {trace.name}", flush=True)
    else:
        if stage1(trace, verbose, profile) != 0:
            return False
        if inputs and summary.is_file():
            try:
                (summary.parent / _CACHE).write_text(_analysis_stamp(summary, inputs), encoding="ascii")
            except OSError:
                # A missing or interrupted marker disables reuse, not report generation.
                pass
    return stage2(trace, mirror, verbose, defer_aggregate, profile) == 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("trace", nargs="?", help="One captured trace directory.")
    ap.add_argument("--all", metavar="ROOT", help="Process all trace_* directories under ROOT.")
    ap.add_argument("--out-mirror", metavar="DIR", help="Copy reports to DIR and aggregate batch results.")
    ap.add_argument("--skip-done", action="store_true",
                    help="Reuse complete outputs with unchanged input metadata. By default rerun both stages.")
    ap.add_argument("--quiet", action="store_true", help="Suppress stage output on success.")
    add_ablation_options(ap)
    args = ap.parse_args()
    profile = args.ablation_profile

    if bool(args.trace) == bool(args.all):
        if args.trace and args.all:
            ap.error("specify either a positional <trace> OR --all <root>, not both")
        else:
            ap.error("specify a positional <trace> directory or --all <root>")

    mirror = Path(args.out_mirror) if args.out_mirror else None
    if mirror and profile:
        mirror = mirror / profile
    if mirror: mirror.mkdir(parents=True, exist_ok=True)
    verbose = not args.quiet

    if args.trace:
        sys.exit(0 if process_one(Path(args.trace), mirror, args.skip_done,
                                  verbose, profile=profile) else 1)

    root = Path(args.all)
    if not root.is_dir():
        print(f"root not a directory: {root}", file=sys.stderr); sys.exit(2)
    traces = sorted([p for p in root.iterdir()
                     if p.is_dir() and p.name.startswith("trace_")])
    if not traces:
        print(f"no trace_* under {root}", file=sys.stderr); sys.exit(3)
    total, ok = len(traces), 0
    t0 = time.perf_counter()
    if mirror:
        # Aggregate successful runs and valid cache hits from this batch.
        from report.generate import aggregate, existing_result
        results = []
    for i, t in enumerate(traces, 1):
        print(f"\n==== [{i}/{total}] {t.name} ====", flush=True)
        success = process_one(t, mirror, args.skip_done, verbose,
                              defer_aggregate=mirror is not None, profile=profile)
        if mirror:
            row = (existing_result(t, profile) if success else
                   dict(trace=t.name, trace_root=str(t), status="failed",
                        reason="analysis or report generation failed"))
            results.append(row)
            if success and row["status"] != "ok":
                print(f"{t.name}: {row['reason']}", file=sys.stderr)
                success = False
        if success:
            ok += 1
    if mirror:
        aggregate(results, mirror, profile)
        print(f"Aggregate written to {mirror / 'paper_aggregate.md'}")
    print(f"\n==== DONE: {ok}/{total} in {time.perf_counter()-t0:.0f}s ====")
    sys.exit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
