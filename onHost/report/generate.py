"""Per-trace and corpus-level generator.

Usage:
    python generate.py --one  <trace_root>\trace_<name>
    python generate.py --all  <trace_root>  --out-mirror  <paper_output_root>

For each trace_* folder this writes a self-contained subfolder:
    <trace>/_paper_report/
        ├── README.md          (index pointing at the other four files)
        ├── flow_report.md     (10-stage key/cipher/loop flow)
        ├── report.md          (per-sample metrics + RC-01..07 checklist)
        ├── unified_report.md  (consolidated view)
        └── sample_view.json   (raw adapter view used by all writers)

If --out-mirror is set, the same _paper_report subfolder is also mirrored to
    <out-mirror>/<trace>/_paper_report/...
so the dataset can be browsed at the mirror location.

It additionally writes a corpus-level aggregate file at:
    <out-mirror>/paper_aggregate.json
    <out-mirror>/paper_aggregate.md
    <out-mirror>/per_sample_index.json

Legacy files (flow_report.md / report.md / unified_report.md / sample_view.json
written at the trace root by older versions of this script) are automatically
moved into _paper_report when they are encountered, so re-running the generator
silently cleans up the previous layout.
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import traceback
from collections import Counter
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "report"

if "." in __package__:
    from ..analysis.findings import algorithm_findings
    from ..analysis.profiles import add_ablation_options, output_name
else:
    from analysis.findings import algorithm_findings
    from analysis.profiles import add_ablation_options, output_name

from .schema import REPORT_SEMANTICS, _summary_version, adapt, load_analysis_report
from .writers import finding_table, write_flow_report, write_paper_report, write_unified_report


def _maybe_load_dll_roles() -> dict | None:
    # Check both repository and bundled asset layouts.
    here = Path(__file__).resolve()
    candidates = [
        here.parent.parent.parent / "assets" / "dll_roles.json",
        here.parent.parent / "assets" / "dll_roles.json",
    ]
    cat = next((p for p in candidates if p.exists()), None)
    if cat is None:
        return None
    try:
        with cat.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and "roles" in data and isinstance(data["roles"], dict):
            return {k: v for k, v in data["roles"].items()
                    if isinstance(v, str) and not k.startswith("_comment")}
        if isinstance(data, dict) and "by_dll" in data:
            return data["by_dll"]
        if isinstance(data, dict):
            return data
    except Exception:
        return None
    return None


REPORT_SUBDIR = "_paper_report"
REPORT_FILES = ("flow_report.md", "report.md", "unified_report.md",
                "sample_view.json", "README.md")


def _build_readme(view: dict) -> str:
    rec = view["recovery"]
    pm = view["paper_metrics"]
    return "\n".join([
        f"# `{view['session_id']}` — paper report index",
        "",
        f"- **family**: `{view['family']}`",
        f"- **execution_quality**: `{view['execution_quality']}`",
        f"- **recovery tier**: `{rec['tier']}` "
        f"({rec['passed_count']}/{rec['total_cases']} RC cases passed)",
        f"- **RNG output observed** `{pm['rng_observed']}` · "
        f"Key-generation link `{pm['rng_linked_to_keygen']}`",
        *(["- **Input warning** Partial or capped streams. See sample_view.json."] if view["partial_inputs"] else []),
        f"- **File validation** `{rec['validation_status']}`",
        f"- **per-sample metrics**: Key candidate=`{pm['key_candidate']}` · "
        f"Tagged use=`{pm['key_linked_use']}` · Target match=`{pm['target_key_match']}` · "
        f"RC with write API=`{pm['rc_with_write']}` · "
        f"Cipher loop label=`{pm['loop_recovery']}`",
        "",
        "## Cryptographic findings",
        "",
        *finding_table(view),
        "",
        "## Files in this folder",
        "",
        "| file | what it contains |",
        "|---|---|",
        "| [flow_report.md](flow_report.md) | 10-stage key/cipher/loop flow "
        "(Stage 1 identity → Stage 10 Mermaid diagram). |",
        "| [report.md](report.md) | Per-sample verdict + RC-01..07 strict-case checklist "
        "+ §10 evidence by algorithm, loop iterations and file I/O. |",
        "| [unified_report.md](unified_report.md) | Consolidated single-page view: identity, recovery verdict, "
        "API trace, file ops, loop categories, top-10 scored loops, references. |",
        "| [sample_view.json](sample_view.json) | Raw flattened view emitted by the adapter — "
        "every value rendered into the three reports lives here. The corpus aggregator (`paper_aggregate.md`) "
        "reads these JSONs across all traces. |",
        "| README.md | this index. |",
        "",
        f"_Generated by `report.generate` on {view['generated_at']}._",
        "",
    ])


def _cleanup_legacy_root_files(trace_root: Path, subdir: Path) -> int:
    """Move any pre-existing report files left at the trace root into the
    new _paper_report subdir, so re-running silently fixes the old layout."""
    moved = 0
    for name in REPORT_FILES:
        legacy = trace_root / name
        if legacy.exists() and legacy.is_file():
            target = subdir / name
            try:
                if target.exists():
                    legacy.unlink()
                else:
                    legacy.replace(target)
                moved += 1
            except Exception:
                continue
    return moved


def process_trace(trace_root: Path, dll_roles: dict | None,
                  mirror_root: Path | None = None, profile=None) -> dict:
    ar, ar_path, err = load_analysis_report(trace_root, profile)
    result = {
        "trace": trace_root.name,
        "trace_root": str(trace_root),
        "analysis_report_path": str(ar_path) if ar_path else None,
        "status": "ok" if ar else "skipped",
        "reason": err,
    }
    if not ar:
        return result

    try:
        view = adapt(ar, trace_root, dll_roles=dll_roles)
        view["analysis_report_path"] = result["analysis_report_path"]
    except Exception as ex:
        result.update(status="error", reason=f"adapt: {ex}",
                      traceback=traceback.format_exc())
        return result

    writes_targets: list[Path] = [trace_root / output_name(REPORT_SUBDIR, profile)]
    if mirror_root is not None:
        writes_targets.append(mirror_root / trace_root.name / output_name(REPORT_SUBDIR, profile))

    for target in writes_targets:
        try:
            target.mkdir(parents=True, exist_ok=True)
            if not profile:
                _cleanup_legacy_root_files(target.parent, target)
            heading = (f"**Analysis profile** `{profile}`\n\n"
                       "Counts for the disabled axis are unmeasured.\n\n") if profile else ""
            (target / "flow_report.md").write_text(heading + write_flow_report(view), encoding="utf-8")
            (target / "report.md").write_text(heading + write_paper_report(view), encoding="utf-8")
            (target / "unified_report.md").write_text(heading + write_unified_report(view), encoding="utf-8")
            (target / "sample_view.json").write_text(json.dumps(view, indent=2, ensure_ascii=False),
                                                    encoding="utf-8")
            (target / "README.md").write_text(heading + _build_readme(view), encoding="utf-8")
        except Exception as ex:
            result.update(status="write_error", reason=f"write {target}: {ex}")
            return result

    return _index_row(trace_root, view)


def _index_row(trace_root: Path, view: dict) -> dict:
    """Keep the small corpus row separate from the full per-trace report."""
    return dict(
        trace=trace_root.name,
        trace_root=str(trace_root),
        analysis_report_path=view.get("analysis_report_path"),
        status="ok",
        reason=None,
        family=view["family"],
        execution_quality=view["execution_quality"],
        correlated=view.get("correlated"),
        broad_correlated=view.get("broad_correlated"),
        rec_tier=view["recovery"]["tier"],
        rec_validated=view["recovery"]["validated"],
        validation_status=view["recovery"]["validation_status"],
        detail_process=view.get("detail_process"),
        rc_processes=view["recovery"]["process_matches"],
        partial_input=bool(view["partial_inputs"]),
        rc_with_write=view["paper_metrics"]["rc_with_write"],
        encryption_api_attempts=view["encryption_api_attempts"],
        report_semantics=view["report_semantics"],
        rec_passed=view["recovery"]["passed_count"],
        passed_case_ids=[c["case_id"] for c in view["recovery"]["passed_cases"]],
        **algorithm_findings.family_sets(view),
        findings_version=view.get("findings_version"),
        cryptographic_findings=[
            {k: finding[k] for k in ("algorithm", "kind", "status", "family",
                                     "scope", "component", "loop_ids", "process",
                                     "repeated_block_sites", "material_only", "structural_only",
                                     "helper_evidence", "variant_hints", "variants", "parameter_note",
                                     "variant_evidence", "candidate_sites", "table_contents", "table_basis")
             if k in finding and (k != "loop_ids" or finding["kind"] == "implementation")}
            for finding in view["cryptographic_findings"]
        ],
        loops_total=view["totals"]["loops_total"],
        loops_crypto=view["totals"]["loops_crypto_all"],
        valid_snapshots=view["totals"]["valid_snapshots"],
        incomplete_snapshots=view["totals"]["incomplete_snapshots"],
        invalid_snapshots=view["totals"]["invalid_snapshots"],
        legacy_snapshots=view["totals"]["legacy_snapshots"],
        loops_crypto_all=view["totals"]["loops_crypto_all"],
        rng_calls=view["totals"]["rng_calls"],
        rng_legacy=view["rng"]["legacy"],
        rng_output_calls=view["rng"]["output_calls"],
        rng_failed_calls=view["rng"].get("failed_calls"),
        rng_unobserved_calls=view["rng"].get("unobserved_calls"),
        rng_invalid_length_calls=view["rng"].get("invalid_length_calls"),
        rng_direct_bytes=view["rng"]["direct_bytes"],
        rng_keygen_paths=view["rng"]["keygen_paths"],
        rng_linked_to_keygen=view["paper_metrics"]["rng_linked_to_keygen"],
        sym_encrypt_calls=view["totals"]["sym_encrypt_calls"],
        writes=view["totals"]["writes"],
        reads=view["totals"]["reads"],
        deletes=view["totals"]["deletes"],
        moves=view["totals"]["moves"],
        sym_keys_unique=view["totals"]["sym_keys_unique"],
        asym_blobs=view["totals"]["asym_blobs"],
        sink_count=view["totals"]["sink_count"],
        embedded_root_count=view["totals"]["embedded_root_count"],
        hardcoded_key_ratio=view["totals"]["hardcoded_key_ratio"],
        residue_class=view["residue"]["class"],
        residue_matches=view["residue"]["total_matches"],
        key_detection=view["paper_metrics"]["key_detection"],
        rng_observed=view["paper_metrics"]["rng_observed"],
        material_observed=view["paper_metrics"]["material_observed"],
        key_candidate=view["paper_metrics"]["key_candidate"],
        key_linked_use=view["paper_metrics"]["key_linked_use"],
        target_key_match=view["paper_metrics"]["target_key_match"],
        file_recoverable=view["paper_metrics"]["file_recoverable"],
        loop_recovery=view["paper_metrics"]["loop_recovery"],
        runtime_sec=view.get("runtime_sec"),
        cross_axis=view["cross_axis"],
        coverage_notes=view.get("coverage_notes") or [],
    )


def existing_result(trace_root: Path, profile=None) -> dict:
    """Index a completed trace without rewriting it, including with --skip-done."""
    path = trace_root / output_name(REPORT_SUBDIR, profile) / "sample_view.json"
    try:
        inputs = {p.name for p in trace_root.glob("proc_*")
                  if p.is_dir() and p.name[5:].isdigit()}
        version = _summary_version(trace_root, inputs, profile)
        summary = trace_root / output_name("_analysis", profile) / "summary.json"
        view = json.loads(path.read_text(encoding="utf-8"))
        if view.get("ablation_profile") != profile:
            raise ValueError("report profile mismatch")
        if (view.get("report_semantics") != REPORT_SEMANTICS
                or view.get("findings_version") != algorithm_findings.VERSION
                or version != view.get("findings_version")
                or view.get("partial_inputs") or "rng" not in view
                or (summary.is_file() and path.stat().st_mtime_ns < summary.stat().st_mtime_ns)
                or "loops_crypto_all" not in view["totals"]
                or not isinstance(view.get("cryptographic_findings"), list)
                or "target_key_match" not in view.get("paper_metrics", {})):
            # Rebuild legacy views before counting families and full loop totals.
            ar, ar_path, error = load_analysis_report(trace_root, profile)
            if not ar:
                raise ValueError(error or "no analysis for legacy report")
            view = adapt(ar, trace_root, dll_roles=_maybe_load_dll_roles())
            view["analysis_report_path"] = str(ar_path)
        return _index_row(trace_root, view)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as ex:
        return dict(trace=trace_root.name, trace_root=str(trace_root),
                    status="index_error", reason=str(ex))


def aggregate(results: list[dict], out_dir: Path, profile=None) -> dict:
    ok = [r for r in results if r.get("status") == "ok"]

    funnel = Counter()
    for r in ok:
        funnel[r["execution_quality"]] += 1
    for r in results:
        if r.get("status") != "ok":
            funnel[f"skipped:{r.get('reason') or 'unknown'}"] += 1

    rc_match = Counter()
    for r in ok:
        for cid in set(r["passed_case_ids"]):
            if cid:
                rc_match["RC-05-legacy" if cid == "RC-05" and r.get("rng_legacy") else cid] += 1

    loop_axis = {"crypto": 0, "non_crypto": 0}
    families = Counter()
    algorithm_counts = Counter()
    code_only_counts = Counter()
    operation_counts = Counter()
    material_only_counts = Counter()
    raw_counts = Counter()
    status_counts = {}
    raw_status_counts = {}
    tier_dist = Counter()
    for r in ok:
        families[r["family"]] += 1
        # Count each family once per trace.
        findings = r["cryptographic_findings"]
        families_in_trace = algorithm_findings.family_sets(r)
        identified = set(families_in_trace["identified_algorithms"])
        algorithm_counts.update(identified)
        code_only_counts.update(families_in_trace["code_only_ciphers"])
        operation_counts.update(families_in_trace["operation_ciphers"])
        material_only_counts.update(families_in_trace["material_only_ciphers"])
        raw, strongest = {}, {}
        for f in findings:
            name = f["algorithm"]
            raw[name] = max(raw.get(name, "candidate"), f["status"],
                            key=algorithm_findings.LEVEL.get)
            if f["kind"] == "implementation":
                name = algorithm_findings.implementation_family(f)
            elif f["kind"] not in ("cipher", "hash"):
                continue
            if name in identified:
                strongest[name] = max(strongest.get(name, "candidate"), f["status"],
                                      key=algorithm_findings.LEVEL.get)
        raw_counts.update(raw.keys())
        for name, status in raw.items():
            raw_status_counts.setdefault(name, Counter())[status] += 1
        for name, status in strongest.items():
            status_counts.setdefault(name, Counter())[status] += 1
        tier_dist[r["rec_tier"]] += 1
        # Use all loops for both counts, independent of the top-ten display.
        loop_axis["crypto"] += r["loops_crypto_all"]
        # The input has no finer split for non-crypto loops.
        loop_axis["non_crypto"] += max(r["loops_total"] - r["loops_crypto_all"], 0)

    cross_axis_total = Counter()
    for r in ok:
        for k, v in (r.get("cross_axis") or {}).items():
            cross_axis_total[k] += int(v or 0)

    def _stats(vals):
        vals = [v for v in vals if v is not None]
        if not vals:
            return {"n": 0}
        vals_sorted = sorted(vals)
        # Nearest-rank p95.
        _n = len(vals_sorted)
        _p95_idx = min(_n - 1, max(0, math.ceil(_n * 0.95) - 1))
        return {
            "n": _n,
            "min": vals_sorted[0],
            "median": statistics.median(vals_sorted),
            "p95": vals_sorted[_p95_idx],
            "max": vals_sorted[-1],
            "mean": round(statistics.fmean(vals_sorted), 3),
            "total": sum(vals_sorted),
        }

    perf = {
        "runtime_sec": _stats([r["runtime_sec"] for r in ok if r.get("runtime_sec") is not None]),
        "loops_total": _stats([r["loops_total"] for r in ok]),
        "writes": _stats([r["writes"] for r in ok]),
        "reads": _stats([r["reads"] for r in ok]),
        "rng_calls": _stats([r["rng_calls"] for r in ok]),
        "sym_encrypt_calls": _stats([r["sym_encrypt_calls"] for r in ok]),
        "sym_keys_unique": _stats([r["sym_keys_unique"] for r in ok]),
        "asym_blobs": _stats([r["asym_blobs"] for r in ok]),
        "sink_count": _stats([r["sink_count"] for r in ok]),
    }

    paper_metric_counts = Counter()
    for r in ok:
        for k in ("rng_observed", "material_observed", "key_candidate", "key_linked_use",
                  "target_key_match", "file_recoverable", "loop_recovery"):
            paper_metric_counts[f"{k}:{r[k]}"] += 1
        for k in ("validation_status", "rc_with_write"):
            paper_metric_counts[f"{k}:{r.get(k, 'unassessed')}"] += 1

    summary = {
        "total_candidates": len(results),
        "instrumented_and_analysed": len(ok),
        "correlated_count": sum(r.get("correlated") is True for r in ok),
        "broad_correlated_count": sum(r.get("broad_correlated") is True for r in ok),
        "funnel": dict(funnel),
        "rc_match_counts": dict(rc_match),
        "partial_input_count": sum(bool(r.get("partial_input")) for r in ok),
        "rng_observed_count": sum(r.get("rng_observed") == "yes" for r in ok),
        "rng_linked_count": sum(r.get("rng_linked_to_keygen") == "yes" for r in ok),
        "rng_legacy_count": sum(bool(r.get("rng_legacy")) for r in ok),
        "rc_no_match_count": tier_dist["NO_RC_MATCH"],
        "tier_distribution": dict(tier_dist),
        "family_distribution_top20": dict(families.most_common(20)),
        "algorithm_counts": dict(sorted(algorithm_counts.items())),
        "code_only_cipher_counts": dict(sorted(code_only_counts.items())),
        "operation_cipher_counts": dict(sorted(operation_counts.items())),
        "material_only_cipher_counts": dict(sorted(material_only_counts.items())),
        "snapshot_counts": {k: sum(r.get(k, 0) for r in ok) for k in
                            ("valid_snapshots", "legacy_snapshots", "incomplete_snapshots", "invalid_snapshots")},
        "finding_counts": dict(sorted(raw_counts.items())),
        "finding_status_counts": {
            name: dict(sorted(counts.items())) for name, counts in sorted(raw_status_counts.items())
        },
        "algorithm_status_counts": {
            name: dict(sorted(counts.items())) for name, counts in sorted(status_counts.items())
        },
        "loop_axis_aggregate": loop_axis,
        "cross_axis_aggregate": dict(cross_axis_total),
        "paper_metric_breakdown": dict(paper_metric_counts),
        "performance_stats": perf,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    if profile:
        summary["ablation_profile"] = profile
        disabled = (("rng_calls", "sym_encrypt_calls", "sym_keys_unique", "asym_blobs", "sink_count")
                    if profile == "no-key-flow" else ("loops_total",))
        for metric in disabled:
            perf[metric] = {"n": 0}
        if profile == "no-key-flow":
            summary["rng_observed_count"] = summary["rng_linked_count"] = None
    (out_dir / "paper_aggregate.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "paper_aggregate.md").write_text(_aggregate_markdown(summary), encoding="utf-8")
    (out_dir / "per_sample_index.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return summary


def _aggregate_markdown(s: dict) -> str:
    out: list[str] = []
    out += [
        "# Trace collection summary",
        "",
        "> Generated from the per-trace `sample_view.json` files.",
        "",
        "## Processing results",
        "",
        "| status / exclusion reason | count |",
        "|---|---:|",
    ]
    profile = s.get("ablation_profile")
    if profile:
        out[1:1] = ["", f"**Analysis profile** `{profile}`. The disabled axis is unmeasured."]
    funnel = s["funnel"]
    out.append(f"| Instrumented and analysed (analysis_report produced) | {s['instrumented_and_analysed']} |")
    out.append(f"| Total candidates attempted | {s['total_candidates']} |")
    for k in sorted(funnel):
        out.append(f"| `{k}` | {funnel[k]} |")
    out += ["", "## Recovery case matches", "",
            "| ID | technique | matches |", "|---|---|---:|"]
    rc_lookup = {
        "RC-01": "Complete RSA private blob",
        "RC-02": "RSA private blob or consistent prime",
        "RC-03": "Memory-residue prime scan",
        "RC-04": "Limited observed RNG ancestry",
        "RC-05": "Observed RNG output (recovery lead)",
        "RC-06": "Decisive cipher artifact",
        "RC-07": "Symmetric session-material candidate",
    }
    if s["rc_match_counts"].get("RC-05-legacy"):
        rc_lookup["RC-05-legacy"] = "Historical RNG predicate"
    for cid in sorted(rc_lookup):
        n = "—" if profile == "no-key-flow" and cid != "RC-06" else s["rc_match_counts"].get(cid, 0)
        out.append(f"| {cid} | {rc_lookup[cid]} | {n} |")
    out.append(f"| — | No RC matched the observed evidence | {s['rc_no_match_count']} |")
    out.append(f"| — | Unassessed | {s['tier_distribution'].get('UNASSESSED', 0)} |")
    if profile == "no-key-flow":
        out += ["", "RNG observations and key-generation links were excluded."]
    else:
        out += ["", f"RNG output observed in {s['rng_observed_count']} traces. "
            f"RNG-to-key-generation links observed in {s['rng_linked_count']}. "
            "These observations alone do not establish predictability or file recovery."]
    out.append(f"Partial or capped inputs in {s['partial_input_count']} traces. "
              f"Legacy RNG counts in {s['rng_legacy_count']} traces.")

    if profile != "no-loop":
        out += ["", "## Loop classification", "",
                "| state | count |", "|---|---:|"]
        la = s["loop_axis_aggregate"]
        total_loops = sum(la.values())
        for k in ("crypto", "non_crypto"):
            pct = la[k] * 100 // total_loops if total_loops else 0
            out.append(f"| `{k}.*` | {la[k]} ({pct}%) |")
        out.append(f"| total hot loops | {total_loops} |")

    if not profile:
        out += ["", "## Cross-axis corroboration", "",
                "| verdict | count |", "|---|---:|"]
        for k, v in sorted(s["cross_axis_aggregate"].items(), key=lambda x: -x[1]):
            out.append(f"| `{k}` | {v} |")

    snap = s["snapshot_counts"]
    out += ["", f"Excluded snapshots with failed or incomplete writes: {snap['incomplete_snapshots']}. "
            f"Other invalid snapshots: {snap['invalid_snapshots']}. "
            f"Included legacy snapshots without a completion flag: {snap['legacy_snapshots']}."]

    out += ["", "## Performance and dataset statistics", "",
            "| metric | n | min | median | mean | p95 | max | total |",
            "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for k, st in s["performance_stats"].items():
        if st.get("n", 0) == 0:
            out.append(f"| {k} | 0 | — | — | — | — | — | — |")
            continue
        out.append(
            f"| {k} | {st['n']} | {st['min']} | {st['median']} | {st['mean']} | "
            f"{st['p95']} | {st['max']} | {st['total']} |"
        )

    out += ["", "## Recovery tier distribution", "",
            "| tier | count |", "|---|---:|"]
    for k, v in sorted(s["tier_distribution"].items(), key=lambda x: -x[1]):
        out.append(f"| `{k}` | {v} |")

    out += ["", "## Per-sample metric breakdown", "",
            "| metric:value | count |", "|---|---:|"]
    for k, v in sorted(s["paper_metric_breakdown"].items()):
        out.append(f"| `{k}` | {v} |")

    out += ["", "## Top 20 families in the corpus", "",
            "| family | count |", "|---|---:|"]
    for k, v in s["family_distribution_top20"].items():
        out.append(f"| `{k}` | {v} |")

    out += ["", "## Identified cipher and hash families", "",
            "Each trace counts once per family, at its strongest status. "
            "Code only is a subset with no independent evidence for the family. "
            "The code may be outside the recorded path.", ""]
    if s["algorithm_counts"]:
        out += ["| Algorithm | Traces | Supported | Inferred | Code only |",
                "|---|---:|---:|---:|---:|"]
        for name, total in s["algorithm_counts"].items():
            counts = s["algorithm_status_counts"][name]
            out.append(f"| `{name}` | {total} | {counts.get('supported', 0)} | "
                       f"{counts.get('inferred', 0)} | {s['code_only_cipher_counts'].get(name, 0)} |")
    else:
        out.append("No cipher or hash families were identified.")
    out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--one", help="Process a single trace_* directory.")
    g.add_argument("--all", help="Process every trace_* child of this directory.")
    ap.add_argument("--out-mirror", help="Optional directory to mirror outputs into "
                    "(also used for the corpus aggregate file).", default=None)
    ap.add_argument("--limit", type=int, default=0,
                    help="Limit to first N traces (for testing). 0 = unlimited.")
    ap.add_argument("--defer-aggregate", action="store_true", help=argparse.SUPPRESS)
    add_ablation_options(ap)
    args = ap.parse_args()
    profile = args.ablation_profile

    dll_roles = _maybe_load_dll_roles()
    mirror_root = Path(args.out_mirror) if args.out_mirror else None

    if mirror_root and profile:
        mirror_root = mirror_root / profile
    results: list[dict] = []
    if args.one:
        results.append(process_trace(Path(args.one), dll_roles, mirror_root, profile))
    else:
        root = Path(args.all)
        traces = sorted([p for p in root.iterdir() if p.is_dir() and p.name.startswith("trace_")])
        if args.limit:
            traces = traces[: args.limit]
        for i, t in enumerate(traces, 1):
            r = process_trace(t, dll_roles, mirror_root, profile)
            results.append(r)
            if i % 25 == 0 or i == len(traces):
                ok = sum(1 for x in results if x["status"] == "ok")
                print(f"[{i}/{len(traces)}] {t.name} -> {r['status']} ({ok} ok so far)", flush=True)

    if mirror_root and not args.defer_aggregate:
        aggregate(results, mirror_root, profile)

    ok = sum(1 for r in results if r["status"] == "ok")
    skipped = sum(1 for r in results if r["status"] != "ok")
    print(f"\nDone. ok={ok} skipped/failed={skipped} total={len(results)}")
    for r in results:
        if r["status"] != "ok":
            print(f"{r['trace']}: {r['status']} ({r.get('reason')})", file=sys.stderr)
    if mirror_root and not args.defer_aggregate:
        print(f"Aggregate written to {Path(args.out_mirror) / 'paper_aggregate.md'}")
    return 0 if results and not skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
