"""End-to-end driver for one Ransack PinTool trace directory.

Usage:
    python -m analysis.analyze_trace <trace_dir> [--out-dir <dir>] [--bitness 32|64]
                                      [--no-loop | --no-key-flow]

Inputs (under <trace_dir>):
    loaded_dlls.json
    loop_events.jsonl
    loop_<N>.json, loop_<N>.bin
    io_summary_<N>.jsonl or legacy io_events_<N>.jsonl, crypto_events_<N>.jsonl
    ransomflow_done.json

Outputs (default <trace_dir>, reduced runs use <trace_dir>/_analysis-<profile>):
    report.md                     (top level)
    _detail/analysis_report.json
    _detail/behavior_profile.txt
    _detail/case_study.md

The five report files (flow_report.md / report.md / unified_report.md /
sample_view.json / README.md) are rendered separately by
onHost/report/generate.py, which onHost/run.py drives.
"""
from __future__ import annotations

import argparse
import os
import sys

try:  # Keep console output portable across Windows code pages.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# Support direct and package execution.
if __package__ in (None, ""):
    _HERE = os.path.dirname(os.path.abspath(__file__))
    if os.path.dirname(_HERE) not in sys.path:
        sys.path.insert(0, os.path.dirname(_HERE))
    __package__ = "analysis"

from . import loaders
from .common import catalogs as catalogs_mod, io_summary as io_mod
from .cross_axis import corroboration as cross_axis
from .findings import recovery_cases, report, stage_profile as stage_mod
from .key_flow import byte_signature_scanner, chain as chain_mod, crypto_summary as crypto_mod
from .key_flow import residue_scanner, sym_key_inference
from .loop import cipher_constants, loop_classifier, loop_clustering, loop_dependencies, repeated_blocks
from .loop.calls import leaf_calls
from .loop.instructions import disasm
from .profiles import add_ablation_options


# The host and VM share the repository asset directory.
def _default_asset(name: str) -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.normpath(os.path.join(here, "..", "..", "assets", name))


def _classify_loops(bundle, bitness, patterns_path, roles_path, catalogs, verbose):
    valid_loops = bundle["loops"]
    trace_dir = bundle["trace_dir"]
    if verbose:
        print("[*] disassembling loop snapshots")
    for L in valid_loops.values():
        L.pop("_leaf_calls", None)
        L.pop("_helper_conflicts", None)
        L.pop("_verified_leaf_calls", None)
        b, source = (disasm.detect_bitness_info(L) if bitness is None
                     else (bitness, "explicit"))
        L["_disasm"] = disasm.disasm_loop(L, b, bitness_source=source)

    images = bundle.get("images", ())
    infos = bundle.get("proc_infos") or {}
    if repeated_blocks.present(trace_dir):
        proc = next(iter(infos.values())) if len(infos) == 1 else {}
        mode = loaders._process_bitness(proc, images)
        bits = mode[0] if mode else bitness
        bundle["repeated_blocks"] = repeated_blocks.analyze(
            trace_dir, images, bits, patterns_path=patterns_path, catalogs=catalogs,
            roles_path=roles_path, loops=valid_loops if len(infos) == 1 else None)
    elif len(infos) == 1:
        leaf_calls.attach(valid_loops, images)

    if verbose:
        print("[*] applying loop pattern catalog")
    return loop_classifier.classify_all(
        bundle, patterns_path=patterns_path, roles_path=roles_path)


def _aggregate_flow(bundle, valid_loops, verbose):
    if verbose:
        print("[*] aggregating crypto events")
    # Attribute API calls by caller evidence, never by the callee entry IP.
    crypto_sum = crypto_mod.summarize(
        bundle["crypto_events"], loops_meta=valid_loops)
    # Enrich key buffers before separating cipher parameters from keys.
    crypto_sum = crypto_mod.enrich_sym_keys_with_snapshots(crypto_sum, bundle)
    crypto_sum = crypto_mod.harvest_wrapped_session_keys(crypto_sum, bundle)
    crypto_sum = crypto_mod.partition_cipher_params(crypto_sum)

    if verbose:
        print("[*] building key-derivation chain graph")
    chain = chain_mod.build(bundle["crypto_events"])
    if verbose:
        cs = chain["stats"]
        print(f"    chain: nodes={cs['node_count']} edges={cs['edge_count']} "
              f"sources={cs['source_count']} sinks={cs['sink_count']} "
              f"embedded_roots={cs['embedded_root_count']} "
              f"hardcoded_ratio={cs['hardcoded_key_ratio']:.2f}")
    return crypto_sum, chain


def _corroborate(loop_labels, crypto_sum, hits, verbose):
    if verbose:
        print("[*] cross-axis corroboration")
    cross_axis_report = cross_axis.corroborate(
        loop_labels=loop_labels,
        crypto_per_loop=crypto_sum.get("per_loop") or {},
        cipher_const_by_loop=hits,
        crypto_global=crypto_sum)
    if verbose:
        vc = cross_axis_report["verdict_counts"]
        print(f"    verdicts: corroborated={vc['corroborated']} "
              f"byte_gated={vc['byte_gated']} "
              f"pattern_only={vc['pattern_only']} "
              f"downgraded={vc['downgraded']}")
    return cross_axis_report


def _cluster(measured, loop_labels, dependencies, verbose):
    if verbose:
        print("[*] clustering loops by structural fingerprint")
    clusters = loop_clustering.build(measured, loop_labels)
    clusters["dependencies"] = dependencies
    if verbose:
        cstats = clusters["stats"]
        big = cstats.get("largest_cluster") or {}
        print(f"    {cstats['input_loops']} loops → "
              f"{cstats['cluster_count']} clusters "
              f"(compaction={cstats['compaction_ratio']:.2f}); "
              f"largest={big.get('loop_count')}× `{big.get('label')}`")
    return clusters


def _key_material(bundle, crypto_sum, catalogs, verbose):
    if verbose:
        print("[*] scanning key-birth snapshots for residue")
    residue = residue_scanner.scan(bundle)

    if verbose:
        print(f"[*] residue class = {residue.get('residue_class')} "
              f"({residue.get('total_matches', 0)} matches in "
              f"{residue.get('snapshots_scanned', 0)} snapshots)")

    if verbose:
        print("[*] scanning snapshots for spec-grounded byte signatures "
              "(aeskeyfind / BCRYPT RSA blob magic / Avaddon session key / "
              "wanakiwi prime divisibility)")
    byte_sigs = byte_signature_scanner.scan_all_snapshots(bundle)
    # Record key length hints separately from family identifications.
    sym_key_infer = sym_key_inference.annotate_sym_keys(
        catalogs, crypto_sum.get("sym_keys") or [], bundle=bundle, signatures=byte_sigs)
    wrapped_key_infer = sym_key_inference.annotate_sym_keys(
        catalogs, crypto_sum.get("wrapped_session_keys") or [])
    if verbose:
        print(f"[*] byte signatures: aeskeyfind={byte_sigs['aeskeyfind_count']}, "
              f"bcrypt_rsa_blob={byte_sigs['bcrypt_rsa_blob_count']}, "
              f"cryptoapi_rsa_blob={byte_sigs.get('cryptoapi_rsa_blob_count', 0)}, "
              f"avaddon_session={byte_sigs['avaddon_session_count']}, "
              f"wanakiwi_prime={byte_sigs.get('wanakiwi_prime_count', 0)}")

    # Recovery cases still check whether the signature supports the specific case.
    residue = residue_scanner.apply_byte_sig_promotion(residue, byte_sigs)
    if verbose and "byte_sig_promotion" in residue:
        prom = residue["byte_sig_promotion"]
        print(f"[*] residue class promoted: {prom['from']} -> {prom['to']} "
              f"({', '.join(prom['reasons'])})")
    return residue, byte_sigs, sym_key_infer, wrapped_key_infer


def run(trace_dir: str, out_dir: str | None = None,
         bitness: int | None = None,
         patterns_path: str | None = None,
         roles_path: str | None = None,
         assets_dir: str | None = None,
         verbose: bool = False, *, ablation_profile: str | None = None) -> dict:
    """Analyze a single trace, write the reports, and return the results."""
    if ablation_profile not in (None, "full", "no-loop", "no-key-flow"):
        raise ValueError(f"Unknown analysis profile: {ablation_profile}")
    use_loops = ablation_profile != "no-loop"
    use_flow = ablation_profile != "no-key-flow"
    reduced = not (use_loops and use_flow)
    trace_dir = os.path.abspath(trace_dir)
    if reduced and not out_dir:
        out_dir = os.path.join(trace_dir, "_analysis-" + ablation_profile)
    out_dir = os.path.abspath(out_dir or trace_dir)

    patterns_path = patterns_path or _default_asset("loop_patterns.json")
    roles_path    = roles_path    or _default_asset("dll_roles.json")
    assets_dir    = assets_dir    or os.path.dirname(patterns_path)

    catalogs = catalogs_mod.load_catalogs(assets_dir)

    if verbose:
        print(f"[*] loading trace {trace_dir}")
    bundle = loaders.load_bundle(trace_dir, include_loops=use_loops, include_key_flow=use_flow)
    if reduced:
        bundle["ablation_profile"] = ablation_profile
    os.makedirs(out_dir, exist_ok=True)

    # Keep failed attempts in the diagnostic report, outside the measured loop set.
    valid_loops = {lid: loop for lid, loop in bundle["loops"].items()
                   if loaders.snapshot_status(loop) == "valid"}
    io_sum = bundle.get("io_summary")

    if verbose:
        io_count = io_sum["total_events"] if io_sum is not None else len(bundle["io_events"])
        print(f"[*] valid loops: {len(valid_loops)}, io_events={io_count}, "
              f"crypto_events={len(bundle['crypto_events'])}")

    loop_labels = {}
    measured = dict(bundle, loops=valid_loops)
    if use_loops:
        loop_labels = _classify_loops(measured, bitness, patterns_path, roles_path, catalogs, verbose)
        if "repeated_blocks" in measured:
            bundle["repeated_blocks"] = measured["repeated_blocks"]

    if io_sum is None:
        io_sum = io_mod.summarize(bundle["io_events"])
    if use_flow:
        crypto_sum, chain = _aggregate_flow(bundle, valid_loops, verbose)
    else:
        crypto_sum = crypto_mod.summarize([])
        crypto_sum["status"] = "disabled"
        chain = {"status": "disabled"}

    cipher_const_hits = {"status": "disabled"}
    cross_axis_report = {"status": "disabled"}
    if use_loops:
        if verbose:
            print("[*] scanning loop immediates for cipher magic bytes")
        disasm_by_loop = {lid: L.get("_disasm") or {} for lid, L in valid_loops.items()}
        cipher_const_hits = cipher_constants.scan_proc(disasm_by_loop, catalogs)
        hits = cipher_const_hits.get("by_loop") or {}
        if use_flow:
            dependencies = loop_dependencies.find(measured, loop_labels, hits)
            cross_axis_report = _corroborate(loop_labels, crypto_sum, hits, verbose)
            if cross_axis_report["verdict_counts"].get("downgraded"):
                dependencies = loop_dependencies.find(measured, loop_labels, hits)
        else:
            # Loop constants are local to the retained axis.
            cross_axis_report["loop_constant_conflicts"] = cross_axis.apply_loop_constants(
                loop_labels, hits)
            dependencies = loop_dependencies.find(measured, loop_labels, hits)

    if verbose:
        print("[*] building stage profile")
    stage = stage_mod.build(bundle, loop_labels, io_sum, crypto_sum)
    if reduced:
        notes = stage["coverage"]["notes"]
        if not use_flow and "no_crypto_events" in notes:
            notes.remove("no_crypto_events")
        notes.append("ablation:" + ablation_profile)
    stage["api_catalog_observations"] = catalogs_mod.named_api_observations(
        catalogs, bundle["crypto_events"])

    clusters = {"status": "disabled"}
    if use_loops:
        clusters = _cluster(measured, loop_labels, dependencies, verbose)

    bundle["crypto_summary"] = crypto_sum
    if use_flow:
        residue, byte_sigs, sym_key_infer, wrapped_key_infer = _key_material(
            bundle, crypto_sum, catalogs, verbose)
    else:
        residue = {"status": "disabled"}
        byte_sigs = {"status": "disabled"}
        sym_key_infer = {"status": "disabled"}
        wrapped_key_infer = {"status": "disabled"}

    if verbose:
        print("[*] evaluating recovery cases for available evidence")
    rc = recovery_cases.evaluate({
        "bundle":         bundle,
        "loop_labels":    loop_labels,
        "io_summary":     io_sum,
        "crypto_summary": crypto_sum,
        "trace_dir":      trace_dir,
        "residue":        residue,
        "chain":          chain,
        "byte_sigs":      byte_sigs,
        # RC-06 uses unambiguous constants from loop immediates.
        "cipher_constants": cipher_const_hits,
    }, key_flow_enabled=use_flow)

    result = {
        "out_dir":           out_dir,
        "bundle":            bundle,
        "loop_labels":       loop_labels,
        "io_summary":        io_sum,
        "crypto_summary":    crypto_sum,
        "stage_profile":     stage,
        "recovery":          rc,
        "residue":           residue,
        "cipher_constants":  cipher_const_hits,
        "sym_key_inference": sym_key_infer,
        "cross_axis":        cross_axis_report,
        "chain":             chain,
        "clusters":          clusters,
        "byte_sigs":         byte_sigs,
    }

    if verbose:
        print("[*] writing outputs")
    detail_dir = os.path.join(out_dir, "_detail")
    os.makedirs(detail_dir, exist_ok=True)
    report.write_report(
        os.path.join(out_dir, "report.md"),
        bundle=bundle, loop_labels=loop_labels,
        io_summary=io_sum, crypto_summary=crypto_sum,
        stage_profile=stage,
        recovery=rc,
        residue=residue,
        cipher_constants=cipher_const_hits,
        cross_axis=cross_axis_report,
        chain=chain,
        clusters=clusters,
        byte_sigs=byte_sigs,
    )
    report.write_analysis_report(
        os.path.join(detail_dir, "analysis_report.json"),
        bundle=bundle, loop_labels=loop_labels,
        io_summary=io_sum, crypto_summary=crypto_sum,
        stage_profile=stage, recovery=rc,
        residue=residue,
        cipher_constants=cipher_const_hits,
        sym_key_inference=sym_key_infer,
        wrapped_key_inference=wrapped_key_infer,
        cross_axis=cross_axis_report,
        chain=chain,
        clusters=clusters,
        byte_sigs=byte_sigs,
    )
    report.write_behavior_profile(
        os.path.join(detail_dir, "behavior_profile.txt"), stage)
    report.write_case_study(
        os.path.join(detail_dir, "case_study.md"),
        bundle=bundle, loop_labels=loop_labels,
        io_summary=io_sum, crypto_summary=crypto_sum,
        stage_profile=stage, recovery=rc,
        cipher_constants=cipher_const_hits,
        sym_key_inference=sym_key_infer,
        cross_axis=cross_axis_report,
        chain=chain,
        clusters=clusters,
    )

    if verbose:
        print(f"[*] done. outputs under {out_dir}")
        print(f"      loops={len(loop_labels)} "
              f"rc_passed={rc['passed_count']}/{rc['total_cases']} "
              f"support={rc['support_status']}")

    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("trace_dir", help="PinTool -out_dir to analyze")
    ap.add_argument("--out-dir", default=None,
                     help="Override the report directory for this run.")
    ap.add_argument("--bitness", type=int, choices=(32, 64), default=None,
                     help="force x86 mode for capstone (default: auto-detect)")
    ap.add_argument("--patterns", default=None,
                     help="path to loop_patterns.json (default: <RansackRoot>/assets/)")
    ap.add_argument("--roles", default=None,
                     help="path to dll_roles.json    (default: <RansackRoot>/assets/)")
    ap.add_argument("-v", "--verbose", action="store_true")
    add_ablation_options(ap)
    args = ap.parse_args()

    try:
        run(args.trace_dir, out_dir=args.out_dir, bitness=args.bitness,
             patterns_path=args.patterns, roles_path=args.roles,
             verbose=args.verbose, ablation_profile=args.ablation_profile)
    except (FileNotFoundError, ValueError) as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
