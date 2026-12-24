"""Materialize the analysis into `analysis_report.json`, `case_study.md`,
and `behavior_profile.txt` — the three artifacts the legacy pipeline
also produced (minus the bundle ZIP).

Everything fed in is pre-computed; this module is JSON/Markdown only.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from ..common import algorithm_names
from ..cross_axis import correlation
from ..loop.instructions import disasm
from . import algorithm_findings


def _rng_lines(summary, graph):
    rng = (summary or {}).get("rng_activity") or {}
    if not rng.get("attempts"):
        return []
    lines = [f'- RNG attempts: {rng["attempts"]}, outputs: {rng["output_calls"]} '
             f'(unknown status: {rng["status_unknown"]}), known direct bytes: {rng["direct_bytes"]}']
    if rng["output_calls"]:
        lines.append("- RC-05 recovery lead only. Output APIs: " + ", ".join(sorted(rng["output_by_api"])))
        links = (graph or {}).get("rng_to_keygen_paths") or []
        for link in links[:4]:
            lines.append(f'- Session {link.get("session_index", 0)}: '
                         f'{link["rng_api"]} → {", ".join(link["keygen_apis"])}')
        if not links:
            lines.append("- No observed link to key generation.")
    return lines


# atomic + LF-only writer so JSON/MD artifacts have
# stable bytes across Windows/Linux (no CRLF translation) and survive a
# mid-write crash (tmp + os.replace).
def _atomic_write_text(out_path: str, text: str) -> None:
    # out_path is taken from caller without validation; in
    # defensive tooling, require the resolved path to be inside an explicit
    # allowed reports root (RANSACK_REPORTS_ROOT) when that env var is set.
    # When unset, fall through and trust the caller (documented contract).
    _allowed_root = os.environ.get("RANSACK_REPORTS_ROOT")
    if _allowed_root:
        _abs_out = os.path.realpath(out_path)
        _abs_root = os.path.realpath(_allowed_root)
        if os.path.commonpath([_abs_out, _abs_root]) != _abs_root:
            raise ValueError(
                f"_atomic_write_text refused out_path={out_path!r}: "
                f"not under RANSACK_REPORTS_ROOT={_allowed_root!r}")
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
        f.flush()
        try:
            os.fsync(f.fileno())
        except (OSError, AttributeError):
            # fsync may not be available on every filesystem (e.g. some
            # network mounts); the os.replace below is still atomic on
            # POSIX and on Windows >= NTFS so the artifact never appears
            # truncated to a downstream consumer.
            pass
    os.replace(tmp, out_path)


# ---------------------------------------------------------- JSON
def write_analysis_report(out_path: str, *,
                           bundle: dict,
                           loop_labels: dict,
                           io_summary: dict,
                           crypto_summary: dict,
                           stage_profile: dict,
                           recovery: dict | None = None,
                           residue: dict | None = None,
                           cipher_constants: dict | None = None,
                           sym_key_inference: dict | None = None,
                           wrapped_key_inference: dict | None = None,
                           cross_axis: dict | None = None,
                           chain: dict | None = None,
                           clusters: dict | None = None,
                           byte_sigs: dict | None = None) -> None:
    # Strip the big per-loop snapshot bytes / capstone listings from the
    # JSON — they live in the .bin/.meta originals. Keep label + activity
    # only.
    compact_loops = {}
    # bundle['loops'] direct indexing → .get() fallback so a
    # malformed/empty bundle does not raise KeyError and break the whole report.
    for lid, L in (bundle.get("loops") or {}).items():
        # normalize lid to str at the boundary so both the
        # compact_loops key and the cluster_id lookup use the same key type;
        # PinTool emits int lid in some versions, str in others.
        lid_key = str(lid)
        cls = loop_labels.get(lid, {})
        d   = L.get("_disasm") or {}
        compact_loops[lid_key] = {
            "loop_id":         lid,
            "header":          L.get("header"),
            "backedge":        L.get("backedge"),
            "loop_end":        L.get("loop_end"),
            "range_size":      L.get("range_size"),
            "snapshot_actual_bytes": L.get("snapshot_actual_bytes"),
            "snapshot_issue":  L.get("snapshot_issue") or "",
            "bitness":         d.get("bitness"),
            "bitness_source":  d.get("bitness_source"),
            "aes_ni":          cls.get("aes_ni") or {},
            "iteration_at_capture": L.get("iteration_at_capture"),
            "reported_total_iterations": L.get("reported_total_iterations"),
            "final_iterations":     L.get("final_iterations"),
            "thread_count_seen":    L.get("thread_count_seen"),
            "image_path":      L.get("image_path"),
            "image_module":    cls.get("image_module"),
            "image_role":      cls.get("image_role"),
            "routine_name":    L.get("routine_name") or L.get("function_name"),
            "instruction_count_meta":   L.get("instruction_count"),
            "instruction_count_disasm": d.get("instruction_count_disasm"),
            "control_transfer_count":   len(L.get("control_transfer_refs") or []),
            **{field: L[field] for field in ("capture_complete", "capture_end_reason",
                                              "snapshot_written", "snapshot_complete", "safe_copy_bytes") if field in L},
            "label":           cls.get("label"),
            "verified_rules":  cls.get("verified_rules", []),
            "family_candidates": cls.get("family_candidates", []),
            "category":        cls.get("category"),
            "confidence":      cls.get("confidence"),
            "corroboration":   cls.get("corroboration") or {},
            # look up loop_to_cluster by the same normalized
            # str key used for compact_loops, with raw-lid fallback so older
            # bundles that key clusters by int still resolve.
            "cluster_id":      ((clusters or {}).get("loop_to_cluster", {}).get(lid_key)
                                  if (clusters or {}).get("loop_to_cluster", {}).get(lid_key) is not None
                                  else (clusters or {}).get("loop_to_cluster", {}).get(lid)),
            "activity":        cls.get("activity"),
            "io_summary":      io_summary.get("per_loop", {}).get(lid, {}),
            "crypto_summary":  crypto_summary.get("per_loop", {}).get(lid, {}),
            "apis_called_in_loop": d.get("apis_called") or [],
            "matches":             cls.get("matches", []),
            "suppressed_crypto":   cls.get("suppressed_crypto", []),
        }

    inventory = algorithm_findings.inventory(
        bundle, loop_labels, crypto_summary, byte_sigs, clusters, cipher_constants, stage_profile)
    screen = correlation.explain(
        stage_profile.get("stage5_fileops") or {}, loop_labels, bundle.get("crypto_events") or (),
        identified_ciphers=correlation.report_ciphers(inventory),
        material_ciphers=correlation.report_ciphers(inventory, include_material=True))
    out = {
        "_meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "trace_dir":    bundle.get("trace_dir"),
            "main_exe":     bundle.get("main_exe"),
        },
        "runtime": {
            "seconds":              bundle.get("runtime_seconds"),
            "peak_working_set_bytes": bundle.get("peak_working_set_bytes"),
        },
        "loaded_dlls": {
            "count": bundle.get("dll_count"),
            "source": bundle.get("dll_source"),
            "list":  [d.get("base_name") for d in (bundle.get("dlls") or [])],
        },
        "behavior_profile": stage_profile,
        "correlated": screen["matched"],
        "broad_correlated": screen["broad_matched"],
        "correlation_evidence": screen,
        "recovery_cases":   recovery or {},
        "residue":          residue or {},
        "cipher_constants": cipher_constants or {},
        "sym_key_inference": sym_key_inference or {},
        "wrapped_key_inference": wrapped_key_inference or {},
        "cross_axis":       cross_axis or {},
        "chain":            chain or {},
        "loop_clusters":    clusters or {},
        "byte_signatures":  byte_sigs or {},
        "stream_limits":    bundle.get("stream_limits", {}),
        "io_global":     {k: v for k, v in io_summary.items() if k != "per_loop"},
        "crypto_global": {k: v for k, v in crypto_summary.items() if k != "per_loop"},
        "loops": compact_loops,
        **inventory,
        **algorithm_findings.family_sets(inventory),
    }
    if bundle.get("ablation_profile"):
        out["ablation_profile"] = bundle["ablation_profile"]
    # route through _atomic_write_text so the JSON has
    # LF-only line endings (no Windows CRLF translation) and is written
    # atomically (tmp + os.replace) — downstream report.adapter
    # never sees a truncated/half-written file.
    _atomic_write_text(
        out_path,
        json.dumps(out, indent=2, ensure_ascii=False))


# ---------------------------------------------------------- behavior_profile.txt
def write_behavior_profile(out_path: str, stage_profile: dict) -> None:
    from . import stage_profile as sp
    # atomic + LF-only write (see _atomic_write_text).
    _atomic_write_text(out_path, sp.render_text(stage_profile) + "\n")


# ---------------------------------------------------------- report.md (at-a-glance)
def _humanise_bytes(n) -> str:
    # coerce n to float at the top so the unit-special-case
    # branch is no longer needed and the running division does not silently
    # change type partway through the loop.
    try:
        n = float(int(n))
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _closest_rcs(recovery: dict, limit: int = 3) -> list[dict]:
    """Return the failed RCs that came closest to passing — measured by
    how few primitives blocked them."""
    failed = (recovery or {}).get("failed") or []
    enriched = []
    # defensive .get() on rc fields so a partially-filled
    # failed entry (missing case_id/name/blocking_evidence schema) does not
    # KeyError and kill the whole report. Sort still keys on case_id so the
    # ordering is stable.
    for r in failed:
        block = r.get("blocking_evidence") or []
        first_block = block[0] if block else {}
        enriched.append({
            "case_id":   r.get("case_id") or "?",
            "name":      r.get("name") or "?",
            "blocks":    len(block),
            "top_block": (first_block.get("observed") if first_block else None) or "—",
            "primitive": (first_block.get("primitive") if first_block else None) or "—",
        })
    # case_id == '?' must sort to the bottom; with plain
    # lexicographic comparison '?' (0x3F) sorts before 'R' so partial RCs
    # would surface above real RC-NN ids. Push '?' last via a tuple key.
    enriched.sort(key=lambda r: (r["blocks"], r["case_id"] == "?", r["case_id"]))
    return enriched[:limit]


def _rsa_summary(signatures, bucket):
    """Describe typed observations without guessing the type of older totals."""
    from ..key_flow.byte_signature_scanner import rsa_blob_counts

    hits = signatures.get(bucket + "_hits")
    counts = rsa_blob_counts(bucket, hits) if hits else signatures
    total = counts.get(bucket + "_count", 0)
    public = counts.get(bucket + "_public_count")
    private = counts.get(bucket + "_private_count")
    linked = counts.get(bucket + "_private_exported_count")
    if public is None or private is None:
        return f"{bucket}={total} (type unavailable)" if total else f"{bucket}=0"
    parts = [f"{public} public", f"{private} private"]
    if linked is not None:
        parts.append(f"{linked} of the private observations linked to exports")
    if total > public + private:
        parts.append(f"{total - public - private} unverified")
    return f"{bucket}={total} ({', '.join(parts)})"


def write_report(out_path: str, *,
                  bundle: dict,
                  loop_labels: dict,
                  io_summary: dict,
                  crypto_summary: dict,
                  stage_profile: dict,
                  recovery: dict | None = None,
                  residue: dict | None = None,
                  cipher_constants: dict | None = None,
                  cross_axis: dict | None = None,
                  chain: dict | None = None,
                  clusters: dict | None = None,
                  byte_sigs: dict | None = None) -> None:
    """Short human-readable report — the single file an analyst opens first."""
    lines: list[str] = []

    main_exe = bundle.get("main_exe")
    if main_exe:
        base = os.path.basename(main_exe)
    else:
        # PinTool sometimes omits loaded_dlls.json (short captures); fall
        # back to the trace dir basename so the header still identifies
        # the sample.
        base = os.path.basename(bundle.get("trace_dir", "") or "") or "(unknown sample)"

    # ── 1) Header
    lines.append(f"# {base}")
    lines.append("")
    if bundle.get("ablation_profile"):
        lines.append(f"- **Ablation** {bundle['ablation_profile']}. Disabled channels are unmeasured.")
    dll_count = bundle.get("dll_count") or 0
    # bind bundle.get('runtime_seconds') once; previously
    # called twice which was brittle and read the dict in two places.
    _rs = bundle.get("runtime_seconds")
    runtime_str = (f"{_rs} s" if _rs is not None else "? s")
    runtime_extras = [f"peak WSS {_humanise_bytes(bundle.get('peak_working_set_bytes'))}"]
    if dll_count:
        runtime_extras.append(f"{dll_count} DLLs loaded")
    lines.append(
        f"- **Runtime:** {runtime_str} · " + " · ".join(runtime_extras))

    # Recovery one-liner
    passed = (recovery or {}).get("passed_count", 0)
    total = (recovery or {}).get("total_cases", 7)
    rec_line = f"{passed}/{total} predicates matched. This analysis does not validate file recovery"
    lines.append(f"- **Recovery evidence** {rec_line}.")
    lines.append("")

    # ── 2) TL;DR — one short paragraph
    chain_stats = (chain or {}).get("stats") or {}
    n_nodes = chain_stats.get("node_count", 0)
    n_sinks = chain_stats.get("sink_count", 0)
    n_src   = chain_stats.get("source_count", 0)
    sym_count = chain_stats.get("symmetric_sink_count", 0)
    sym_untraced = chain_stats.get("symmetric_sinks_without_rng_ancestor", 0)
    cluster_stats = (clusters or {}).get("stats") or {}
    n_in  = cluster_stats.get("input_loops", 0)
    n_out = cluster_stats.get("cluster_count", 0)
    inventory = algorithm_findings.inventory(
        bundle, loop_labels, crypto_summary, byte_sigs, clusters, cipher_constants, stage_profile)
    findings = inventory["cryptographic_findings"]
    cipher_phrase = ", ".join(item["algorithm"] + " (" + item["status"] + ")"
                              for item in findings) or "none"

    chain_phrase = (
        f"{n_nodes} chain node(s), {n_sinks} sink(s), "
        f"{n_src} RNG source(s)" if n_nodes else "no observed tag chain")
    if (chain or {}).get("status") == "disabled":
        chain_phrase = "disabled"
    lines.append("## TL;DR")
    screen = correlation.explain(
        stage_profile.get("stage5_fileops") or {}, loop_labels, bundle.get("crypto_events") or (),
        identified_ciphers=correlation.report_ciphers(inventory),
        material_ciphers=correlation.report_ciphers(inventory, include_material=True))
    if screen["loop_rule_only"]:
        rules = sorted({hit["rule"] for hit in screen["loop_hits"]})
        lines.append("File activity with loop-rule evidence only (" + ", ".join(rules)
                     + "). Retained in the broad screen only.")
    for obs in stage_profile.get("api_catalog_observations") or ():
        lines.append(f"API catalogue observation: {obs['api']} ({obs['algorithm']}).")
    lines.append("")
    lines.append(
        f"Cryptographic findings: {cipher_phrase}.  "
        f"Key flow: {chain_phrase}.  "
        f"{n_in} loops → {n_out} unique behaviors.  "
        f"{rec_line}.")
    lines.append("")

    # ── 3) Cipher detection
    lines.append("## Cipher detection")
    families = algorithm_findings.family_sets(inventory)
    lines.append("")
    lines.append("Identified ciphers — " + (", ".join(families["identified_ciphers"]) or "none"))
    if families["code_only_ciphers"]:
        lines.append("Implementation only, execution unverified — " +
                     ", ".join(families["code_only_ciphers"]))
    lines.append("")
    for item in findings:
        evidence = "; ".join(item["evidence"])
        refs = ", ".join(item["key_refs"]) or "none"
        lines.append(f"- **{item['algorithm']}** ({item['status']}) — {evidence}. Key IDs {refs}")
        if item.get("structural_only"):
            lines.append("  - Structure only. Use in an operation is unverified.")
        if item.get("parameter_note"):
            lines.append("  - " + item["parameter_note"])
        if item.get("table_basis"):
            lines.append("  - Table contents unverified. Basis — " + item["table_basis"])
        for detail in algorithm_names.describe(item):
            lines.append(f"  - Designation — {detail}")
        for detail in item.get("candidate_sites", {}):
            lines.append(f"  - Candidate only — {detail}")
        for detail in item.get("variant_hints", []):
            lines.append(f"  - Possible variant (candidate only) — {detail}")
    repeated = inventory.get("repeated_blocks")
    if repeated is not None:
        if repeated["status"] == "ok":
            lines.append(f"- Repeated blocks {repeated['blocks']}, "
                         f"rejected spans {repeated['rejected']}, "
                         f"skipped decodes {repeated['skipped']}. "
                         "Counts do not establish call order, key use or file attribution.")
        elif repeated["status"] == "limited":
            lines.append(f"- Repeated blocks excluded due to {repeated['omitted']} omissions.")
        else:
            lines.append("- Repeated blocks ignored (incomplete or inconsistent input).")
    if inventory["unassigned_key_refs"]:
        lines.append("- Unassigned IDs " + ", ".join(inventory["unassigned_key_refs"]))
    by_const = (cipher_constants or {}).get("by_constant") or {}
    if by_const:
        lines.append("")
        # coerce hit counts to int with try/except so a
        # stringified or None count in by_constant does not raise TypeError
        # under the descending sort.
        def _ci(v):
            try:
                return int(v or 0)
            except (TypeError, ValueError):
                return 0
        lines.append(
            "Byte-constant hits: " +
            ", ".join(f"`{k}` ×{v}"
                       for k, v in sorted(by_const.items(),
                                            key=lambda kv: -_ci(kv[1]))[:5]))
    lines.append("")

    # ── 4) Key flow
    lines.append("## Key flow")
    lines.append("")
    if n_nodes:
        lines.append(
            f"- chain: **{n_nodes} nodes**, "
            f"{chain_stats.get('edge_count', 0)} edges, "
            f"{n_src} src · {n_sinks} sinks · "
            f"{chain_stats.get('embedded_root_count', 0)} embedded roots · "
            f"depth {chain_stats.get('max_chain_depth', 0)}")
        if sym_count:
            lines.append(
                f"- Symmetric sinks without observed RNG ancestry "
                f"**{sym_untraced}/{sym_count}** ({sym_untraced/sym_count:.2f})")
        if chain_stats.get("rng_to_keygen_path_count", 0):
            lines.append(
                f"- {chain_stats.get('rng_to_keygen_total', chain_stats['rng_to_keygen_path_count'])} rng→keygen "
                f"path(s) observed")
    elif (chain or {}).get("status") == "disabled":
        lines.append("*Key flow was disabled for this run.*")
    else:
        lines.append("*No key-flow graph was observed.*")
    lines.extend(_rng_lines(crypto_summary, chain))
    res_class = (residue or {}).get("residue_class", "NONE")
    res_matches = (residue or {}).get("total_matches", 0)
    res_scanned = (residue or {}).get("snapshots_scanned", 0)
    if (residue or {}).get("status") != "disabled":
        lines.append(
            f"- residue tier: **{res_class}** "
            f"({res_matches} matches across {res_scanned} key-birth snapshots)")
    promo = (residue or {}).get("byte_sig_promotion")
    if promo:
        # switch to .get() with safe defaults so a missing
        # 'from'/'to'/'reasons' field does not KeyError the whole report.
        _reasons = promo.get("reasons") or []
        lines.append(
            f"  - promoted {promo.get('from', '?')} -> {promo.get('to', '?')} "
            f"by byte-signature scanners: {', '.join(_reasons)}")
    bs = byte_sigs or {}
    if (bs.get("snapshots_scanned") or bs.get("bcrypt_rsa_blob_count")
            or bs.get("cryptoapi_rsa_blob_count") or bs.get("bcrypt_rsa_blob_hits")
            or bs.get("cryptoapi_rsa_blob_hits")):
        bs_line = (
            f"- byte signatures (verbatim ports of published recovery research): "
            f"aeskeyfind={bs.get('aeskeyfind_count', 0)} (Halderman 2008) · "
            f"{_rsa_summary(bs, 'bcrypt_rsa_blob')} · "
            f"{_rsa_summary(bs, 'cryptoapi_rsa_blob')} · "
            f"avaddon_session={bs.get('avaddon_session_count', 0)} (Yuste 2021) · "
            f"wanakiwi_prime={bs.get('wanakiwi_prime_count', 0)} (Guinet 2017, "
            f"{bs.get('rsa_moduli_in_chain', 0)} modulus candidate(s)) · "
            f"{bs.get('snapshots_scanned', 0)} snapshots scanned")
        lines.append(bs_line)
    lines.append("")

    # ── 5) Loop behavior
    lines.append("## Loop behavior")
    lines.append("")
    big = cluster_stats.get("largest_cluster") or {}
    if (clusters or {}).get("status") == "disabled":
        lines.append("*Loop and repeated-block analysis were disabled for this run.*")
    else:
        lines.append(
            f"- {n_in} captured loops → **{n_out} unique clusters** "
            f"(compaction {cluster_stats.get('compaction_ratio', 0.0):.2f})")
    if big:
        lines.append(
            f"- largest cluster: **{big.get('loop_count')}× "
            f"`{big.get('label')}`**")
    # File ops one-liner — pulled from the stage_profile (stage5_fileops),
    # which carries the open/read/write/delete/move semantic counts. The
    # raw io_summary.by_kind only has in/out byte direction.
    # renamed local from `s5` to `s5_fileops` to remove
    # the historical name collision with the deleted dead-code tuple.
    s5_fileops = (stage_profile or {}).get("stage5_fileops") or {}
    lines.append(
        f"- file ops: open {s5_fileops.get('opens', 0):,} · "
        f"read {s5_fileops.get('reads', 0):,} · "
        f"write {s5_fileops.get('writes', 0):,} · "
        f"delete {s5_fileops.get('deletes', 0)} · "
        f"move {s5_fileops.get('moves', 0)}")
    io_checkpoint = bundle.get("stream_limits", {}).get("io_events", {})
    if io_checkpoint.get("partial"):
        seq = io_checkpoint.get("seq")
        note = (f"Counts through checkpoint {seq} only." if seq is not None else
                "Counts cover only the readable events. No checkpoint sequence is available.")
        lines.append("- Incomplete I/O capture. " + note)
    lines.append("")

    # ── 6) Recovery — closest RCs
    lines.append("## Recovery cases — closest to passing")
    lines.append("")
    closest = _closest_rcs(recovery, limit=3)
    passed_list = (recovery or {}).get("passed") or []
    if passed_list:
        lines.append("**Passed:** " +
                      ", ".join(f"`{r['case_id']} {r['name']}`"
                                  for r in passed_list))
        lines.append("")
    if closest:
        lines.append("| case | name | blocked by |")
        lines.append("|---|---|---|")
        for r in closest:
            lines.append(
                f"| `{r['case_id']}` | {r['name']} | "
                f"`{r['primitive']}`: {r['top_block']} |")
    else:
        lines.append("*No recovery cases defined.*")
    lines.append("")

    # ── 7) See also
    lines.append("## See also")
    lines.append("")
    lines.append("- `_detail/case_study.md` — full per-loop breakdown, "
                  "cluster table, complete RC matrix, cross-axis verdicts")
    lines.append("- `_detail/analysis_report.json` — machine-readable, "
                  "all evidence streams")
    lines.append("- `_detail/behavior_profile.txt` — 5-stage narrative")
    lines.append("")

    # atomic + LF-only write (see _atomic_write_text).
    _atomic_write_text(out_path, "\n".join(lines))


# ---------------------------------------------------------- case_study.md
def _sort_key_loop(cls: dict, main_exe_base: str) -> tuple:
    """Rank cryptographic labels first, then confidence and main-image membership."""
    label = cls.get("label", "") or ""
    cat   = cls.get("category", "") or ""
    is_crypto = label.startswith("crypto.") or cat.startswith("crypto.")
    confidence = float(cls.get("confidence") or 0.0)
    in_main = bool(main_exe_base and cls.get("image_module") == main_exe_base)
    return (not is_crypto, -confidence, not in_main)


def write_case_study(out_path: str, *,
                       bundle: dict,
                       loop_labels: dict,
                       io_summary: dict,
                       crypto_summary: dict,
                       stage_profile: dict,
                       recovery: dict | None = None,
                       cipher_constants: dict | None = None,
                       sym_key_inference: dict | None = None,
                       cross_axis: dict | None = None,
                       chain: dict | None = None,
                       clusters: dict | None = None) -> None:
    main_exe_base = os.path.basename(bundle.get("main_exe") or "").lower()

    ranked = []
    loops = bundle.get("loops") or {}
    for lid, L in loops.items():
        cls    = loop_labels.get(lid, {})
        io_sum = io_summary.get("per_loop", {}).get(lid, {})
        cs_sum = crypto_summary.get("per_loop", {}).get(lid, {})
        k = _sort_key_loop(cls, main_exe_base)
        ranked.append((k, lid, L, cls, io_sum, cs_sum))
    ranked.sort(key=lambda x: (x[0], x[1]))

    lines = []
    lines.append(f"# Case Study — {bundle.get('main_exe') or '(unknown sample)'}")
    lines.append("")
    if bundle.get("ablation_profile"):
        lines.append(f"- **Ablation** {bundle['ablation_profile']}. Disabled channels are unmeasured.")
    lines.append("> Generated by `Ransack/onHost/analysis/analyze_trace.py`. "
                 "Inputs: PinTool loop/io/crypto JSONLs + snapshot.bins.")
    lines.append("")
    lines.append(f"- **Runtime**: {bundle.get('runtime_seconds')} s, "
                 f"peak WSS = {bundle.get('peak_working_set_bytes')} B")
    # defensive .get() so a partial stage_profile (when
    # the core collector exits early) does not KeyError the case study.
    s3 = stage_profile.get("stage3_loops") or {}
    lines.append(f"- **Loops**: {s3.get('total_hot_loops', 0)} total, "
                 f"{len(s3.get('crypto_label_loops') or [])} crypto-labeled, "
                 f"{len(s3.get('io_loops') or [])} did IO, "
                 f"{len(s3.get('crypto_call_loops') or [])} called a crypto API")
    s4 = stage_profile.get("stage4_encrypt") or {}
    lines.append(f"- **Encrypt APIs observed**: sym={s4.get('sym_apis', 0)} "
                 f"asym={s4.get('asym_apis', 0)} memop_calls={s4.get('memop_calls', 0)}")
    s5 = stage_profile.get("stage5_fileops") or {}
    lines.append(f"- **File ops**: opens={s5.get('opens', 0)} reads={s5.get('reads', 0)} "
                 f"writes={s5.get('writes', 0)} deletes={s5.get('deletes', 0)} "
                 f"moves={s5.get('moves', 0)}")
    repeated = bundle.get("repeated_blocks")
    if repeated:
        lines.append(f"- **Repeated blocks** {repeated['blocks']} ({repeated['status']})")
        if repeated.get("omitted"):
            lines.append(f"  - {repeated['omitted']} omissions. Excluded from identification.")
        if "regions" in repeated:
            lines.append(f"  - {repeated['regions']} contiguous address ranges, "
                         f"{repeated['code_bytes']} stored bytes for "
                         f"{repeated['logical_bytes']} bytes across block entries. "
                         "Counts refer to individual blocks.")
        if "rules" in repeated:
            lines.append(f"  - Checked {repeated['scanned']} complete blocks against "
                         f"{len(repeated['rules'])} crypto rules. "
                         f"{len(repeated['rule_matches'])} raw matches, "
                         f"{len(repeated['rule_sites'])} verified block findings. "
                         "Raw matches alone do not identify an algorithm.")
        def location(site, address):
            if "image_id" not in site:
                return f"RVA {address:#x}"
            unit = "RVA" if site["image_id"] else "PC"
            return f"{algorithm_findings.block_scope(site)} {unit} {address:#x}"

        for site in (*repeated.get("rule_sites", ()), *repeated.get("variant_sites", ())):
            lines.append(f"  - {site['family']} at {location(site, site['rva'])} "
                         f"({site['size']} bytes, {site['entries']} entries, "
                         f"{site['rule']}, {site['status']}). {site['evidence']}.")
        for site in repeated["sites"]:
            lines.append(f"  - {site['family']} core at {location(site, site['first_lookup_rva'])} "
                         f"({site['form']}, {site['rounds_in_code']} rounds in code, "
                         f"{site['entries']} entries per body block).")
    cov = stage_profile.get("coverage", {})
    if cov.get("notes"):
        lines.append("- **Coverage notes**: " + ", ".join(cov["notes"]))
    lines.append("")

    # ── Recovery-case matrix
    if recovery:
        lines.append("## Recovery cases (RC-01..RC-07)")
        lines.append("")
        lines.append(f"- Support status: **{recovery.get('support_status')}**  "
                     f"({recovery.get('passed_count')}/"
                     f"{recovery.get('total_cases')} cases passed)")
        feas = recovery.get("feasible_strategies") or []
        lines.append(f"- Strategies to investigate: "
                     f"{', '.join('`'+s+'`' for s in feas) if feas else '(none)'}")
        lines.append("")
        lines.append("| case | name | strategy | conf | result | blocking evidence |")
        lines.append("|---|---|---|---|---|---|")
        seen = set()
        # defensive .get() for each RC field so a missing
        # field in any rec dict does not crash the entire report table.
        for rec in (recovery.get("passed") or []):
            cid = rec.get("case_id") or "?"
            seen.add(cid)
            lines.append(
                f"| `{cid}` | {rec.get('name') or '?'} | "
                f"`{rec.get('strategy') or '?'}` | "
                f"{rec.get('confidence_when_met') or '—'} | "
                f"**PASS** | — |")
        for rec in (recovery.get("failed") or []):
            cid = rec.get("case_id") or "?"
            seen.add(cid)
            blocking = rec.get("blocking_evidence") or []
            blocking_str = "; ".join(
                f"`{e.get('primitive') or '?'}`: {e.get('observed') or '?'} "
                f"({e.get('support') or '?'})" for e in blocking[:2])
            if len(blocking) > 2:
                blocking_str += f" (+{len(blocking)-2} more)"
            lines.append(
                f"| `{cid}` | {rec.get('name') or '?'} | "
                f"`{rec.get('strategy') or '?'}` | "
                f"{rec.get('confidence_when_met') or '—'} | "
                f"fail | {blocking_str} |")
        lines.append("")

    # ── Cross-axis corroboration (paper §III Step 3)
    if cross_axis is not None and cross_axis.get("status") != "disabled":
        lines.append("## Cross-axis corroboration (Step 3)")
        lines.append("")
        vc = cross_axis.get("verdict_counts") or {}
        total = sum(vc.values())
        lines.append(f"- Loops examined: **{total}**  "
                     f"corroborated={vc.get('corroborated', 0)}, "
                     f"byte_gated={vc.get('byte_gated', 0)}, "
                     f"pattern_only={vc.get('pattern_only', 0)}, "
                     f"downgraded={vc.get('downgraded', 0)}, "
                     f"not_applicable={vc.get('not_applicable', 0)}")

        downs = cross_axis.get("downgrades") or []
        if downs:
            lines.append("")
            lines.append("### Pattern-only labels downgraded by Step 3")
            lines.append("")
            lines.append("| loop | from | → | reason |")
            lines.append("|---|---|---|---|")
            for d in downs:
                lines.append(
                    f"| {d['loop_id']} | `{d['from_label']}` "
                    f"(conf={d['from_confidence']}) | `unknown.utility` | "
                    f"{d['reason']} |")

        ulev = cross_axis.get("unlabelled_evidence") or []
        if ulev:
            lines.append("")
            lines.append("### Loops with key/byte evidence but no crypto pattern label")
            lines.append("")
            lines.append("(structural matcher returned `unknown.utility` — "
                         "but co-located crypto events or cipher constants "
                         "suggest the loop is crypto-relevant; review)")
            lines.append("")
            lines.append("| loop | label | crypto calls | byte-const hits |")
            lines.append("|---|---|---|---|")
            for u in ulev[:15]:
                # defensive .get() on byte_const_hits and
                # related u[...] fields so an entry missing the field does
                # not KeyError the entire report.
                hits = ", ".join(sorted({a for a in (u.get("byte_const_hits") or []) if a})) or "—"
                lines.append(
                    f"| {u.get('loop_id', '?')} | `{u.get('pattern_label', '?')}` | "
                    f"{u.get('crypto_calls', 0)} | {hits} |")
        lines.append("")

    # ── Key derivation chain graph (paper §III)
    if chain is not None and chain.get("status") != "disabled":
        lines.append("## Key-flow graph")
        lines.extend(_rng_lines(crypto_summary, chain))
        lines.append("")
        cs = chain.get("stats") or {}
        lines.append(
            f"- nodes={cs.get('node_count', 0)}, "
            f"edges={cs.get('edge_count', 0)}, "
            f"sources={cs.get('source_count', 0)}, "
            f"sinks={cs.get('sink_count', 0)}, "
            f"embedded_roots={cs.get('embedded_root_count', 0)}, "
            f"depth={cs.get('max_chain_depth', 0)}")
        if cs.get("symmetric_sink_count", 0):
            lines.append(
                f"- Symmetric sinks without observed RNG ancestry "
                f"**{cs.get('symmetric_sinks_without_rng_ancestor', 0)}/{cs['symmetric_sink_count']}**")
        if cs.get("rng_to_keygen_path_count", 0):
            lines.append(
                f"- rng→keygen reachability paths: "
                f"{cs.get('rng_to_keygen_total', cs.get('rng_to_keygen_path_count'))} "
                f"(source quality requires separate evidence)")

        edges = chain.get("edges") or []
        if edges:
            edges = sorted(edges, key=lambda e: -e.get("count", 0))[:15]
            lines.append("")
            lines.append("### Top derivation edges (by call count)")
            lines.append("")
            lines.append("| parent → child | api | kind | count | in/out len |")
            lines.append("|---|---|---|---|---|")
            # harden every edge field with .get() defaults
            # so a missing field in an upstream-produced edge entry does not
            # KeyError the whole case study.
            for e in edges:
                lines.append(
                    f"| {e.get('parent', '?')} → {e.get('child', '?')} | "
                    f"`{e.get('api', '?')}` | {e.get('kind', '?')} | {e.get('count', 0)} | "
                    f"{e.get('in_len_total', 0)}/{e.get('out_len_total', 0)} |")
        lines.append("")

    # ── Cipher constants (loop-immediate magic-byte scan)
    if cipher_constants is not None:
        lines.append("## Cipher constants")
        lines.append("")
        status = cipher_constants.get("status", "skipped")
        lines.append(f"- Status: **{status}**")
        if cipher_constants.get("reason"):
            lines.append(f"- Reason: {cipher_constants['reason']}")
        by_const = cipher_constants.get("by_constant") or {}
        if by_const:
            lines.append("")
            lines.append("| algo::constant | hits |")
            lines.append("|---|---|")
            for k, v in sorted(by_const.items(), key=lambda kv: (-kv[1], kv[0])):
                lines.append(f"| `{k}` | {v} |")
        lines.append("")

    # ── Symmetric key algorithm inference
    if sym_key_inference is not None and sym_key_inference.get("status") != "disabled":
        lines.append("## Symmetric key inference")
        lines.append("")
        si = sym_key_inference
        for family, count in sorted((si.get("by_verified_family") or {}).items()):
            lines.append(f"- Verified {family} operations: {count}")
        if si.get("candidate_only"):
            lines.append(f"- Tagged keys with size hints only: {si['candidate_only']}")
            lines.append("- Size hints do not count as identified algorithms.")
        by = si.get("by_inferred_algo") or {}
        for algorithm, count in sorted(by.items()):
            lines.append(f"- Inferred {algorithm} candidates: {count}")
        lines.append(f"- Rules loaded: {si.get('rules_loaded', 0)}; "
                     f"keys total={si.get('total_keys', 0)}, "
                     f"with explicit algorithm={si.get('with_algorithm_in', 0)}, "
                     f"verified by operation={si.get('verified_operations', 0)}, "
                     f"newly inferred={si.get('inferred', 0)}")
        if by:
            lines.append("")
            lines.append("| inferred algo | keys |")
            lines.append("|---|---|")
            for algo, n in sorted(by.items(), key=lambda kv: (-kv[1], kv[0])):
                lines.append(f"| `{algo}` | {n} |")
        lines.append("")

    # ── Loop clusters (structural fingerprint compaction)
    if clusters is not None and clusters.get("status") != "disabled":
        lines.append("## Loop clusters")
        lines.append("")
        st = clusters.get("stats") or {}
        big = st.get("largest_cluster") or {}
        lines.append(
            f"- {st.get('input_loops', 0)} captured loop instances → "
            f"**{st.get('cluster_count', 0)} unique structural clusters** "
            f"(compaction ratio "
            f"{st.get('compaction_ratio', 0.0):.2f})")
        if big:
            lines.append(
                f"- largest cluster: **{big.get('loop_count', 0)}× "
                f"`{big.get('label')}`** "
                f"(cluster `{big.get('cluster_id')}`)")
        cl = list((clusters.get("clusters") or {}).values())
        if cl:
            # Captures can stop early. The number of sites is observable.
            cl.sort(key=lambda c: (-(c.get("loop_count") or 0),
                                   c.get("label") or "", c.get("cluster_id") or ""))
            lines.append("")
            lines.append("### Per-cluster summary (by loop count)")
            lines.append("")
            lines.append("Iteration counts are observations and may be partial.")
            lines.append("")
            lines.append("| cluster | n× | label | image | conf | "
                         "observed iters | range | header | mnemonics |")
            lines.append("|---|---|---|---|---|---|---|---|---|")
            for c in cl[:50]:
                act = c.get("activity") or {}
                _ = act  # activity intentionally omitted to keep row narrow
                mh = c.get("mnemonic_head") or ""
                if len(mh) > 60:
                    mh = mh[:60] + "…"
                lines.append(
                    f"| `{c['cluster_id']}` | "
                    f"{c['loop_count']} | "
                    f"`{c['label']}` | "
                    f"`{c['image_module'] or '?'}` | "
                    f"{c.get('confidence') if c.get('confidence') is not None else '—'} | "
                    f"{c['total_iters']:,} | "
                    f"{c['range_size']}B | "
                    f"`{c.get('header') or '?'}` | "
                    f"`{mh}` |")
            if len(cl) > 50:
                lines.append(f"\n(+{len(cl) - 50} more clusters)")
        lines.append("")

    # ── Global summary
    lines.append("## Global loop label summary")
    lines.append("")
    lines.append("| label | count |")
    lines.append("|---|---|")
    from collections import Counter
    # replace bare '?' label with '(unlabeled)' so the
    # global summary table reads as English rather than showing a question
    # mark token mixed in with real label names.
    label_counter = Counter(
        (cls.get("label") or "(unlabeled)") for cls in loop_labels.values())
    for lbl, cnt in label_counter.most_common():
        lines.append(f"| `{lbl}` | {cnt} |")
    lines.append("")

    # ── Top loops by score
    lines.append("## Top loops by analytical value")
    lines.append("")
    for _k, lid, L, cls, io_sum, cs_sum in ranked:
        lines.append(f"### Loop {lid} — `{cls.get('label')}` "
                     f"(conf={cls.get('confidence')})")
        lines.append("")
        lines.append(f"- header `{L.get('header')}` → backedge "
                     f"`{L.get('backedge')}` → end `{L.get('loop_end')}`  "
                     f"(range {L.get('range_size')}B, "
                     f"{L.get('instruction_count')} insns)")
        lines.append(f"- image: `{L.get('image_path')}` "
                     f"(role=`{cls.get('image_role')}`)")
        lines.append(f"- iterations: capture={L.get('iteration_at_capture')} "
                     f"final={L.get('final_iterations')}")
        a = cls.get("activity") or {}
        lines.append(f"- activity: mem_r={a.get('mem_r')} mem_w={a.get('mem_w')} "
                     f"calls={a.get('calls')} calc={a.get('calc')} "
                     f"xor={a.get('xor')}")
        if io_sum:
            lines.append(f"- IO inside loop: total={io_sum['total']} "
                         f"groups={io_sum.get('by_group')}")
            top_apis = list(io_sum.get("by_api", {}).items())[:5]
            if top_apis:
                lines.append("  - top APIs: "
                             + ", ".join(f"`{k}`×{v}" for k, v in top_apis))
        if cs_sum:
            lines.append(f"- crypto inside loop: crypto_calls={cs_sum['crypto_calls']} "
                         f"memop_calls={cs_sum['memop_calls']} "
                         f"kinds={cs_sum.get('by_kind')}")
            top_apis = list(cs_sum.get("by_api", {}).items())[:5]
            if top_apis:
                lines.append("  - top APIs: "
                             + ", ".join(f"`{k}`×{v}" for k, v in top_apis))
        apis_in_body = (L.get("_disasm") or {}).get("apis_called") or []
        if apis_in_body:
            lines.append(f"- call targets inside body: "
                         + ", ".join(f"`{a}`" for a in apis_in_body[:8]))
        if cls.get("matches"):
            lines.append("- pattern matches (top 5):")
            for m in cls["matches"][:5]:
                lines.append(f"  - `{m['name']}` cat=`{m['category']}` "
                             f"conf={m['confidence']}")
        if cls.get("suppressed_crypto"):
            lines.append("- suppressed crypto-* (image-role gate): "
                         + ", ".join(f"`{m['name']}`"
                                     for m in cls["suppressed_crypto"]))

        listing = disasm.render_listing(L, max_lines=20)
        if listing:
            lines.append("")
            lines.append("```")
            lines.append(listing)
            lines.append("```")
        lines.append("")

    # atomic + LF-only write (see _atomic_write_text).
    _atomic_write_text(out_path, "\n".join(lines))
