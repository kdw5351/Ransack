"""Shared adapter that flattens a Ransack analysis_report.json into
the fields the three legacy report generators (flow_report.md / report.md /
unified_report.md) historically consumed.

Single source of truth so the three report writers stay consistent.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if __package__ and "." in __package__:
    from ..analysis.profiles import output_name
    from ..analysis.cross_axis.correlation import combine
    from ..analysis.findings.algorithm_findings import from_saved, LABELS, _kind, family_sets
    from ..analysis.key_flow.key_evidence import HOOKED_RNG, candidate_value, captured_values
    from ..analysis.key_flow.crypto_summary import _basename, rng_activity
    from ..analysis.key_flow.chain import KEYGEN_API_KINDS
    from ..analysis.findings.recovery_cases import CSP_APIS, event_counts
    from ..analysis.loaders import snapshot_status
    from ..analysis.findings.stage_profile import count_encrypt_calls, count_symmetric_encrypt_calls
    from ..analysis.key_flow.byte_signature_scanner import _EXPORT_APIS, exported_private_blobs, rsa_blob_counts
else:
    from analysis.profiles import output_name
    from analysis.cross_axis.correlation import combine
    from analysis.findings.algorithm_findings import from_saved, LABELS, _kind, family_sets
    from analysis.key_flow.key_evidence import HOOKED_RNG, candidate_value, captured_values
    from analysis.key_flow.crypto_summary import _basename, rng_activity
    from analysis.key_flow.chain import KEYGEN_API_KINDS
    from analysis.findings.recovery_cases import CSP_APIS, event_counts
    from analysis.loaders import snapshot_status
    from analysis.findings.stage_profile import count_encrypt_calls, count_symmetric_encrypt_calls
    from analysis.key_flow.byte_signature_scanner import _EXPORT_APIS, exported_private_blobs, rsa_blob_counts

RNG_APIS = HOOKED_RNG
EXPORT_APIS = tuple(sorted(_EXPORT_APIS))
_MISSING = object()

def _safe_get(d: Any, *keys, default=None):
    # Missing and null paths use the default. Keep zero and False.
    if not keys:
        return d if d is not None else default
    cur = d
    for k in keys:
        if cur is None:
            return default
        if isinstance(cur, dict):
            cur = cur.get(k, _MISSING)
            if cur is _MISSING:
                return default
        else:
            return default
    return cur if cur is not None else default

def _family_tag(trace_root: Path) -> str:
    # Use folder names only for report grouping.
    name = trace_root.name
    if name.startswith("trace_"):
        name = name[len("trace_"):]
    return name.split("_")[0].lower()

def _api_count(ar: dict, api_name: str) -> int:
    return int(_safe_get(ar, "crypto_global", "by_api", api_name, default=0) or 0) + \
           int(_safe_get(ar, "io_global", "by_api", api_name, default=0) or 0)

REPORT_SEMANTICS = "observations-v6"
_QUALITY_ORDER = ("no_activity_observed", "activity_observed",
                  "encrypt_api_observed", "encrypt_api_and_write_observed")


def _encryption_attempts(ar: dict) -> int:
    """Direction-specific calls, including failed attempts. Never infer success."""
    measured = _safe_get(ar, "behavior_profile", "stage4_encrypt", "encrypt_calls")
    if type(measured) is int and measured >= 0:
        return measured
    # Historical stage counts include operations in both directions.
    return count_encrypt_calls(_safe_get(ar, "crypto_global", "by_api", default={}))


def _valid_loop_items(ar):
    return ((lid, lp) for lid, lp in (ar.get("loops") or {}).items()
            if isinstance(lp, dict) and snapshot_status(lp) == "valid")


def _infer_execution_quality(ar: dict) -> str:
    writes = _safe_get(ar, "behavior_profile", "stage5_fileops", "writes", default=0) or 0
    attempts = _encryption_attempts(ar)
    # Ignore metadata-only event streams.
    cg = ar.get("crypto_global") or {}
    crypto_total = cg.get("merged_call_count", cg.get("total_events")) or 0
    if cg.get("by_api") and set(cg["by_api"]) == {"?"}:
        crypto_total = 0
    io_total = _safe_get(ar, "io_global", "total_events", default=0) or 0
    has_loop = (any(_valid_loop_items(ar)) if ar.get("loops") else
                _safe_get(ar, "behavior_profile", "stage3_loops", "total_hot_loops", default=0))

    if attempts:
        return "encrypt_api_and_write_observed" if writes else "encrypt_api_observed"
    if writes or has_loop or crypto_total or io_total or ar.get("cryptographic_findings"):
        return "activity_observed"
    return "no_activity_observed"

def _recovery_tier(passed: int, total: int, exec_quality: str) -> str:
    """Keep predicate evidence separate from capture quality and validation."""
    if passed > 0:
        return "RC_MATCHED"
    if not total or exec_quality in ("no_activity_observed", "pin_attach_failed"):
        return "UNASSESSED"
    return "NO_RC_MATCH"

def _findings(ar: dict) -> dict:
    # Legacy reports lack the instruction paths needed for verification.
    if "cryptographic_findings" in ar:
        return {name: ar.get(name, [] if name != "findings_version" else None) for name in
                ("cryptographic_findings", "unassigned_key_refs", "key_references",
                 "findings_version")}
    return from_saved(dict(ar, loops=dict(_valid_loop_items(ar))))


def _key_chain_depth(ar: dict) -> int:
    return int(_safe_get(ar, "chain", "stats", "max_chain_depth", default=0) or 0)

def _residue_tags(residue: dict) -> str:
    """Current traces count distinct tags. Older reports may list their IDs."""
    for field in ("unique_tags_with_hit", "unique_tags"):
        tags = residue.get(field)
        if type(tags) is int and tags >= 0:
            return str(tags)
        if isinstance(tags, list):
            return ", ".join(map(str, tags[:6])) if tags else "0"
    return "(not recorded)"


def _extract_recovery_details(passed_case: dict, ar: dict) -> list[tuple[str, str]]:
    """Report the evidence used by this recovery predicate."""
    def verified_key_name(index):
        names = {ref.get("algorithm") for ref in ar.get("key_references") or ()
                 if ref.get("inventory") == "sym_keys" and ref.get("index") == index
                 and ref.get("process") == ar.get("_primary_process")
                 and ref.get("relation") in {"explicit identifier", "verified operation"}
                 and ref.get("algorithm")}
        return next(iter(names)) if len(names) == 1 else "?"

    case_id = (passed_case.get("case_id") or "").upper()
    cs = ar.get("crypto_global") or {}
    by_api = (cs.get("by_api") or {})
    residue = ar.get("residue") or {}

    if case_id == "RC-01":
        counts = cs.get("evidence_by_api", by_api) or {}
        hits = list(exported_private_blobs(ar.get("byte_signatures") or {}))
        if not hits:
            return [("Status", "No validated private export details retained")]
        blob = hits[0]
        fmt = blob.get("format") or blob.get("magic") or "RSA private blob"
        return [
            ("Export API calls", str(sum(counts.get(k, 0) for k in _EXPORT_APIS))),
            ("Validated private export observations", str(len(hits))),
            ("Blob format", f"`{fmt}`"),
            ("Blob length", f"{blob.get('blob_size') or '?'} B"),
            ("Is private?", "yes"),
        ]

    if case_id in ("RC-02", "RC-03"):
        counts = event_counts({"crypto_summary": cs, "io_summary": ar.get("io_global")})
        if case_id == "RC-02":
            title = "Key generation APIs (context)"
            apis = ("BCryptGenerateKeyPair", "CryptGenKey",
                    "BCryptFinalizeKeyPair", "RSA_generate_key_ex")
            threshold = "HIGH"
        else:
            title = "CryptoAPI context and key calls"
            apis = CSP_APIS
            threshold = "MID, RC-03 = wanakiwi 128B window"
        calls = ", ".join(f"`{api}`={counts[api]}" for api in apis if counts[api])
        rcl = residue.get("residue_class") or residue.get("class")
        matches = residue.get("total_matches", 0)
        items = [
            (title, calls or "(none observed)"),
            ("Residue class", f"`{rcl}` (threshold = {threshold})"),
            ("Residue matches", str(matches)),
            ("Unique tags", _residue_tags(residue)),
        ]
        if case_id == "RC-03":
            items.append(("Evidence", "A candidate divides an observed modulus. Both may originate in one snapshot."))
        promotion = residue.get("byte_sig_promotion") or {}
        if matches == 0 and promotion.get("to") and promotion.get("from") != promotion["to"]:
            reasons = ", ".join(promotion.get("reasons") or []) or "unspecified"
            items.append(("Residue promotion",
                          f"`{promotion.get('from')}` → `{promotion['to']}` via {reasons}"))
        return items

    if case_id == "RC-06":
        artifacts = []
        for e in passed_case.get("evidence") or []:
            obs = str(e.get("observed") or "")
            if "decisive artifact" in obs.lower():
                artifacts.append(obs)
        bs = ar.get("byte_signatures") or {}
        aes_keys = bs.get("aeskeyfind_keys") or sorted(
            {h.get("key_hex") for h in (bs.get("aeskeyfind_hits") or []) if h.get("key_hex")})
        items = [
            ("Decisive artifacts", "; ".join(artifacts) or "(captured on-trace)"),
            ("Residue class", f"`{residue.get('residue_class') or residue.get('class')}`"),
            ("Residue matches", str(residue.get("total_matches", 0))),
        ]
        if aes_keys:
            shown = "\n".join(f"  - `{k}`" for k in aes_keys[:8])
            items.append(("AES key schedules recovered", f"{len(aes_keys)} distinct\n{shown}"))
            items.append(("Validation", "A consistent schedule is a candidate. Check the output against "
                          "a known original or a documented structural validation criterion. "
                          "Entropy alone cannot verify a key."))
        items.append(("Recovery basis", "Constants, key signatures, and family markers are leads. "
                      "They do not establish a file-specific key or successful recovery."))
        return items

    if case_id == "RC-04":
        keys = cs.get("sym_keys") or []
        captured = [k for k in keys if candidate_value("sym_keys", k)]
        if captured:
            k0 = captured[0]
            hexstr = k0["hex"]
            kl = k0.get("len") or "?"
            algo = verified_key_name(next(i for i, k in enumerate(keys) if k is k0))
            src = k0.get("source") or "?"
            items = [
                ("Scope", "Candidate in this process. Its role in the flagged operation is unverified."),
                ("Key bytes", f"`{hexstr}`"),
                ("Algorithm", f"{algo}, {kl} B"),
                ("Source", f"`{src}`"),
            ]
            prov = k0.get("snapshot_provenance") or {}
            if prov:
                items.append((
                    "Provenance",
                    f"`{prov.get('snapshot_file')}` offset "
                    f"{prov.get('offset_in_file', 0)} @ buf "
                    f"0x{prov.get('buf_address')}"
                ))
            items.append(("Total sym_keys", str(len(keys))))
            return items
        # Legacy reports may retain a verified operation but no usable key bytes.
        for index, row in enumerate(keys):
            if isinstance(row, dict):
                return [("Algorithm", f"{verified_key_name(index)}, {row.get('len', '?')} B"),
                        ("Key bytes", "NOT_CAPTURED")]
        return [("Status", "No complete symmetric key candidate in this report")]

    if case_id == "RC-05":
        rng = _process_rng(ar)
        if rng["legacy"] or passed_case.get("name") != "observed_rng_output":
            return [("Historical RC-05", "Original predicate retained. Output counts unavailable.")]
        return [
            ("RNG attempts / outputs", f'{rng["attempts"]} / {rng["output_calls"]}'),
            ("Output APIs", ", ".join(f"`{k}`={v}" for k, v in sorted(rng["output_by_api"].items()))),
            ("Direct bytes with known length", str(rng["direct_bytes"])),
            ("Outputs with unknown status", str(rng["status_unknown"])),
            ("Generation or derivation links", str(rng["keygen_paths"]) if rng["keygen_paths"] else "None observed"),
            ("Interpretation", "Recovery lead only. Predictability and file recovery unverified."),
        ]

    if case_id == "RC-07":
        _, _, candidates, linked = _key_evidence(ar)
        sources = {"sym_keys": "Symmetric candidates",
                   "wrapped_session_keys": "Candidates at a wrapping input",
                   "plaintext_key_blob_hits": "Imported keys with observed use"}
        values = {}
        details = []
        for bucket, label in sources.items():
            distinct = {value: None for ref, value in candidates.items()
                        if ref[0] == bucket and (bucket != "plaintext_key_blob_hits" or ref in linked)}
            if distinct:
                details.append((label, str(len(distinct))))
                values.update(distinct)
        rows = [("Keys with captured bytes", str(len(values))), *details]
        if values:
            samples = "\n".join(f"  - `{v}`" for v in list(values)[:5])
            rows.append(("Captured key samples", "\n" + samples))
        if cs.get("cipher_mode"):
            rows.append(("Chaining mode (recovered)", f"`{cs['cipher_mode']}`"))
        ivs = list(cs.get("iv_candidates") or ())
        ivs.extend(k["iv_hex"] for k in cs.get("wrapped_session_keys") or ()
                   if candidate_value("wrapped_session_keys", k) and k.get("iv_hex"))
        if ivs:
            rows.append(("IV candidate(s)", ", ".join(f"`{v}`" for v in list(dict.fromkeys(ivs))[:3])))
        reason = next((e.get("observed") for e in passed_case.get("evidence") or ()
                       if isinstance(e, dict) and e.get("primitive") == "file_present" and e.get("ok")), None)
        rows.append(("decryption_essentials.json",
                     (reason or "presence not recorded").removeprefix("decryption_essentials.json: ")))
        return rows

    return [("Status", "—")]

def _extract_recovery_value(passed_case: dict, ar: dict) -> str:
    """Backward-compat single-line summary.
    Builds a comma-joined "label: value" string from _extract_recovery_details.
    Kept on the record for sample_view.json consumers that scan a flat string.
    """
    items = _extract_recovery_details(passed_case, ar)
    return "; ".join(
        f"{label}={value}".replace("\n  - ", "[").rstrip("[") + ("]" if "\n  - " in value else "")
        for label, value in items
    )

def _strict_passed_cases(ar: dict) -> list[dict]:
    out = []
    for c in (_safe_get(ar, "recovery_cases", "passed", default=[]) or []):
        if not isinstance(c, dict):
            continue
        evidence_summary = [
            {"primitive": e.get("primitive"), "observed": e.get("observed")}
            for e in (c.get("evidence") or [])
            if isinstance(e, dict) and e.get("ok")
        ]
        details = _extract_recovery_details(c, ar)
        out.append({
            "case_id": c.get("case_id") or c.get("id"),
            "name": c.get("name"),
            "strategy": c.get("strategy"),
            "confidence": c.get("confidence_when_met"),
            "lead_only": c.get("lead_only", False),
            "recovery_value": _extract_recovery_value(c, ar),
            "recovery_details": [{"label": l, "value": v} for l, v in details],
            "evidence_matched": evidence_summary,
        })
    return out

def _failed_cases(ar: dict) -> list[dict]:
    out = []
    for c in (_safe_get(ar, "recovery_cases", "failed", default=[]) or []):
        if not isinstance(c, dict):
            continue
        blocking = []
        for ev in (c.get("blocking_evidence") or []):
            if isinstance(ev, dict):
                blocking.append({
                    "primitive": ev.get("primitive"),
                    "observed": ev.get("observed"),
                    "support": ev.get("support"),
                })
        out.append({
            "case_id": c.get("case_id") or c.get("id"),
            "name": c.get("name"),
            "strategy": c.get("strategy"),
            "confidence": c.get("confidence_when_met"),
            "blocking": blocking,
        })
    return out

def _loop_category_breakdown(ar: dict) -> tuple[dict, dict]:
    """Returns (by_category, by_label) where each value is {clusters: int, iters: int}."""
    cat_clusters = defaultdict(set)
    cat_iters = defaultdict(int)
    label_clusters = defaultdict(set)
    label_iters = defaultdict(int)
    label_to_cat = {}

    for lid, lp in _valid_loop_items(ar):
        cat = lp.get("category") or "other"
        label = lp.get("label") or "unknown.utility"
        cluster_id = lp.get("cluster_id") or lid
        iters = int(lp.get("final_iterations") or lp.get("iteration_at_capture") or 0)
        if iters <= 0:
            continue
        cat_clusters[cat].add(cluster_id)
        cat_iters[cat] += iters
        label_clusters[label].add(cluster_id)
        label_iters[label] += iters
        label_to_cat[label] = cat

    by_cat = {c: {"clusters": len(cat_clusters[c]), "iters": cat_iters[c]} for c in cat_clusters}
    by_label = {
        lab: {"clusters": len(label_clusters[lab]),
              "iters": label_iters[lab],
              "category": label_to_cat[lab]}
        for lab in label_clusters
    }
    return by_cat, by_label

CATEGORY_DESCRIPTIONS = {
    "memory_string_ops": "Memory/string helpers (memcpy_dword, memcmp_dword — Windows runtime activity)",
    "other": "Uncategorized",
    "string_processing": "String parsing (kill-list, target extension, ransom note template)",
    "control_flow": "Control flow dispatch (indirect call, virtual table, jump table)",
    "memory_ops": "Memory init/allocation (memset, RtlAllocateHeap walker)",
    "memory_copy": "Memory copy / move primitives (memcpy, RtlMoveMemory)",
    "memory_pack": "Memory pack/unpack & bit-shuffle (packer stub, struct serialisation)",
    "anti_analysis": "Anti-debug / anti-VM loops (sleep, timing checks, IsDebuggerPresent)",
    "crypto": "Crypto-labelled loops (AES round/sbox, ChaCha quarter, XOR stream/chain, TEA round, hash compress)",
    "crypto.encryption": "Encryption loops (AES round, ChaCha quarter, hash compress — core ransomware activity)",
    "degenerate": "Single-instruction or empty body (NOP probe)",
    "filesystem_io": "Filesystem read/write pair (encrypted file output)",
    "file_io": "Filesystem read/write pair (encrypted file output)",
    "fs": "Filesystem read/write pair (encrypted file output)",
    "counters": "Simple counter loops (loop counter increment)",
    "fallback": "Fallback / unclassified loops (no rule fired — likely benign Windows runtime utility)",
    "string": "String operations (strcmp, case_convert, tokeniser)",
    "hash": "Hash compression rounds (SHA-2, MD5 round body)",
    "kdf": "Key derivation primitives (PBKDF2 iteration, HKDF expand)",
    "rng": "RNG / entropy mixing loops",
    "io_loop": "I/O dispatch loops (per-file walk, recursive directory traversal)",
    "anti_forensic": "Anti-forensic loops (secure-wipe, shadow-copy deletion, log clearing)",
    "encoding": "Encoding / transcoding loops (base64, hex, URL, custom alphabet)",
    "memory_compare": "Memory comparison loops (memcmp-style scan for a match)",
    "memory_init": "Memory initialisation / fill loops (memset-style)",
    "memory_process": "Bulk buffer-processing loops (transform over a memory region)",
    "memory_scan": "Memory-scanning loops (search a region for a pattern or marker)",
    "stack_op": "Stack-manipulation loops (push/pop runs, frame setup)",
    "crypto_or_mask_mix": "Ambiguous: XOR/mask arithmetic that may be a cipher core or bit-masking / obfuscation",
    "crypto_or_pointer_mix": "Ambiguous: cipher-like arithmetic interleaved with pointer walking (needs disambiguation)",
}

def _iteration_summary(ar: dict) -> dict:
    """Describe the counts available in the displayed process."""
    loops = [lp for _, lp in _valid_loop_items(ar)]
    final = sum(lp.get("final_iterations") is not None for lp in loops)
    partial = sum(lp.get("final_iterations") is None
                  and lp.get("iteration_at_capture") is not None for lp in loops)
    return dict(captured=len(loops), with_final=final, capture_only=partial,
                missing=len(loops) - final - partial)


def _scored_loops(ar: dict, n=10) -> list[dict]:
    scored = []
    for lid, lp in _valid_loop_items(ar):
        iters = int(lp.get("final_iterations") or lp.get("iteration_at_capture") or 0)
        if iters <= 0:
            continue
        crypto_calls = int(_safe_get(lp, "crypto_summary", "crypto_calls", default=0) or 0)
        conf = float(lp.get("confidence") or 0.0)
        label = lp.get("label") or ""
        score = (1 + crypto_calls * 5) * (1 + conf * 2)
        if label.startswith("crypto."):
            score *= 2
        scored.append({
            "loop_id": str(lid),
            "iteration_source": "final" if lp.get("final_iterations") is not None else "capture",
            "score": int(score),
            "label": label,
            "iters": iters,
            "header": f"0x{lp.get('header')}" if lp.get("header") else None,
            "cluster_id": lp.get("cluster_id"),
            "image_module": lp.get("image_module"),
        })
    scored.sort(key=lambda x: (-x["score"], x["loop_id"]))
    return scored[:n]

def _load_dll_names_from_images(trace_root: Path) -> list[str]:
    """When `analysis_report.loaded_dlls.list` is empty, recover DLL names from
    the raw `images_*.jsonl` streams the pintool emitted."""
    names: list[str] = []
    seen: set[str] = set()
    candidates: list[Path] = []
    for sub in (trace_root, *(p for p in trace_root.iterdir() if p.is_dir() and p.name.startswith("proc_"))):
        candidates.extend(sorted(sub.glob("images_*.jsonl")))
    for jl in candidates:
        try:
            with jl.open("r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    path = rec.get("path") or rec.get("image_path")
                    if not path:
                        continue
                    base = path.replace("/", "\\").split("\\")[-1]
                    if not base:
                        continue
                    bl = base.lower()
                    if bl in seen:
                        continue
                    seen.add(bl)
                    names.append(base)
        except Exception:
            continue
    return names

def _ransomflow_done(trace_root: Path) -> dict | None:
    """The `ransomflow_done.json` sidecar always has runtime + peak WSS even
    when analysis_report.runtime is null. ONLY emitted on clean PIN shutdown
    — crash / abort traces will not have it (see `_runtime_from_mtimes`)."""
    candidates = [trace_root / "ransomflow_done.json"]
    for proc in sorted(trace_root.glob("proc_*")):
        candidates.append(proc / "ransomflow_done.json")
    for p in candidates:
        if p.exists():
            try:
                with p.open("r", encoding="utf-8") as fh:
                    return json.load(fh)
            except Exception:
                continue
    return None

def _runtime_from_mtimes(trace_root: Path) -> tuple[float | None, str]:
    """Fallback when ransomflow_done.json is missing — PIN crashed before the
    clean-shutdown write. Estimates runtime from the spread of mtimes across
    the PIN-emitted artifacts (proc_info.json, loop_*.{bin,json},
    *_events_*.jsonl, *_snapshots_*.jsonl).

    Returns (seconds, source) where source describes which method produced the
    value (\"clean\", \"mtime\", or \"none\")."""
    pin_glob_patterns = (
        "proc_*/proc_info.json",
        "proc_*/loop_*.json",
        "proc_*/loop_*.bin",
        "proc_*/crypto_events_*.jsonl",
        "proc_*/io_events_*.jsonl",
        "proc_*/io_summary_*.jsonl",
        "proc_*/key_residue_snapshots_*.jsonl",
        "proc_*/images_*.jsonl",
        "proc_*/loop_events.jsonl",
    )
    times: list[float] = []
    for pat in pin_glob_patterns:
        for p in trace_root.glob(pat):
            try:
                times.append(p.stat().st_mtime)
            except OSError:
                continue
    if len(times) < 2:
        return None, "none"
    span = max(times) - min(times)
    if span <= 0:
        return None, "none"
    return round(span, 3), "mtime"

def _pin_attach_failed(trace_root: Path) -> bool:
    """Captured events outweigh errors from earlier launch attempts."""
    procs = [p for p in trace_root.glob("proc_*") if p.is_dir()]
    for proc_dir in procs or [trace_root]:
        done = proc_dir / "ransomflow_done.json"
        try:
            if done.is_file() and done.stat().st_size > 0:
                return False
        except OSError:
            pass
        # Event logs can survive an interrupted capture.
        for pattern in ("loop_*.bin", "blocks_[0-9]*.bin", "repeated_blocks.bin", "key_residue_snapshots_*.jsonl",
                        "crypto_events_*.jsonl",
                        "io_events_*.jsonl",
                        "io_summary_*.jsonl",
                        "images_*.jsonl"):
            for chunk in proc_dir.glob(pattern):
                try:
                    if chunk.is_file() and chunk.stat().st_size > 0:
                        return False
                except OSError:
                    continue

    # Fall back to console diagnostics.
    for p in trace_root.glob("pin_stderr_*.log"):
        try:
            if p.stat().st_size > 0:
                return True
        except OSError:
            continue
    for p in trace_root.glob("pin_stdout_*.log"):
        try:
            with p.open("r", encoding="utf-8", errors="ignore") as fh:
                head = fh.read(512)
            head_lower = head.lower()
            if ("Failure to map DLL" in head) or (
                "ransomflow" in head_lower and "fail" in head_lower
            ):
                return True
        except OSError:
            continue
    return False

def _heuristic_role(name: str) -> str:
    ln = name.lower()
    if "crypt" in ln or ln in ("rsaenh.dll", "bcrypt.dll", "ncrypt.dll", "bcryptprimitives.dll"):
        return "crypto.provider" if ("enh" in ln or "bcrypt" in ln) else "crypto.primitive"
    if ln in ("ole32.dll", "oleaut32.dll", "combase.dll"):
        return "com"
    if ln in ("kernel32.dll", "kernelbase.dll", "ntdll.dll", "advapi32.dll",
              "win32u.dll", "rpcrt4.dll", "sechost.dll"):
        return "system.api_core"
    if ln in ("user32.dll", "gdi32.dll", "shell32.dll", "comctl32.dll",
              "gdi32full.dll", "shcore.dll", "uxtheme.dll", "imm32.dll"):
        return "gui"
    if ln.startswith("msvc") or ln.startswith("vcruntime"):
        return "runtime.cpp"
    if "crt" in ln or ln in ("ucrtbase.dll", "ucrtbased.dll"):
        return "runtime.crt"
    if ln.endswith(".pyd") or "python" in ln:
        return "runtime.python"
    if "mscoree" in ln or "clr" in ln or "fusion" in ln:
        return "runtime.dotnet"
    if ln in ("ws2_32.dll", "wininet.dll", "winhttp.dll", "iphlpapi.dll", "dnsapi.dll"):
        return "network"
    if "wmi" in ln:
        return "wmi"
    if ln in ("psapi.dll", "version.dll", "winmm.dll"):
        return "system.misc"
    if ln.endswith(".nls") or ln.endswith(".dat"):
        return "system.misc"
    return "library.unknown"

def _loaded_dll_names(ar: dict, trace_root: Path | None = None) -> list:
    """The loaded-DLL basenames for a trace, taken from analysis_report or, if
    that list is empty, recovered from the captured images."""
    dlls = _safe_get(ar, "loaded_dlls", "list", default=[]) or []
    names: list[str] = []
    if isinstance(dlls, list) and dlls:
        if isinstance(dlls[0], str):
            names = list(dlls)
        else:
            for d in dlls:
                if isinstance(d, dict):
                    bn = d.get("base_name") or d.get("name")
                    if bn:
                        names.append(bn)
    if not names and trace_root is not None:
        names = _load_dll_names_from_images(trace_root)
    return names


def _dll_role_breakdown(ar: dict, dll_roles_catalogue: dict | None,
                        trace_root: Path | None = None) -> dict:
    names = _loaded_dll_names(ar, trace_root)

    roles = defaultdict(int)
    rmap = None
    if dll_roles_catalogue:
        rmap = {k.lower(): v for k, v in dll_roles_catalogue.items()
                if not k.startswith("_comment")}
    for n in names:
        role = None
        if rmap is not None:
            role = rmap.get(n.lower())
        if not role:
            role = _heuristic_role(n)
        if role == "instrumentation":
            continue
        roles[role] += 1
    return dict(roles)

def _evidence_tree(ar: dict) -> dict:
    """Build an evidence-grounded view of what the trace ACTUALLY captured,
    so Stage 10 can render a per-sample tree instead of a fixed template.

    Returns a dict shaped for the Mermaid renderer:
        {
          "rng_apis":    {api: calls}        # only APIs with calls > 0
          "keygen_apis": {api: calls}
          "kdf_apis":    {api: calls}
          "hash_apis":   {api: calls}
          "key_import":  {api: calls}
          "key_export":  {api: calls}
          "sym_sinks":   {api: calls}
          "asym_sinks":  {api: calls}
          "by_kind":     {kind: events}      # rand/keygen/kdf/sym_enc/asym_enc/hash/...
          "chain_src_apis": {api: tag_count} # actual src nodes in chain.nodes
          "chain_embedded_root_apis": {api: tag_count}
          "loops_categories": [{cat, label, clusters, iters, style}, ...]
          "files": {op: count}
        }
    """
    out = {
        "rng_apis": {}, "keygen_apis": {}, "kdf_apis": {}, "hash_apis": {},
        "key_import": {}, "key_export": {},
        "sym_sinks": {}, "asym_sinks": {},
        "by_kind": {},
        "chain_src_apis": defaultdict(int),
        "chain_embedded_root_apis": defaultdict(int),
        "loops_categories": [],
        "files": {},
    }
    by_api = _canonical_counts(ar.get("crypto_global") or {})
    by_kind = _safe_get(ar, "crypto_global", "by_kind", default={}) or {}
    out["by_kind"] = {k: v for k, v in by_kind.items() if v and k != "?"}

    stage2 = _safe_get(ar, "behavior_profile", "stage2_keygen", default={}) or {}
    stage4 = _safe_get(ar, "behavior_profile", "stage4_encrypt", default={}) or {}
    out["rng_apis"] = rng_activity(ar.get("crypto_global") or {})["by_api"]
    for api in stage2.get("keygen_apis", []) or []:
        if by_api.get(api, 0) > 0:
            out["keygen_apis"][api] = by_api[api]
    for api in stage2.get("kdf_apis", []) or []:
        if by_api.get(api, 0) > 0:
            out["kdf_apis"][api] = by_api[api]
    for api in stage4.get("sym_apis", []) or []:
        if by_api.get(api, 0) > 0:
            out["sym_sinks"][api] = by_api[api]
    for api in stage4.get("asym_apis", []) or []:
        if by_api.get(api, 0) > 0:
            out["asym_sinks"][api] = by_api[api]

    for api, ct in by_api.items():
        if not ct or api == "?":
            continue
        if api in out["rng_apis"] or api in out["keygen_apis"] or api in out["kdf_apis"]:
            continue
        if api in out["sym_sinks"] or api in out["asym_sinks"]:
            continue
        if "Hash" in api or "Sha" in api or "Md5" in api:
            out["hash_apis"][api] = ct
        elif "Import" in api or "ImportKey" in api:
            out["key_import"][api] = ct
        elif "Export" in api:
            out["key_export"][api] = ct
        elif "Encrypt" in api and "Asym" not in api:
            out["sym_sinks"][api] = ct

    nodes = _safe_get(ar, "chain", "nodes", default=[]) or []
    for n in nodes:
        if not isinstance(n, dict):
            continue
        born_by = n.get("born_by") or []
        if not born_by:
            continue
        api = _basename(born_by[0]) if isinstance(born_by, list) and born_by else None
        if not api:
            continue
        if n.get("is_src"):
            out["chain_src_apis"][api] += 1
        if n.get("is_embedded_root"):
            out["chain_embedded_root_apis"][api] += 1
    out["chain_src_apis"] = dict(out["chain_src_apis"])
    out["chain_embedded_root_apis"] = dict(out["chain_embedded_root_apis"])

    by_cat, _ = _loop_category_breakdown(ar)
    for cat, info in sorted(by_cat.items(), key=lambda x: (-x[1]["clusters"], x[0])):
        if info["clusters"] <= 0:
            continue
        if cat.startswith("crypto"):
            style = "cryptol"
        elif "anti" in cat:
            style = "antil"
        elif cat in ("filesystem_io", "file_io", "fs"):
            style = "file"
        else:
            style = "other"
        out["loops_categories"].append({
            "cat": cat, "clusters": info["clusters"],
            "iters": info["iters"], "style": style,
        })

    fs = _safe_get(ar, "behavior_profile", "stage5_fileops", default={}) or {}
    for op in ("reads", "writes", "moves", "deletes"):
        if fs.get(op, 0):
            out["files"][op] = fs[op]
    return out


_BEHAVIORAL_APIS = {
    "Injection": (
        # Exclude memory operations that also occur during normal execution.
        "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx",
        "WriteProcessMemory", "NtWriteVirtualMemory",
        "QueueUserAPC", "NtQueueApcThread", "SetWindowsHookEx",
        "VirtualAllocEx", "RtlCreateUserThread",
        "SetThreadContext", "NtSetContextThread",
    ),
    "FileRename": (
        "MoveFile", "MoveFileA", "MoveFileW",
        "MoveFileEx", "MoveFileExA", "MoveFileExW",
        "NtSetInformationFile",
    ),
    "FileDelete": (
        "DeleteFile", "DeleteFileA", "DeleteFileW", "NtDeleteFile",
        "SHFileOperation", "SHFileOperationA", "SHFileOperationW",
    ),
    "C2_Network": (
        "InternetOpen", "InternetConnect", "WinHttpOpen", "WinHttpConnect",
        "HttpSendRequest", "send", "recv", "connect", "WSAConnect",
        "DnsQuery", "DnsQueryA", "DnsQueryW", "getaddrinfo", "gethostbyname",
    ),
    "AntiAnalysis": (
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess", "NtSetInformationThread",
        "OutputDebugString", "FindWindow", "FindWindowA", "FindWindowW",
        "GetTickCount", "QueryPerformanceCounter", "NtDelayExecution",
    ),
}

def _extract_behavioral_evidence(ar: dict) -> dict:
    cg_api = (ar.get("crypto_global") or {}).get("by_api") or {}
    io_api = (ar.get("io_global") or {}).get("by_api") or {}
    combined = Counter(cg_api) + Counter(io_api)
    out = {}
    for cat, apis in _BEHAVIORAL_APIS.items():
        hits = {a: combined.get(a, 0) for a in apis if combined.get(a, 0) > 0}
        if hits:
            total = sum(hits.values())
            top = sorted(hits.items(), key=lambda kv: -kv[1])[:5]
            out[cat] = {
                "total": total,
                "api_count": len(hits),
                "top_apis": [{"api": a, "count": c} for a, c in top],
            }
    out["_pintool_gaps"] = []
    if "C2_Network" not in out:
        out["_pintool_gaps"].append("C2_Network")
    if "AntiAnalysis" not in out:
        out["_pintool_gaps"].append("AntiAnalysis")
    return out

def _detect_evasion_suspected(ar: dict) -> dict:
    cg = ar.get("crypto_global") or {}
    by_kind = cg.get("by_kind") or {}
    by_api = cg.get("by_api") or {}
    io_api = (ar.get("io_global") or {}).get("by_api") or {}
    encrypt_calls = _encryption_attempts(ar)
    file_writes = _safe_get(ar, "behavior_profile", "stage5_fileops", "writes")
    if file_writes is None:
        file_writes = sum(io_api.get(name, 0) for name in
                          ("WriteFile", "NtWriteFile", "WriteFileEx", "WriteFileGather", "NtWriteFileGather"))
    rng_calls = rng_activity(cg)["attempts"]
    total_crypto = sum(by_kind.values())
    rng_ratio = (rng_calls / total_crypto) if total_crypto > 0 else 0.0
    sleep_calls = (by_api.get("NtDelayExecution", 0) + by_api.get("Sleep", 0)
                    + by_api.get("SleepEx", 0))
    flags = []
    if encrypt_calls == 0:
        flags.append("no_encryption_api_observed")
    if file_writes < 5:
        flags.append("few_write_calls" if file_writes else "no_write_calls")
    if total_crypto > 50 and rng_ratio > 0.8 and encrypt_calls == 0:
        flags.append("rng_dominant_no_encrypt_api")
    if sleep_calls > 100 and encrypt_calls == 0:
        flags.append("sleep_loops_no_encrypt")
    suspected = len(flags) >= 2
    return {
        "suspected": suspected,
        "flags": flags,
        "encrypt_calls": encrypt_calls,
        "file_writes": file_writes,
        "rng_calls": rng_calls,
        "rng_ratio": round(rng_ratio, 3),
        "sleep_calls": sleep_calls,
    }

def _key_evidence(ar: dict):
    """One PID only. Keep the source index stable even when earlier rows fail."""
    crypto = ar.get("crypto_global") or {}
    signatures = ar.get("byte_signatures") or {}
    rng = rng_activity(crypto)["output_calls"] > 0
    material = any(row.get("hex") for row in crypto.get("asym_blobs") or ()
                   if isinstance(row, dict))
    candidates = {}
    for bucket in ("sym_keys", "wrapped_session_keys", "plaintext_key_blob_hits",
                   "aeskeyfind_hits", "chacha_state_hits"):
        parsed = bucket.endswith("_hits")
        for index, row in enumerate((signatures if parsed else crypto).get(bucket) or ()):
            if not isinstance(row, dict):
                continue
            value = row.get("key_hex" if parsed else "hex")
            if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", value):
                continue
            material = True
            candidate = candidate_value(bucket, row)
            if candidate is not None:
                candidates[bucket, index] = candidate

    linked = set()
    for ref in ar.get("key_references") or ():
        if not isinstance(ref, dict) or type(ref.get("index")) is not int:
            continue
        if ref.get("process") and ref["process"] != ar.get("_primary_process"):
            continue
        key = (ref.get("inventory"), ref["index"])
        if (key in candidates and (ref.get("tagged_uses") or
                                   ref.get("relation") == "tagged use, inferred family")):
            linked.add(key)
    return rng, material, candidates, linked


def _key_observations(ar: dict) -> dict:
    """Count processes with key observations and linked uses."""
    rng, material, candidates, linked = _key_evidence(ar)
    return {
        "processes_rng_observed": int(rng),
        "processes_material_observed": int(material),
        "processes_key_candidate": int(bool(candidates)),
        "processes_key_linked_use": int(bool(linked)),
    }


_GRAPH_COUNTS = ("sink_count", "embedded_root_count", "symmetric_sink_count",
                 "symmetric_sinks_without_rng_ancestor")


def _graph_totals(counts):
    total = counts["symmetric_sink_count"]
    untraced = counts["symmetric_sinks_without_rng_ancestor"]
    return {**{name: counts[name] for name in _GRAPH_COUNTS},
            "sym_keys_unique": counts["sym_keys_unique"],
            "asym_blobs": counts["asym_blobs"],
            "hardcoded_key_ratio": untraced / total if total else None}


def _activity_counts(ar: dict, trace_keys=None) -> dict:
    """Add process-local tag counts but deduplicate candidate values across processes."""
    ops = _safe_get(ar, "behavior_profile", "stage5_fileops", default={})
    crypto = ar.get("crypto_global") or {}
    keys = captured_values(crypto)
    if trace_keys is not None:
        trace_keys.update(keys)
    stats = _safe_get(ar, "chain", "stats", default={})
    loops = []
    statuses = Counter()
    for lp in (ar.get("loops") or {}).values():
        status = snapshot_status(lp) if isinstance(lp, dict) else "invalid"
        statuses[status] += 1
        if status == "valid":
            loops.append(lp)
    total = len(loops) if statuses else _safe_get(
        ar, "behavior_profile", "stage3_loops", "total_hot_loops", default=0)

    def count(name, *fallback):
        # A measured zero must not be replaced with an API-derived value.
        value = ops.get(name)
        return value if value is not None else sum(_api_count(ar, k) for k in fallback)
    return {
        **_key_observations(ar),
        "sym_keys_unique": len(keys),
        "asym_blobs": len(crypto.get("asym_blobs") or ()),
        **{name: int(stats.get(name) or 0) for name in _GRAPH_COUNTS},
        "writes": count("writes", "NtWriteFile", "WriteFile"),
        "reads": count("reads", "NtReadFile", "ReadFile"),
        "deletes": count("deletes", "DeleteFile", "DeleteFileW"),
        "moves": count("moves", "MoveFileW", "MoveFileExW"),
        "loops_total": total,
        "valid_snapshots": statuses["valid"],
        "incomplete_snapshots": statuses["incomplete"],
        "invalid_snapshots": statuses["invalid"],
        "legacy_snapshots": sum(lp.get("snapshot_complete") is None for lp in loops),
        "loops_crypto_all": sum((lp.get("label") or "").startswith("crypto.") for lp in loops),
        "loops_anti_all": sum((lp.get("label") or "").startswith(("anti.", "anti-", "anti_"))
                              for lp in loops),
        "loops_cipher_all": sum(
            lp.get("label") in LABELS and _kind(LABELS[lp["label"]]) == "cipher"
            for lp in loops),
    }


_REPORTED_APIS = (
    *RNG_APIS, "BCryptEncrypt", "CryptEncrypt", "CPEncrypt", "NCryptEncrypt", *EXPORT_APIS,
    "NtWriteFile", "WriteFile", "NtReadFile",
    "ReadFile", "MoveFileW", "MoveFileExW", "DeleteFile",
    "DeleteFileW", "CreateFile", "CreateFileW",
)


def _canonical_counts(summary):
    counts = Counter()
    for name, n in (summary.get("by_api") or {}).items():
        counts[_basename(name)] += n
    return counts


def _process_rng(ar):
    activity = rng_activity(ar.get("crypto_global") or {})
    graph = ar.get("chain") or {}
    paths = graph.get("rng_to_keygen_paths") or []
    total = (graph.get("stats") or {}).get("rng_to_keygen_total", len(paths))
    links = []
    for path in paths[:4]:
        apis = [_basename(api) for api in path.get("keygen_apis") or ()]
        kinds = path.get("target_kinds") or sorted({KEYGEN_API_KINDS[a] for a in apis if a in KEYGEN_API_KINDS})
        links.append(dict(session_index=path.get("session_index", 0),
                          rng_api=_basename(path.get("rng_api") or ""),
                          keygen_apis=apis, target_kinds=kinds))
    return dict(activity, legacy=bool(activity.get("legacy_counts")), keygen_paths=total, links=links)


def _combine_rng(observations):
    total = Counter()
    maps = {k: Counter() for k in ("by_api", "output_by_api", "failed_by_api",
                                     "invalid_length_by_api", "unobserved_by_api")}
    links = []
    legacy = False
    for process, row in observations.items():
        rng = row["rng"]
        legacy |= rng["legacy"]
        total.update({k: n for k, n in rng.items() if type(n) is int})
        for key, counts in maps.items():
            counts.update(rng.get(key) or {})
        links.extend(dict(p, process=process) for p in rng["links"])
    # Older reports cannot supply a complete breakdown of missing outputs.
    for category in ("failed", "invalid_length", "unobserved"):
        count, detail = category + "_calls", category + "_by_api"
        if legacy or any(count not in row["rng"] for row in observations.values()):
            total.pop(count, None)
            maps.pop(detail, None)
    return dict(total, **{k: dict(v) for k, v in maps.items()}, links=links, legacy=legacy)


def _process_recovery(ar):
    passed, failed = _strict_passed_cases(ar), _failed_cases(ar)
    total = _safe_get(ar, "recovery_cases", "total_cases", default=len(passed) + len(failed))
    return dict(passed=passed, failed=failed, total=int(total))


def _combine_recovery(processes):
    """Only combine completed per-process predicates. Never pool their inputs."""
    passed, failed, matches = {}, {}, {}
    for pid, result in processes.items():
        matches[pid] = []
        for case in result["passed"]:
            cid = case["case_id"]
            matches[pid].append(cid)
            entry = passed.setdefault(cid, dict(case, processes=[], recovery_details=[], evidence_matched=[]))
            entry["processes"].append(pid)
            for item in case["recovery_details"]:
                entry["recovery_details"].append(dict(item, label=f'{pid} / {item["label"]}'))
            for item in case["evidence_matched"]:
                entry["evidence_matched"].append(dict(item, process=pid))
        for case in result["failed"]:
            entry = failed.setdefault(case["case_id"], dict(case, processes=[], blocking=[]))
            entry["processes"].append(pid)
            for item in case["blocking"]:
                entry["blocking"].append(dict(item, process=pid, observed=f'{pid} / {item["observed"]}'))
    for case in passed.values():
        case["recovery_value"] = ", ".join(f'{d["label"]}={d["value"]}' for d in case["recovery_details"])
    return ([passed[k] for k in sorted(passed)],
            [failed[k] for k in sorted(failed.keys() - passed.keys())],
            max(r["total"] for r in processes.values()), matches)


def _observations(ar: dict) -> dict:
    crypto = ar.get("crypto_global") or {}
    counts = _canonical_counts(crypto)
    counts.update(_canonical_counts(ar.get("io_global") or {}))
    sym = _safe_get(ar, "behavior_profile", "stage4_encrypt", "sym_encrypt_calls")
    if sym is None:
        sym = count_symmetric_encrypt_calls(crypto.get("symmetric_api_calls", crypto.get("by_api")) or {})
    return {
        "execution_quality": _infer_execution_quality(ar),
        "encryption_api_attempts": _encryption_attempts(ar),
        "sym_encrypt_calls": sym,
        "rng": _process_rng(ar),
        "partial_streams": {k: v for k, v in (ar.get("stream_limits") or {}).items()
                            if v.get("partial") or v.get("limit_reached")},
        "coverage_notes": _safe_get(ar, "behavior_profile", "coverage", "notes", default=[]),
        "api_counts": {**dict.fromkeys(_REPORTED_APIS, 0), **counts},
        "cross_axis": _safe_get(ar, "cross_axis", "verdict_counts", default={}),
        "structure_hint_count": _safe_get(ar, "byte_signatures", "structure_hint_count", default=0),
        "wrapping_hint_count": _safe_get(ar, "crypto_global", "wrapping_hint_count", default=0),
    }


def adapt(ar: dict, trace_root: Path, dll_roles: dict | None = None) -> dict:
    """Build the unified 'view' that all three report writers consume."""
    family = _family_tag(trace_root)
    session_id = trace_root.name
    per_process = ar.get("_process_observations", {})
    observations = list(per_process.values()) or [_observations(ar)]
    # Do not combine an encryption attempt and a write from different PIDs.
    exec_quality = max((row["execution_quality"] for row in observations), key=_QUALITY_ORDER.index)
    pin_attach_failed = _pin_attach_failed(trace_root)
    if pin_attach_failed:
        exec_quality = "pin_attach_failed"

    if per_process:
        rc_passed, rc_failed, rc_total, matches = _combine_recovery(ar["_process_recovery"])
    else:
        rec = _process_recovery(ar)
        rc_passed, rc_failed, rc_total = rec["passed"], rec["failed"], rec["total"]
        matches = {}
    rc_passed_count = len(rc_passed)
    tier = _recovery_tier(rc_passed_count, rc_total, exec_quality)
    # File validation is a separate step.
    validated = False

    findings = _findings(ar)
    findings.update(family_sets(findings))
    chain_depth = _key_chain_depth(ar)
    by_cat, by_label = _loop_category_breakdown(ar)
    iterations = _iteration_summary(ar)
    top_loops = _scored_loops(ar, n=10)
    dll_break = _dll_role_breakdown(ar, dll_roles, trace_root=trace_root)
    dll_names = _loaded_dll_names(ar, trace_root=trace_root)

    runtime_obj = _safe_get(ar, "runtime", default={}) or {}
    runtime_sec = runtime_obj.get("seconds")
    peak_wss = runtime_obj.get("peak_working_set_bytes")
    runtime_source = "analysis_report"
    if runtime_sec is None or peak_wss is None:
        sidecar = _ransomflow_done(trace_root) or {}
        if runtime_sec is None and sidecar.get("runtime_seconds") is not None:
            runtime_sec = sidecar.get("runtime_seconds")
            runtime_source = "ransomflow_done"
        if peak_wss is None:
            peak_wss = sidecar.get("peak_working_set_bytes")
    if runtime_sec is None:
        # Estimate missing runtime from artifact timestamps.
        rt_est, src = _runtime_from_mtimes(trace_root)
        if rt_est is not None:
            runtime_sec = rt_est
            runtime_source = src
    api_counts, cross_counts = Counter(), Counter()
    for row in observations:
        api_counts.update(row["api_counts"])
        cross_counts.update(row["cross_axis"])
    scoped = per_process or {ar.get("_detail_process"): observations[0]}
    rng = _combine_rng(scoped)
    partial = [dict(process=pid, streams=row["partial_streams"]) for pid, row in scoped.items()
               if row["partial_streams"]]
    coverage = list(dict.fromkeys(note for row in observations for note in row["coverage_notes"]))
    sym_encrypt_total = sum(row["sym_encrypt_calls"] for row in observations)

    scope = ar.get("_process_counts", {})
    if scope:
        primary = next(iter(scope.values()))
        activity = {field: sum(row[field] for row in scope.values()) for field in primary}
        activity["sym_keys_unique"] = ar["_trace_key_count"]
        has_rc_write = any(matches[pid] and row["writes"] for pid, row in scope.items())
    else:
        activity = _activity_counts(ar)
        has_rc_write = rc_passed_count and activity["writes"]

    residue = _safe_get(ar, "residue", default={}) or {}
    residue_class = (residue.get("residue_class") or "NONE").upper()

    evidence_tree = _evidence_tree(ar)

    # Only the benchmark scorer has reference keys.
    key_flags = {name: "yes" if activity["processes_" + name] else "no"
                 for name in ("rng_observed", "material_observed", "key_candidate", "key_linked_use")}
    if rng["legacy"] and not rng["output_calls"]:
        key_flags["rng_observed"] = "unassessed"
    rc_write_observed = "yes" if has_rc_write else "no"
    paper_loop_recovery = "yes" if activity["loops_cipher_all"] else "no"
    profile = ar.get("ablation_profile")
    rng_link = "yes" if rng["keygen_paths"] else "no"
    if profile == "no-key-flow":
        key_flags = dict.fromkeys(key_flags, "unassessed")
        rng_link = "unassessed"
    elif profile == "no-loop":
        paper_loop_recovery = "unassessed"

    return {
        **({"ablation_profile": profile} if profile else {}),
        "family": family,
        "session_id": session_id,
        "trace_root": str(trace_root),
        **({"process_counts": scope, "process_observations": per_process,
            "detail_process": next(iter(scope))}
           if scope else {}),
        "report_semantics": REPORT_SEMANTICS,
        "rng": rng,
        "partial_inputs": partial,
        "execution_quality": exec_quality,
        "encryption_api_attempts": sum(row["encryption_api_attempts"] for row in observations),
        "unverified_hints": {name: sum(row[name] for row in observations)
                             for name in ("structure_hint_count", "wrapping_hint_count")},
        "correlated": ar.get("correlated"),
        "broad_correlated": ar.get("broad_correlated"),
        "runtime_sec": runtime_sec,
        "runtime_source": runtime_source if runtime_sec is not None else "none",
        "peak_wss": peak_wss,
        "pin_attach_failed": pin_attach_failed,
        **findings,
        "key_chain_depth": chain_depth,
        "recovery": {
            "passed_cases": rc_passed,
            "process_matches": matches,
            "failed_cases": rc_failed,
            "passed_count": rc_passed_count,
            "total_cases": rc_total,
            "tier": tier,
            "validated": validated,
            "validation_status": "unassessed",
        },
        "loop_by_category": by_cat,
        "loop_by_label": by_label,
        "top_scored_loops": top_loops,
        "loop_iterations": iterations,
        "dll_roles": dll_break,
        "loaded_dlls": dll_names,
        "api_counts": api_counts,
        "detail_totals": _graph_totals(primary if scope else activity),
        "totals": {
            "rng_calls": rng["attempts"],
            "sym_encrypt_calls": sym_encrypt_total,
            **activity,
            "loops_crypto": activity["loops_crypto_all"],
            **_graph_totals(activity),
        },
        "residue": {
            "class": residue_class,
            "total_matches": residue.get("total_matches", 0),
            "unique_tags_with_hit": residue.get("unique_tags_with_hit", 0),
            "snapshots_scanned": residue.get("snapshots_scanned", 0),
        },
        "cipher_constants": (lambda cc: {
            "status": cc.get("status"),
            "hits_count": len(cc.get("hits") or []),
            "scanned_loops_with_hit": len(cc.get("by_loop") or {}),
            "by_constant_count": len(cc.get("by_constant") or {}),
            "reason": cc.get("reason"),
        })(ar.get("cipher_constants") or {}),
        "byte_signatures": (lambda bs: {
            "aeskeyfind_count":      len(bs.get("aeskeyfind_hits") or []),
            # Retain distinct key values alongside the hit count.
            "aeskeyfind_keys":       sorted({h.get("key_hex") for h in (bs.get("aeskeyfind_hits") or [])
                                             if h.get("key_hex")}),
            **rsa_blob_counts("bcrypt_rsa_blob", bs.get("bcrypt_rsa_blob_hits") or []),
            **rsa_blob_counts("cryptoapi_rsa_blob", bs.get("cryptoapi_rsa_blob_hits") or []),
            "avaddon_session_count": len(bs.get("avaddon_session_hits") or []),
            "wanakiwi_prime_count":  len(bs.get("wanakiwi_prime_hits") or []),
            "rsa_moduli_in_chain":   bs.get("rsa_moduli_in_chain", 0),
            "snapshots_scanned":     bs.get("snapshots_scanned", residue.get("snapshots_scanned", 0)),
        })(ar.get("byte_signatures") or {}),
        "cross_axis": dict(cross_counts),
        "behavioral": _extract_behavioral_evidence(ar),
        "evasion": {} if profile == "no-key-flow" else _detect_evasion_suspected(ar),
        "sym_key_inference": (lambda s: {
            "total_keys":         int(s.get("total_keys", 0) or 0),
            "with_algorithm_in":  int(s.get("with_algorithm_in", 0) or 0),
            "inferred":           int(s.get("inferred", 0) or 0),
            "rules_loaded":       int(s.get("rules_loaded", 0) or 0),
            "by_inferred_algo":   s.get("by_inferred_algo") or {},
            "verified_operations": int(s.get("verified_operations", 0) or 0),
            "by_verified_family":  s.get("by_verified_family") or {},
            "candidate_only":      int(s.get("candidate_only", 0) or 0),
            "by_candidate_family": s.get("by_candidate_family") or {},
        })(ar.get("sym_key_inference") or {}),
        "chain_stats": (lambda c: {
            **((c.get("stats") or {})),
            "rng_to_keygen_paths_count": len(c.get("rng_to_keygen_paths") or []),
            "sinks_count":                len(c.get("sinks") or []),
            "embedded_roots_count":       len(c.get("embedded_roots") or []),
        })(ar.get("chain") or {}),
        "loop_clusters_summary": (lambda lc: {
            **((lc.get("stats") or {})),
            "unique_cluster_ids": len(lc.get("clusters") or {}),
        })(ar.get("loop_clusters") or {}),
        "behavior_profile_summary": (lambda bp: (
            # Legacy stages may store IDs instead of counts.
            lambda _n: {
                "algorithms_detected_via_apis":
                    bp.get("algorithms_detected_via_apis") or [],
                "stage1_dll_count":
                    _n((bp.get("stage1_init") or {}).get("dll_count")),
                "stage2_rng_calls":
                    _n((bp.get("stage2_keygen") or {}).get("rng_calls")),
                "stage2_keygen_calls":
                    _n((bp.get("stage2_keygen") or {}).get("keygen_calls")),
                "stage2_kdf_calls":
                    _n((bp.get("stage2_keygen") or {}).get("kdf_calls")),
                "stage3_total_hot_loops":
                    _n((bp.get("stage3_loops") or {}).get("total_hot_loops")),
                "stage3_crypto_label_loops":
                    _n((bp.get("stage3_loops") or {}).get("crypto_label_loops")),
                "stage3_crypto_call_loops":
                    _n((bp.get("stage3_loops") or {}).get("crypto_call_loops")),
                "stage3_io_loops":
                    _n((bp.get("stage3_loops") or {}).get("io_loops")),
                "stage4_sym_calls":
                    _n((bp.get("stage4_encrypt") or {}).get("sym_calls")),
                "stage4_asym_calls":
                    _n((bp.get("stage4_encrypt") or {}).get("asym_calls")),
                "stage4_memop_calls":
                    _n((bp.get("stage4_encrypt") or {}).get("memop_calls")),
                "stage5_opens":
                    _n((bp.get("stage5_fileops") or {}).get("opens")),
                "stage5_writes":
                    _n((bp.get("stage5_fileops") or {}).get("writes")),
                "stage5_reads":
                    _n((bp.get("stage5_fileops") or {}).get("reads")),
                "stage5_deletes":
                    _n((bp.get("stage5_fileops") or {}).get("deletes")),
                "stage5_moves":
                    _n((bp.get("stage5_fileops") or {}).get("moves")),
            }
        )(lambda v: (len(v) if isinstance(v, list)
                     else int(v or 0) if isinstance(v, (int, float, str))
                     else 0)))(ar.get("behavior_profile") or {}),
        "paper_metrics": {
            **key_flags,
            "rng_linked_to_keygen": rng_link,
            "key_detection": key_flags["key_candidate"],  # legacy name for candidate presence
            "target_key_match": "unassessed",
            "file_recoverable": "unassessed",
            "rc_with_write": rc_write_observed,
            "loop_recovery": paper_loop_recovery,
        },
        "coverage_notes": coverage,
        "missing_inputs": _safe_get(ar, "behavior_profile", "coverage", "missing_for_full_analysis", default=[]) or [],
        "evidence_tree": evidence_tree,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }

def _summary_version(trace_root: Path, inputs: set[str], profile=None) -> str | None:
    """Reject a stale success marker or an incomplete set of process reports."""
    directory = trace_root / output_name("_analysis", profile)
    summary = directory / "summary.json"
    failed = directory / "summary.failed.json"
    if failed.is_file() and (not summary.is_file()
                             or failed.stat().st_mtime_ns >= summary.stat().st_mtime_ns):
        raise ValueError("latest analysis failed")
    if not summary.is_file():
        return None
    data = json.loads(summary.read_bytes())
    if data.get("_meta", {}).get("ablation_profile") != profile:
        raise ValueError("summary profile mismatch")
    procs = data.get("procs")
    if not isinstance(procs, dict) or not procs:
        raise ValueError("missing process summary")
    if inputs and inputs != {f"proc_{pid}" for pid in procs}:
        raise ValueError("incomplete process summary")
    return data.get("_meta", {}).get("findings_version")


def load_analysis_report(trace_root: Path, profile=None) -> tuple[dict | None, Path | None, str | None]:
    """Locate _analysis/proc_<pid>/_detail/analysis_report.json (or fallbacks)."""
    analysis_dir = trace_root / output_name("_analysis", profile)
    inputs = {p.name for p in trace_root.glob("proc_*")
              if p.is_dir() and p.name[5:].isdigit()}
    # Use one report layout and exclude stale PIDs.
    try:
        version = _summary_version(trace_root, inputs, profile)
    except (OSError, ValueError, TypeError, AttributeError) as ex:
        return None, None, f"summary_error: {ex}"

    candidates = []
    for root in ((analysis_dir,) if profile else (analysis_dir, trace_root)):
        details = {p.name: p / "_detail" / "analysis_report.json"
                   for p in sorted(root.glob("proc_*"))
                   if p.is_dir() and (not inputs or p.name in inputs)}
        candidates = [(name, p) for name, p in details.items() if p.is_file()]
        if candidates:
            missing = inputs.difference(name for name, _ in candidates)
            if missing:
                return None, None, "missing process reports: " + ", ".join(sorted(missing))
            break
        if root == analysis_dir and not inputs:
            for flat in (analysis_dir / "_detail" / "analysis_report.json",
                         analysis_dir / "analysis_report.json"):
                if flat.is_file():
                    candidates = [("flat", flat)]
                    break
            if candidates:
                break
    if not candidates:
        return None, None, "no_analysis_report"

    primary = None
    counts = {}
    process_observations = {}
    process_recovery = {}
    trace_keys = set()
    inventories = {}
    screens, broad_screens = [], []
    for name, p in candidates:
        try:
            with p.open("r", encoding="utf-8") as fh:
                ar = json.load(fh)
            if not isinstance(ar, dict) or not ar:
                raise ValueError("missing analysis data")
            if ar.get("ablation_profile") != profile:
                raise ValueError("process report profile mismatch")
            if primary is None and version is None:
                version = ar.get("findings_version")
            if ar.get("findings_version") != version:
                raise ValueError("analysis versions disagree")
            screens.append(ar.get("correlated"))
            broad_screens.append(ar.get("broad_correlated"))
            if primary is None:
                primary = ar
                primary["_detail_process"] = name
            if len(candidates) > 1:
                process_observations[name] = _observations(ar)
                process_recovery[name] = _process_recovery(ar)
                counts[name] = _activity_counts(ar, trace_keys)
                inventories[name] = _findings(ar)
        except (OSError, ValueError, TypeError, AttributeError) as ex:
            return None, p, f"parse_error: {ex}"
    if counts:
        primary["_primary_process"] = candidates[0][0]
        primary["correlated"] = combine(screens)
        primary["broad_correlated"] = combine(broad_screens)
        primary["_process_counts"] = counts
        primary["_trace_key_count"] = len(trace_keys)
        primary["_process_observations"] = process_observations
        primary["_process_recovery"] = process_recovery
        # Scope loop IDs and key references to their PID.
        combined = dict(cryptographic_findings=[], unassigned_key_refs=[],
                        key_references=[], findings_version=primary.get("findings_version"))
        for pid, digest in inventories.items():
            for row in digest["cryptographic_findings"]:
                scoped = dict(row, process=pid,
                              key_refs=[f"{pid}/{ref}" for ref in row["key_refs"]])
                combined["cryptographic_findings"].append(scoped)
            for key in digest["key_references"]:
                combined["key_references"].append(
                    dict(key, process=pid, ref=f"{pid}/{key['ref']}"))
            combined["unassigned_key_refs"].extend(
                f"{pid}/{ref}" for ref in digest["unassigned_key_refs"])
        primary.update(combined)
    return primary, candidates[0][1], None
