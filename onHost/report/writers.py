"""Three report writers (flow_report.md, report.md, unified_report.md).

All consume the dict produced by `schema.adapt(...)`. No external state."""
from __future__ import annotations

import html
import re
from collections import defaultdict

if __package__ and "." in __package__:
    from ..analysis.common import algorithm_names
else:
    from analysis.common import algorithm_names

if __package__:
    from .schema import CATEGORY_DESCRIPTIONS, EXPORT_APIS
else:
    from schema import CATEGORY_DESCRIPTIONS, EXPORT_APIS


def _ancestry(totals: dict) -> str:
    count = totals.get("symmetric_sink_count")
    if not count:
        return "no eligible tags"
    return f"{totals['symmetric_sinks_without_rng_ancestor']}/{count}"


def _rsa_summary(view: dict) -> str:
    signatures = view.get("byte_signatures") or {}
    def count(field):
        return sum(signatures.get(f"{kind}_rsa_blob_{field}_count", 0)
                   for kind in ("cryptoapi", "bcrypt"))
    return (f"public={count('public')}, private={count('private')}, "
            f"private exports={count('private_exported')}")


def _iteration_note(view: dict) -> str:
    summary = view.get("loop_iterations") or {}
    if not summary.get("captured"):
        return "No loop counts available for the displayed process."
    return (f"{summary['capture_only']}/{summary['captured']} loops have only a capture-time "
            "count. These counts are lower bounds. Loop scores exclude iteration frequency.")


def _humanize_evidence(s: str) -> str:
    """Render the pipeline's internal evidence tokens as plain English for the
    reader-facing dossiers (the raw tokens stay in sample_view.json).

      const~:tea_delta/TEA@loop129   -> tea_delta constant (TEA) at loop 129
      bytesig:avaddon_session(70)     -> avaddon_session byte-signature (70 hits)
      decisive artifacts=1 (incl. ambiguous; needs disambiguation): ['x']
                                      -> 1 decisive cipher artifact, ambiguous
                                         (needs disambiguation): x
    """
    if not s:
        return s
    s = re.sub(r"(?:[Dd]ecisive artifacts=){2,}", "decisive artifacts=", s)
    s = re.sub(r"const~:([A-Za-z0-9_]+)/([A-Za-z0-9]+)@loop(\d+)",
               r"\1 constant (\2) at loop \3", s)
    s = re.sub(r"bytesig:([A-Za-z0-9_]+)\((\d+)\)",
               lambda m: f"{m.group(1)} byte-signature "
                         f"({m.group(2)} hit{'' if m.group(2) == '1' else 's'})", s)
    def _artifacts(n, tail):
        return f"{n} decisive cipher artifact{'' if n == '1' else 's'}{tail}"
    s = re.sub(r"[Dd]ecisive artifacts=(\d+) \(incl\. ambiguous; needs disambiguation\):",
               lambda m: _artifacts(m.group(1), ", ambiguous (needs disambiguation):"), s)
    s = re.sub(r"[Dd]ecisive artifacts=(\d+):",
               lambda m: _artifacts(m.group(1), ":"), s)

    def _delist(m):
        parts = re.findall(r"'([^']*)'", m.group(1))
        return ", ".join(parts) if parts else m.group(0)
    return re.sub(r"\[([^\[\]]*)\]", _delist, s)

_RUNTIME_SRC = {
    "mtime": "estimated from trace file timestamps",
    "none": "source unavailable",
    "ransomflow_done": "measured at ransomflow completion",
    "analysis_report": "measured from analysis report",
}


def _fmt_num(n) -> str:
    if n is None:
        return "?"
    if isinstance(n, float):
        return f"{n:.2f}".rstrip("0").rstrip(".")
    return str(n)


def _fmt_bytes(b) -> str:
    if b is None:
        return "?"
    if not isinstance(b, (int, float)):
        return str(b)
    units = ["B", "KB", "MB", "GB"]
    val = float(b)
    for u in units:
        if val < 1024 or u == units[-1]:
            return f"{val:.1f} {u}"
        val /= 1024
    return f"{val:.1f} GB"


def _compact_loops(loop_ids: list[int]) -> str:
    """Collapse repeats and runs. Keep long sparse lists in sample_view.json."""
    ids = sorted(set(loop_ids))
    if not ids:
        return "—"
    spans = []
    start = 0
    for end, value in enumerate(ids):
        if end + 1 < len(ids) and ids[end + 1] == value + 1:
            continue
        first = ids[start]
        spans.append(str(value) if first == value else f"{first}–{value}")
        start = end + 1
        if len(spans) == 6 and start < len(ids):
            spans.append(f"+{len(ids) - start} more")
            break
    return ", ".join(spans)


def _cell(text: str) -> str:
    """Keep evidence on one row, even for labels containing Markdown delimiters."""
    return html.escape(" ".join(text.split()), quote=False).replace("|", "&#124;")


def _rng_count(view, field):
    rng = view.get("rng") or {}
    if field == "attempts":
        value = rng.get(field, view["totals"].get("rng_calls"))
    else:
        value = None if rng.get("legacy") else rng.get(field)
    return str(value) if value is not None else "unavailable"


def _rng_rows(view: dict, *, by_api=False) -> list[str]:
    rng = view.get("rng") or {}
    rows = [
        "| RNG observation | Count |",
        "|---|---:|",
        f"| API attempts | {_rng_count(view, 'attempts')} |",
        f"| Failed calls / invalid lengths / remaining attempts without observed output | "
        f"{_rng_count(view, 'failed_calls')} / {_rng_count(view, 'invalid_length_calls')} / "
        f"{_rng_count(view, 'unobserved_calls')} |",
        f"| Calls with observed output | {_rng_count(view, 'output_calls')} |",
        f"| Confirmed status / unknown status | {_rng_count(view, 'confirmed')} / "
        f"{_rng_count(view, 'status_unknown')} |",
        f"| Direct bytes with known length | {_rng_count(view, 'direct_bytes')} |",
        f"| Missing lengths / delegated calls | {_rng_count(view, 'missing_lengths')} / "
        f"{_rng_count(view, 'delegated_calls')} |",
        f"| Source pairs with key generation or derivation | {_rng_count(view, 'keygen_paths')} |",
        "",
    ]
    if rng.get("legacy") or not rng:
        rows += ["This older report lacks output measurements. API counts alone cannot establish output.", ""]
        return rows
    rows += ["Direct bytes exclude delegated calls. RC-05 records output for review. "
             "It does not establish seed predictability, key use or file recovery.", ""]
    if rng.get("unobserved_calls"):
        rows += ["An attempt without a recorded output can reflect a capture gap or a size query.", ""]
    if by_api and rng.get("by_api"):
        rows += ["| RNG API | Attempts | Observed outputs | Failed | Invalid length | Other unobserved |",
                 "|---|---:|---:|---:|---:|---:|"]
        for api, calls in sorted(rng["by_api"].items()):
            out = (rng.get("output_by_api") or {}).get(api, 0)
            def value(key):
                return rng[key].get(api, 0) if key in rng else "—"
            rows.append(f"| `{_cell(api)}` | {calls} | {out} | {value('failed_by_api')} | "
                        f"{value('invalid_length_by_api')} | {value('unobserved_by_api')} |")
        rows.append("")
    links = rng.get("links") or []
    for link in links[:8]:
        target = ", ".join(_cell(str(x)) for x in link["keygen_apis"]) or "key generation"
        pid = _cell(str(link.get("process") or "displayed process"))
        rows.append(f"- `{pid}`, session {link['session_index']} · "
                    f"{_cell(str(link.get('rng_api') or 'RNG'))} → {target}")
    if len(links) > 8:
        rows.append(f"- {len(links) - 8} more links in `sample_view.json`.")
    if links:
        rows.append("")
    elif rng.get("output_calls") and not rng.get("keygen_paths"):
        rows += ["No link to key generation was observed.", ""]
    return rows


def _case_label(case: dict) -> str:
    label = f"`{case['case_id']}`"
    if case["case_id"] == "RC-05" and case.get("name") != "observed_rng_output":
        label += " (legacy definition)"
    if case.get("processes"):
        label += " (" + ", ".join(_cell(str(p)) for p in case["processes"]) + ")"
    return label


def _encryption_note(view: dict) -> str:
    if __package__ and "." in __package__:
        from ..analysis.cross_axis.correlation import ENCRYPT_APIS
    else:
        from analysis.cross_axis.correlation import ENCRYPT_APIS
    seen = [f"`{_cell(api)}`={n}" for api, n in sorted(view["api_counts"].items())
            if n and api in ENCRYPT_APIS]
    counts = " (" + ", ".join(seen) + ")" if seen else ""
    return (f"Encryption API attempts across API layers **{view['encryption_api_attempts']}**{counts}. "
            "One operation can trigger multiple calls. An attempt does not establish success.")


def finding_table(view: dict) -> list[str]:
    """Shared presentation for the report index and all three dossiers."""

    rows = []
    findings = view["cryptographic_findings"]
    if view.get("identified_algorithms"):
        rows += ["**Identified algorithms**  " +
                 _cell(", ".join(view["identified_algorithms"])), ""]
    if view.get("code_only_ciphers"):
        rows += ["**Implementation only, execution unverified**  " +
                 _cell(", ".join(view["code_only_ciphers"])), ""]
    if findings:
        rows += [
            "| Algorithm | Kind | Status | Evidence | Loop IDs | Key IDs |",
            "|---|---|---|---|---|---|",
        ]
        for item in findings:
            evidence = "<br/>".join(_cell(s) for s in dict.fromkeys(item["evidence"]))
            if item.get("structural_only"):
                evidence += "<br/>Structure only. Operation unverified."
            if item.get("parameter_note"):
                evidence += "<br/>" + _cell(item["parameter_note"])
            if item.get("table_basis"):
                evidence += "<br/>Table contents unverified. Basis — " + _cell(item["table_basis"])
            for detail in algorithm_names.describe(item):
                evidence += "<br/>Designation — " + _cell(detail)
            for detail in item.get("candidate_sites", {}):
                evidence += "<br/>Candidate only — " + _cell(detail)
            for detail in item.get("variant_hints", ()):
                evidence += "<br/>Possible variant (candidate only) — " + _cell(detail)
            keys = ", ".join(dict.fromkeys(item["key_refs"]))
            title = item["algorithm"]
            if item.get("process"):
                title += " (" + item["process"] + ")"
            cells = (_cell(title), _cell(item["kind"]), _cell(item["status"]),
                     evidence or "—", _compact_loops(item["loop_ids"]), _cell(keys) or "—")
            rows.append("| " + " | ".join(cells) + " |")
    else:
        rows.append("No cryptographic findings were recorded.")
    if view.get("key_references"):
        rows += ["", "| ID | Origin | Bytes | Relation |", "|---|---|---:|---|"]
        for key in view["key_references"]:
            relation = key.get("reason") or key["relation"]
            if key.get("variant_names"):
                relation += " · " + ", ".join(key["variant_names"])
            if check := key.get("operation_check"):
                relation += (f" · {check['family']} {check['pattern']}, "
                             f"{check['matched']} matching block transitions")
            if key.get("tagged_uses"):
                relation += " · observed use " + ", ".join(key["tagged_uses"])
            if key.get("family_candidates"):
                relation += " · compatible sizes only (" + ", ".join(key["family_candidates"]) + ")"
            rows.append(f"| {key['ref']} | {_cell(key['source'])} | {key['length']} | {_cell(relation)} |")
    unassigned = ", ".join(dict.fromkeys(view["unassigned_key_refs"]))
    rows += ["", f"**Unassigned key IDs**  {_cell(unassigned) or '—'}"]
    if unassigned or any(item["key_refs"] for item in findings):
        rows += ["", "Key IDs refer to observations in this trace. A link alone does not "
                 "establish which files a key encrypted."]
    return rows


def _flatten_subgraphs(lines: list[str]) -> list[str]:
    """Render the Stage-10 diagram WITHOUT subgraphs so it renders on GitHub.

    GitHub's bundled Mermaid (dagre layout) raises
    'Could not find a suitable point for the given distance' whenever an edge
    crosses a subgraph boundary -- exactly what this diagram does (the flow
    links nodes across the Key-Sources / Derivation / Inventory / Loops / Sinks
    / Files groups). VS Code's newer Mermaid routes it fine; GitHub's does not.

    Flatten it: turn each ``subgraph ID ["title"] ... end`` into a header node
    ``ID["title"]:::grouphdr`` joined to its members with dotted edges. No
    subgraphs remain, so there is no cross-cluster edge routing and the dagre
    failure cannot occur -- while the group labels, node colours and flow edges
    are all preserved. Idempotent: input with no subgraphs is returned as-is."""
    import re as _re
    sub_re = _re.compile(r'^(\s*)subgraph\s+(\w+)\s+\[(.*)\]\s*$')
    node_re = _re.compile(r'^\s*(\w+)\s*[\[\(\{]')
    out: list[str] = []
    cur = None
    members: list[str] = []
    had_sub = False
    for ln in lines:
        m = sub_re.match(ln)
        if m:
            had_sub = True
            cur = m.group(2)
            members = []
            out.append(f'{m.group(1)}{cur}[{m.group(3)}]:::grouphdr')
            continue
        if cur is not None and ln.strip() == "end":
            for mem in members:
                out.append(f" {cur} -.-> {mem}")
            cur = None
            members = []
            continue
        if cur is not None:
            nm = node_re.match(ln)
            if nm and nm.group(1) != cur:
                members.append(nm.group(1))
        out.append(ln)
    if not had_sub:
        return out
    res: list[str] = []
    for ln in out:
        res.append(ln)
        if ln.strip() == "flowchart TB":
            res.append(" classDef grouphdr fill:#eef2ff,stroke:#7080b0,"
                       "stroke-width:1px,color:#283050,font-weight:bold")
    return res


def _render_stage10_defective(view: dict, eq: str, loops_total: int,
                              rng_total: int, sym_total: int,
                              rec: dict, passed: list,
                              total_clusters: int) -> list[str]:
    """Show the limited evidence for a missing or empty capture."""
    totals = view["totals"]
    return [
        "",
        "## Stage 10 — Integrated Flow Diagram (Mermaid)",
        "",
        f"> **Limited trace evidence** (`execution_quality = {eq}`). "
        "No execution outcome can be inferred from these counts.",
        "",
        "```mermaid",
        "flowchart TB",
        " classDef warn fill:#fff5e0,stroke:#a06b00,stroke-width:2px,color:#704800",
        " classDef trace fill:#f5f5f5,stroke:#707070,stroke-width:1px,color:#404040",
        " classDef tier fill:#fff,stroke:#202020,stroke-width:2px,color:#000,font-weight:bold",
        "",
        f' W1["Limited evidence<br/>execution_quality = {eq}"]:::warn',
        f' T1["Captured (best-effort):<br/>'
        f'writes={totals["writes"]:,} · reads={totals["reads"]:,}<br/>'
        f'RNG attempts={rng_total:,} · encryption attempts={sym_total:,}<br/>'
        f'hot loops={loops_total} · clusters={total_clusters}"]:::trace',
        f' T2["Tier: {rec["tier"]}<br/>'
        f'Cryptographic findings: {len(view["cryptographic_findings"])}<br/>'
        f'RC matches: {len(passed)}/{rec["total_cases"]}<br/>'
        f'File validation: {rec["validation_status"]}"]:::tier',
        " W1 --> T1",
        " T1 --> T2",
        "```",
        "",
        "---",
        "_The report lists only retained observations._",
        "",
    ]


def _sanitize_mermaid_text(s: str) -> str:
    # Escape punctuation in symbols used as Mermaid labels.
    return (s.replace('"', "'")
             .replace("\n", " ")
             .replace("|", "/")
             .replace("[", "(")
             .replace("]", ")")
             .replace("`", "'"))


def _render_stage10_graph(view: dict, loops_total: int, total_clusters: int,
                          rng_total: int, sym_total: int, rec: dict,
                          eq: str, passed: list) -> list[str]:
    """Evidence-driven Stage 10. The tree is built from what the trace actually
    captured — only fired APIs, only non-empty loop categories, only matched
    rule labels become nodes. Sample-specific by construction."""
    totals = view.get("detail_totals", view["totals"])

    if eq in ("pin_attach_failed", "no_activity_observed"):
        return _render_stage10_defective(view, eq, loops_total, rng_total,
                                         sym_total, rec, passed,
                                         total_clusters)

    ev = view.get("evidence_tree") or {}
    rng_apis = ev.get("rng_apis", {}) or {}
    keygen_apis = ev.get("keygen_apis", {}) or {}
    kdf_apis = ev.get("kdf_apis", {}) or {}
    hash_apis = ev.get("hash_apis", {}) or {}
    key_import = ev.get("key_import", {}) or {}
    key_export = ev.get("key_export", {}) or {}
    sym_sinks = ev.get("sym_sinks", {}) or {}
    asym_sinks = ev.get("asym_sinks", {}) or {}
    chain_src = ev.get("chain_src_apis", {}) or {}
    embedded_roots = ev.get("chain_embedded_root_apis", {}) or {}
    loop_cats = ev.get("loops_categories", []) or []
    detail = view.get("detail_process")
    loop_findings = [item for item in view["cryptographic_findings"]
                     if item["loop_ids"] and (not detail or item.get("process") == detail)]
    files = ev.get("files", {}) or {}
    by_kind = ev.get("by_kind", {}) or {}

    out: list[str] = [
        "",
        "## Stage 10 — Integrated Flow Diagram (Mermaid)",
        "",
        "Selected observations for the displayed process. Dotted lines group observations. "
        "Solid arrows indicate recorded RNG paths to key generation.",
        "",
    ]
    out.append("```mermaid")
    out.append("flowchart TB")
    out += [
        " classDef root fill:#e8f4ff,stroke:#0a4f8f,stroke-width:1.5px,color:#0a3070",
        " classDef kdf fill:#fff7e0,stroke:#a06b00,stroke-width:1.5px,color:#704800",
        " classDef cryptol fill:#f0e8ff,stroke:#5a2080,stroke-width:1.5px,color:#3a0e60",
        " classDef antil fill:#ffeae0,stroke:#b04020,stroke-width:1.5px,color:#702010",
        " classDef other fill:#f5f5f5,stroke:#707070,stroke-width:1px,color:#404040",
        " classDef sink fill:#ffe8e8,stroke:#a01010,stroke-width:1.5px,color:#700808",
        " classDef rule fill:#fffae0,stroke:#8a6500,stroke-width:1.5px,color:#503c00",
        " classDef file fill:#e8ffe8,stroke:#107010,stroke-width:1.5px,color:#054005",
        " classDef tier fill:#fff,stroke:#202020,stroke-width:2px,color:#000,font-weight:bold",
        "",
    ]

    rng_nodes = {}
    if rng_apis:
        out.append(' subgraph SRC ["RNG attempts"]')
        for i, (api, calls) in enumerate(sorted(rng_apis.items(), key=lambda x: -x[1])[:6], 1):
            nid = f"R{i}"
            tag_ct = chain_src.get(api, 0)
            tag_suffix = f"<br/>chain tags={tag_ct}" if tag_ct else ""
            out.append(f' {nid}["{_sanitize_mermaid_text(api)}<br/>'
                       f'{calls:,} calls{tag_suffix}"]:::root')
            rng_nodes[api] = nid
        out.append(" end")
        out.append("")

    has_keygen = bool(keygen_apis) or by_kind.get("keygen", 0) > 0
    has_kdf_kind = bool(kdf_apis) or bool(hash_apis) or by_kind.get("kdf", 0) > 0 or by_kind.get("hash", 0) > 0
    has_import = bool(key_import) or by_kind.get("key_import", 0) > 0
    if has_keygen or has_kdf_kind or has_import:
        out.append(' subgraph KDF ["Key Derivation (observed kinds)"]')
        if has_keygen:
            top_keygen = sorted(keygen_apis.items(), key=lambda x: -x[1])[:3]
            apis_str = "<br/>".join(f"{_sanitize_mermaid_text(a)} ({c:,})" for a, c in top_keygen)
            out.append(f' K1["keygen kind<br/>{by_kind.get("keygen", 0):,} events<br/>'
                       f'{apis_str or "—"}"]:::kdf')
        if has_kdf_kind:
            top_kdf = sorted(list(kdf_apis.items()) + list(hash_apis.items()),
                              key=lambda x: -x[1])[:3]
            apis_str = "<br/>".join(f"{_sanitize_mermaid_text(a)} ({c:,})" for a, c in top_kdf)
            kdf_events = by_kind.get("kdf", 0) + by_kind.get("hash", 0)
            out.append(f' K2["kdf/hash kinds<br/>{kdf_events:,} events<br/>'
                       f'{apis_str or "—"}"]:::kdf')
        if has_import:
            top_imp = sorted(key_import.items(), key=lambda x: -x[1])[:2]
            apis_str = "<br/>".join(f"{_sanitize_mermaid_text(a)} ({c:,})" for a, c in top_imp)
            out.append(f' K3["key import<br/>{by_kind.get("key_import", 0):,} events<br/>'
                       f'{apis_str or "—"}"]:::kdf')
        out.append(" end")
        out.append("")

    out.append(' subgraph INV ["Key Inventory (chain summary)"]')
    out.append(f' I1["depth={view["key_chain_depth"]}<br/>'
               f'distinct buffers={totals["sym_keys_unique"]}<br/>'
               f'asym_blobs={totals["asym_blobs"]}"]:::kdf')
    if embedded_roots:
        # The total includes roots without API attribution.
        ert = totals.get("embedded_root_count", sum(embedded_roots.values()))
        top_er = sorted(embedded_roots.items(), key=lambda x: -x[1])[:2]
        er_str = ", ".join(f"{_sanitize_mermaid_text(a)}={c}" for a, c in top_er)
        out.append(f' I2["embedded_roots: {ert}<br/>'
                   f'(RC-04 indicator)<br/>top APIs: {er_str}"]:::antil')
    out.append(" end")
    out.append("")

    if loop_cats:
        out.append(' subgraph LOOPS ["Hot Loop Categories (rule-matched)"]')
        for i, lc in enumerate(loop_cats[:6], 1):
            cat = lc["cat"]
            style = lc["style"]
            prefix = "LC" if style == "cryptol" else ("LA" if style == "antil"
                     else ("LF" if style == "file" else "LO"))
            nid = f"{prefix}{i}"
            out.append(f' {nid}["{_sanitize_mermaid_text(cat)}<br/>'
                       f'{lc["clusters"]} clusters · {lc["iters"]:,} observed iters"]:::{style}')
        out.append(" end")
        out.append("")

    if loop_findings:
        out.append(' subgraph RULES ["Loop findings"]')
        for i, item in enumerate(loop_findings, 1):
            nid = f"RX{i}"
            algorithm = _sanitize_mermaid_text(item["algorithm"])
            out.append(f' {nid}["{algorithm}<br/>{item["status"]}"]:::rule')
        out.append(" end")
        out.append("")

    sink_nodes: list[str] = []
    have_sinks = sym_sinks or asym_sinks or key_export or (totals.get("sink_count", 0) or 0) > 0
    if have_sinks:
        out.append(' subgraph SINK ["Encryption Sinks (observed)"]')
        for i, (api, calls) in enumerate(sorted(sym_sinks.items(), key=lambda x: -x[1])[:3], 1):
            nid = f"S{i}"
            out.append(f' {nid}["{_sanitize_mermaid_text(api)}<br/>{calls:,} calls"]:::sink')
            sink_nodes.append(nid)
        offset = len(sink_nodes)
        for i, (api, calls) in enumerate(sorted(asym_sinks.items(), key=lambda x: -x[1])[:2], 1):
            nid = f"S{offset + i}"
            out.append(f' {nid}["{_sanitize_mermaid_text(api)} (asym)<br/>'
                       f'{calls:,} calls"]:::sink')
            sink_nodes.append(nid)
        offset = len(sink_nodes)
        for i, (api, calls) in enumerate(sorted(key_export.items(), key=lambda x: -x[1])[:2], 1):
            nid = f"S{offset + i}"
            out.append(f' {nid}["{_sanitize_mermaid_text(api)} (export)<br/>'
                       f'{calls:,} calls"]:::sink')
            sink_nodes.append(nid)
        out.append(f' ST["encryption sinks<br/>{(totals.get("sink_count", 0) or 0):,} tagged events"]:::sink')
        sink_nodes.append("ST")
        out.append(" end")
        out.append("")

    if files:
        out.append(' subgraph FILES ["File-System Effects (observed)"]')
        labels = {"reads": "Read", "writes": "Write", "moves": "Rename", "deletes": "Delete"}
        for i, (op, ct) in enumerate(sorted(files.items()), 1):
            nid = f"F{i}"
            out.append(f' {nid}["{labels.get(op, op)}<br/>{ct:,} calls"]:::file')
        out.append(" end")
        out.append("")

    rng = view.get("rng") or {}
    if not rng.get("legacy"):
        edges = set()
        for link in rng.get("links") or ():
            node = rng_nodes.get(link["rng_api"])
            if not node or (detail and link.get("process") != detail):
                continue
            targets = set(link.get("keygen_apis") or ())
            kinds = link.get("target_kinds") or ()
            if has_keygen and ("keygen" in kinds or not kinds and targets.intersection(keygen_apis)):
                edges.add((node, "K1"))
            if has_kdf_kind and ("kdf" in kinds or not kinds and targets.intersection(kdf_apis)):
                edges.add((node, "K2"))
        for node, target in sorted(edges):
            out.append(f" {node} --> {target}")
    out.append("")
    out.append(
        f' T1["Trace tier: {rec["tier"]}<br/>'
        f'Cryptographic findings: {len(view["cryptographic_findings"])}<br/>'
        f'RC matches: {len(passed)}/{rec["total_cases"]}<br/>'
        f'File validation: {rec["validation_status"]}"]:::tier'
    )
    out.append("```")
    out.append("")
    out.append("---")
    out.append(
        "_The tier summarizes the trace. The diagram does not establish which key or cipher changed a file._"
    )
    out.append("")
    return _flatten_subgraphs(out)

def _process_scope(view: dict) -> list[str]:
    rows = view.get("process_counts")
    notes = []
    if rows:
        notes.append(
            f"> Totals cover {len(rows)} processes. Each RC counts once if one process meets all conditions. "
            f"Graph, residue and detailed loop examples refer to `{view['detail_process']}`. "
            "Symmetric candidate values count once per trace. Sink counts sum process-local tags.")
    totals = view["totals"]
    incomplete, invalid = totals.get("incomplete_snapshots", 0), totals.get("invalid_snapshots", 0)
    if incomplete or invalid:
        notes.append(f"> **Excluded snapshots** {incomplete} failed or partial writes and {invalid} invalid records.")
    for item in view.get("partial_inputs") or ():
        streams = []
        for stream, status in item["streams"].items():
            issues = [f"{k}={status[k]}" for k in ("malformed_rows", "non_object_rows",
                      "invalid_utf8_rows", "truncated_rows", "unread_chunks", "rows_dropped")
                      if status.get(k)]
            streams.append(_cell(stream) + (" (" + ", ".join(issues) + ")" if issues else ""))
        label = "Partial input" if any(s.get("partial") for s in item["streams"].values()) else "Input limit reached"
        pid = _cell(str(item.get("process") or "displayed process"))
        notes.append(f"> **{label}** `{pid}` · {', '.join(streams)}. Observed counts may be incomplete.")
    rec = view["recovery"]
    if any(c.get("case_id") == "RC-05" and c.get("name") != "observed_rng_output"
           for c in rec["passed_cases"] + rec.get("failed_cases", [])):
        notes.append("> **Legacy RC-05** This saved result uses an older predicate. "
                     "Its outcome cannot be compared directly with the RNG output criterion.")
    hints = view.get("unverified_hints", {})
    if any(hints.values()):
        notes.append(
            f"> Unverified structures ({hints['structure_hint_count']}) and possible wrapping inputs "
            f"({hints['wrapping_hint_count']}) do not qualify as key evidence on their own.")
    return ["", *notes, ""] if notes else []


def _key_metrics_table(view: dict) -> list[str]:
    pm = view["paper_metrics"]
    return [
        "| Observation | Result |",
        "|---|---|",
        f"| RNG calls with observed output | {_rng_count(view, 'output_calls')} |",
        f"| Cipher operation evidence | {', '.join(view.get('operation_ciphers', [])) or '—'} |",
        f"| Key material or setup only | {', '.join(view.get('material_only_ciphers', [])) or '—'} |",
        f"| Buffer material observed | {pm['material_observed']} |",
        f"| Symmetric key candidate | {pm['key_candidate']} |",
        f"| Candidate linked to cipher use by tag | {pm['key_linked_use']} |",
        f"| Target key match | {pm['target_key_match']} |",
        "",
        "A complete candidate may serve an auxiliary operation. A target match requires "
        "an independent reference key for the evaluated path.",
        "",
    ]


def _scored_loops_table(loops) -> list[str]:
    rows = ["| score | label | observed iters | header IP | cluster id |",
            "|---:|---|---:|---|---|"]
    for loop in loops:
        header = loop.get("header") or ""
        cluster = loop.get("cluster_id") or ""
        rows.append(f"| {loop['score']} | `{loop['label']}` | {loop['iters']} | `{header}` | `{cluster}` |")
    return rows


def write_flow_report(view: dict) -> str:
    """Stage 1..10 narrative — matches `_flow_reconstructor.py` format."""
    out: list[str] = []
    fam = view["family"]
    sid = view["session_id"]
    eq = view["execution_quality"]
    rec = view["recovery"]

    out += [
        f"# Ransomware Flow Reconstruction — `{sid}`",
        *_process_scope(view),
        f"> Generated by the Ransack report generator on {view['generated_at']}. "
        "The report summarizes retained observations.",
        f"> **session**: `{sid}` • **family tag**: `{fam}`",
        "",
        "---",
        "## Stage 1 — Identity & Execution Quality",
        "| field | value |",
        "|---|---|",
        f"| family tag (declared) | `{fam}` |",
        f"| session_id | `{sid}` |",
        f"| execution_quality | **{eq}** |",
        f"| recovery tier | **{rec['tier']}** "
        f"({rec['passed_count']}/{rec['total_cases']} RC cases matched) |",
        f"| Encryption API attempts | {view['encryption_api_attempts']} |",
        f"| File validation | {rec['validation_status']} |",
        f"| Maximum key graph depth | {view['key_chain_depth']} |",
        f"| runtime (s) | {_fmt_num(view.get('runtime_sec'))} "
        f"_({_RUNTIME_SRC.get(view.get('runtime_source') or 'none', view.get('runtime_source'))})_ |",
        f"| peak working set | {_fmt_bytes(view.get('peak_wss'))} |",
        f"| PIN attach failed | `{view.get('pin_attach_failed', False)}` |",
        "",
        "### Cryptographic findings",
        "",
        *finding_table(view),
        "",
        "## Stage 2 — Initialization",
        "DLL category breakdown:",
        "",
    ]
    dll_roles = view["dll_roles"]
    if dll_roles:
        for role in sorted(dll_roles):
            out.append(f"- **{role}**: {dll_roles[role]} dlls")
    else:
        out.append("- *(no DLLs categorised)*")

    api = view["api_counts"]
    graph = view.get("detail_totals", view["totals"])
    rng_total = view["totals"]["rng_calls"]
    sym_total = view["encryption_api_attempts"]
    out += ["", "## Stage 3 — RNG observations", "", *_rng_rows(view, by_api=True)]

    out += [
        "",
        "## Stage 4 — Key graph",
        f"Maximum graph depth **{view['key_chain_depth']}** across all edge types. "
        f"The graph has {graph.get('embedded_root_count', 0)} embedded roots "
        f"and {graph.get('sink_count', 0)} sinks. "
        f"Symmetric sinks without observed RNG ancestry "
        f"{_ancestry(graph)} (RC-04).",
        "",
        "## Stage 5 — Symmetric Key Inventory",
        "",
        *_key_metrics_table(view),
        f"Distinct buffers in the symmetric inventory: **{view['totals']['sym_keys_unique']}**. "
        f"Asymmetric key blobs: **{view['totals']['asym_blobs']}**.",
        "",
    ]

    loops_total = view["totals"]["loops_total"]
    loops_crypto = view["totals"]["loops_crypto_all"]
    by_cat = view["loop_by_category"]
    by_label = view["loop_by_label"]
    total_clusters = sum(c["clusters"] for c in by_cat.values())
    distinct_labels = len(by_label)
    out += [
        "## Stage 6 — Loop Inventory (full ransomware behavior flow)",
        _iteration_note(view),
        "",
        f"Total hot loops: **{loops_total}**, crypto-classified: **{loops_crypto}**.",
        f"Loop compaction: **{total_clusters} clusters** across **{distinct_labels} distinct behavior labels**.",
        "",
        "### 6.1 Behavior distribution by category (full-flow reconstruction)",
        "",
        "| Category | Clusters | Observed iterations | Meaning |",
        "|---|---:|---:|---|",
    ]
    cats_sorted = sorted(by_cat.items(), key=lambda x: (-x[1]["clusters"], x[0]))
    for cat, info in cats_sorted:
        meaning = CATEGORY_DESCRIPTIONS.get(cat, "—")
        out.append(f"| `{cat}` | {info['clusters']} | {info['iters']} | {meaning} |")

    out += ["", "### 6.2 Per-category breakdown (which loops actually ran in each category)", ""]
    cat_to_labels: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for lab, info in by_label.items():
        cat_to_labels[info["category"]].append((lab, info))
    for cat, _ in cats_sorted:
        meaning = CATEGORY_DESCRIPTIONS.get(cat, "—")
        labels = sorted(cat_to_labels.get(cat, []), key=lambda x: (-x[1]["clusters"], x[0]))
        out += [
            f"#### `{cat}` — {meaning}",
            "",
            "| label | clusters | observed iters |",
            "|---|---:|---:|",
        ]
        for lab, info in labels[:10]:
            out.append(f"| `{lab}` | {info['clusters']} | {info['iters']} |")
        out.append("")

    out += ["### 6.3 Top 10 scored loops (algorithm identification candidates)", ""]
    out += _scored_loops_table(view["top_scored_loops"])

    out += [
        "",
        "## Stage 7 — Encryption Sink Events",
        _encryption_note(view),
        "",
        "Key export API attempts · " + ", ".join(f"`{name}`={api.get(name, 0)}" for name in EXPORT_APIS),
        "",
        "## Stage 8 — File API observations",
        "| API category | observed calls |",
        "|---|---:|",
        f"| writes | {view['totals']['writes']} |",
        f"| reads | {view['totals']['reads']} |",
        f"| renames | {view['totals']['moves']} |",
        f"| deletes | {view['totals']['deletes']} |",
        "",
        "## Stage 9 — Recovery evidence",
        f"- **Tier**: `{rec['tier']}` · "
        f"File validation `{rec['validation_status']}`",
        f"- **RC matches** {rec['passed_count']}/{rec['total_cases']}",
    ]
    passed = rec.get("passed_cases") or []
    out.append("- **Matched cases** " + (", ".join(map(_case_label, passed)) or "(none)"))
    out.append(
        f"- **Memory residue**: class={view['residue']['class']}, "
        f"matches={view['residue']['total_matches']}, "
        f"unique_tags={view['residue']['unique_tags_with_hit']}, "
        f"snapshots_scanned={view['residue']['snapshots_scanned']}"
    )

    out += _render_stage10_graph(view, loops_total, total_clusters, rng_total,
                                 sym_total, rec, eq, passed)
    return "\n".join(out)


RC_LITERATURE = {
    "RC-01": ("rsa_private_blob_exported_full", 0.98, "asym_priv_universal",
              "Suiche, M. — wanakiwi technical writeup (2017); Trellix — Avaddon (2021)"),
    "RC-02": ("per_run_rsa_keypair_in_heap", 0.85, "memory_residue_scan",
              "Bajpai & Enbody — Dissecting .NET Ransom (2018); Kolodenker et al. — PayBreak (2017)"),
    "RC-03": ("memory_residue_prime_scan_cryptoapi", 0.55, "memory_residue_scan",
              "Suiche, M. — WannaCry: Decrypting files (2017); Guinet, A. — wannakey (2017)"),
    "RC-04": ("untraced_symmetric_key_root", 0.95, "untraced_root_replay",
              "Bajpai & Enbody — Empirical Study of Key (2020); Securelist — CryptoLocker (2014)"),
    "RC-05": ("observed_rng_output", "—", "Review RNG output", "Recorded RNG output events"),
    "RC-06": ("decisive_cipher_artifact_captured", 0.65, "concrete_artifact_to_cipher_id",
              "Wheeler & Needham — TEA (1994); Halderman et al. — Lest We Remember (2008)"),
    "RC-07": ("captured_symmetric_session_keys", 0.95, "sym_brute_correlation",
              "Kolodenker et al. — PayBreak (2017); Continella et al. — ShieldFS (2016)"),
}


def write_paper_report(view: dict) -> str:
    """report.md — paper_evidence-style per-sample dossier."""
    out: list[str] = []
    fam = view["family"]
    sid = view["session_id"]
    eq = view["execution_quality"]
    rec = view["recovery"]
    api = view["api_counts"]
    totals = view["totals"]
    pm = view["paper_metrics"]

    out += [
        f"# Paper Evidence: `{fam}` / `{sid}`",
        *_process_scope(view),
        "",
        f"> Generated by the Ransack report generator on {view['generated_at']}. "
        "The observations come from an Intel Pin trace.",
        "",
        "## 1. Identity",
        "",
        "| key | value |",
        "|---|---|",
        f"| family | `{fam}` |",
        f"| session_id | `{sid}` |",
        f"| execution_quality | `{eq}` |",
        f"| runtime_sec | `{_fmt_num(view.get('runtime_sec'))}` "
        f"_({_RUNTIME_SRC.get(view.get('runtime_source') or 'none', view.get('runtime_source'))})_ |",
        f"| Encryption API attempts | {view['encryption_api_attempts']} |",
        f"| coverage notes | `{', '.join(view.get('coverage_notes') or []) or '(none)'}` |",
        "",
        "## 2. Per-Sample Observations",
        "",
        *_key_metrics_table(view),
        "| metric | result |",
        "|---|---|",
        f"| RC and write API observed in one process | {pm['rc_with_write']} |",
        f"| File recovery validation | {rec['validation_status']} |",
        f"| Cipher loop label observed | {pm['loop_recovery']} |",
        f"| File and cipher observations in one process | {view.get('correlated')} |",
        f"| Broad file screen including rule-only leads | {view.get('broad_correlated')} |",
        "",
        "## 3. Recovery evidence",
        "",
        f"- **Tier**: `{rec['tier']}` "
        f"({rec['passed_count']}/{rec['total_cases']} cases matched)",
        "RC matches indicate retained evidence. API calls alone do not establish that a "
        "file was encrypted. Validating recovery requires a separate test.",
        "",
        "**Evidence summary**. Section 9 lists the predicates and evidence for each case.",
        "",
        "| evidence primitive | observation | which RC keys on it |",
        "|---|---|---|",
        f"| Validated RSA structures | {_rsa_summary(view)} | RC-01, RC-02 |",
        f"| `memory_residue` | class={view['residue']['class']}, "
        f"matches={view['residue']['total_matches']}, "
        f"snapshots={view['residue']['snapshots_scanned']} | RC-02, RC-03, RC-06 |",
        f"| `sym_keys_inline` | unique={totals['sym_keys_unique']} | RC-04, RC-07 |",
        f"| Symmetric sinks without observed RNG ancestry | "
        f"{_ancestry(totals)} "
        f"| RC-04 |",
        f"| RNG calls with output | {_rng_count(view, 'output_calls')} | Current RC-05 |",
        f"| Symmetric-key candidate in the trace | {pm['key_candidate']} "
        f"| RC-07 also requires a cipher operation and retained metadata |",
        "",
        "## 4. API observations",
        "",
        *_rng_rows(view),
        _encryption_note(view),
        "",
        "| API | count |",
        "|---|---:|",
    ]
    for name, ct in api.items():
        if ct > 0:
            out.append(f"| `{name}` | {ct} |")
    if not any(v > 0 for v in api.values()):
        out.append("| *(no hooked API observed)* | 0 |")

    out += [
        "",
        "## 5. File Operations",
        "",
        "| metric | value |",
        "|---|---|",
        f"| writes | {totals['writes']} |",
        f"| reads | {totals['reads']} |",
        f"| renames | {totals['moves']} |",
        f"| deletes | {totals['deletes']} |",
        "",
        "## 6. Loop Pipeline",
        "",
        "| metric | value |",
        "|---|---|",
        f"| total hot loops | {totals['loops_total']} |",
        f"| crypto-labelled loops (all) | {totals.get('loops_crypto_all', 'unavailable')} |",
        f"| crypto-labelled loops (among top-10 scored) | {totals['loops_crypto']} |",
        f"| loop clusters (distinct labels) | {len(view['loop_by_label'])} |",
        f"| corroborated verdicts | {view['cross_axis'].get('corroborated', 0)} |",
        f"| byte-gated verdicts | {view['cross_axis'].get('byte_gated', 0)} |",
        f"| pattern-only verdicts | {view['cross_axis'].get('pattern_only', 0)} |",
        f"| downgraded verdicts | {view['cross_axis'].get('downgraded', 0)} |",
        "",
        "### 6.1 Cluster compaction by behaviour label",
        "",
        _iteration_note(view),
        "",
        "| behaviour label | clusters | observed iterations | category |",
        "|---|---:|---:|---|",
    ]
    labels_sorted = sorted(view["loop_by_label"].items(), key=lambda x: (-x[1]["clusters"], x[0]))
    for lab, info in labels_sorted[:25]:
        out.append(f"| `{lab}` | {info['clusters']} | {info['iters']} | {info['category']} |")

    out += ["", "### 6.2 Top 10 scored loops", ""]
    out += _scored_loops_table(view["top_scored_loops"])

    out += [
        "",
        "## 7. Memory Residue",
        "",
        "| metric | value |",
        "|---|---|",
        f"| Validated RSA structures | {_rsa_summary(view)} |",
        f"| Distinct buffers in the symmetric inventory | {totals['sym_keys_unique']} |",
        f"| sinks (chain) | {totals['sink_count']} |",
        f"| residue class | {view['residue']['class']} |",
        f"| residue matches | {view['residue']['total_matches']} |",
        f"| snapshots scanned | {view['residue']['snapshots_scanned']} |",
        "",
        "## 8. Capture limitations",
        "",
        "These observations alone cannot establish why evidence is missing.",
        "",
        "| code | triggered | note |",
        "|---|:---:|---|",
    ]
    gap_rows = []
    pin_failed = eq == "pin_attach_failed" or view.get("pin_attach_failed")
    gap_rows.append((
        "PIN_ATTACH_FAILED",
        pin_failed,
        "The tracer did not attach. Evidence may be missing.",
    ))
    has_anti = bool(view["totals"]["loops_anti_all"])
    gap_rows.append((
        "ANTI_ANALYSIS_LOOPS_DETECTED",
        has_anti,
        "A loop label alone cannot establish whether execution changed.",
    ))
    gap_rows.append((
        "PARTIAL_INPUT",
        any(s.get("partial") for p in view.get("partial_inputs") or () for s in p["streams"].values()),
        "Incomplete input can reduce observed counts.",
    ))
    rng = view.get("rng") or {}
    local_output = rng.get("output_calls") if not (rng.get("legacy") or view.get("process_counts")) else None
    gap_rows.append((
        "SINK_WITHOUT_OBSERVED_RNG_OUTPUT",
        totals.get("sink_count", 0) > 0 and local_output == 0,
        "A sink without observed RNG output does not establish a fixed key.",
    ))
    # Check loaded DLL names against the role catalog.
    _dll_basenames = list((view.get("dll_roles") or {}).keys()) \
                     + list(view.get("loaded_dlls") or [])
    pyd_loaded = any(str(d).lower().endswith(".pyd") for d in _dll_basenames)
    gap_rows.append((
        "PYD_PRESENT",
        pyd_loaded,
        "A Python extension alone does not identify a cryptographic operation.",
    ))
    residue_dry = view["residue"]["class"] == "NONE" and bool(local_output)
    gap_rows.append((
        "RESIDUE_DRY_WITH_RNG",
        residue_dry,
        "Output alone does not establish that a key was present or erased.",
    ))

    fired_any = False
    for code, fired, fix in gap_rows:
        mark = "✓" if fired else "—"
        if fired:
            fired_any = True
        out.append(f"| `{code}` | {mark} | {fix} |")
    if not fired_any:
        out.append("| *(no gap codes triggered)* | — | — |")

    out += [
        "",
        "## 9. Recovery cases (RC-01..RC-07)",
        "",
        f"- **Matched** {rec['passed_count']} / {rec['total_cases']}",
        f"- **RC evidence** `{rec['tier']}`",
        f"- **File validation** `{rec['validation_status']}`",
        "",
        "| case | name | matched | rule weight | follow-up | background |",
        "|---|---|:---:|---:|---|---|",
    ]
    passed = {c["case_id"]: c for c in rec["passed_cases"]}
    failed = {c["case_id"]: c for c in rec.get("failed_cases", [])}
    for rid in sorted(RC_LITERATURE):
        name, conf, strategy, lit = RC_LITERATURE[rid]
        case = passed.get(rid) or failed.get(rid)
        mark = "✓" if rid in passed else ("—" if case else "unavailable")
        if rid == "RC-05" and case and case.get("name") != name:
            name, strategy, lit = "Legacy RC-05", "Review saved observations", "Older predicate"
        out.append(f"| {_case_label(case) if case else rid} | {name} | {mark} | "
                   f"{conf} | {strategy} | {lit} |")

    # Number the recovery sections that have evidence.
    sub9 = 0
    if rec["passed_cases"]:
        sub9 += 1
        out += [
            "",
            f"### 9.{sub9} Observations for matched cases",
            "",
            "Each case summarizes retained evidence. File recovery requires separate validation.",
            "",
        ]
        for c in rec["passed_cases"]:
            out.append(f"#### {_case_label(c)}")
            details = c.get("recovery_details") or []
            if not details:
                out.append(f"- {_humanize_evidence(c.get('recovery_value')) or '—'}")
            else:
                for item in details:
                    label = item.get("label") or ""
                    value = _humanize_evidence(item.get("value") or "")
                    out.append(f"- **{label}**: {value or '(none)'}")
            out.append("")

        sub9 += 1
        out += [
            "",
            f"### 9.{sub9} Matched evidence per passed RC",
            "",
            "Per-primitive observations that satisfied each RC conjunction.",
            "",
        ]
        for c in rec["passed_cases"]:
            ev_list = c.get("evidence_matched") or []
            out.append(f"**{_case_label(c)}**")
            if not ev_list:
                out.append("- (no evidence detail)")
            else:
                for e in ev_list:
                    obs = _humanize_evidence(str(e.get("observed") or "")).replace("|", "\\|")
                    pid = f"`{_cell(str(e['process']))}` / " if e.get("process") else ""
                    out.append(f"- {pid}`{e.get('primitive')}` → {obs}")
            out.append("")

    behav = view.get("behavioral") or {}
    if behav:
        sub9 += 1
        out += [
            "",
            f"### 9.{sub9} Behavioral evidence (process / network / anti-debug)",
            "",
            "Complements §5 (File Operations) with categories that the "
            "file-op counters do not cover. Visible regardless of RC fire.",
            "",
            "| category | total calls | unique APIs | top APIs (count) |",
            "|---|---:|---:|---|",
        ]
        labels = {
            "Injection":    "Process injection",
            "C2_Network":   "C2 network",
            "AntiAnalysis": "Anti-debug / VM detect",
        }
        for cat in ("Injection", "C2_Network", "AntiAnalysis"):
            ent = behav.get(cat)
            if ent:
                top = ", ".join(f"`{x['api']}`={x['count']}" for x in ent.get("top_apis", []))
                out.append(f"| {labels[cat]} | {ent['total']} | {ent['api_count']} | {top} |")
            else:
                out.append(f"| {labels[cat]} | 0 | 0 | (none observed) |")
        rename_ent = behav.get("FileRename") or {}
        ntset = next((x for x in rename_ent.get("top_apis", [])
                       if x.get("api") == "NtSetInformationFile"), None)
        if ntset:
            out += [
                "",
                f"> **`NtSetInformationFile`** called `{ntset['count']}` "
                f"times — §5 `renames` only counts `MoveFileW` + `MoveFileExW`. "
                f"When invoked with `FileInformationClass = FileRenameInformation`, "
                f"this is a rename. PinTool does not currently dereference the "
                f"argument; treat as upper bound on additional raw-API renames.",
            ]
        gaps = behav.get("_pintool_gaps") or []
        if gaps:
            out += [
                "",
                f"> **PinTool capture gap**: the categories "
                f"{', '.join(f'`{g}`' for g in gaps)} are not currently hooked "
                "by the PinTool instrumentation — `0 observed` here means the "
                "API was never called *or* was called but not captured.",
            ]

    evasion = view.get("evasion") or {}
    if evasion:
        sub9 += 1
        out += ["", f"### 9.{sub9} API activity observations", ""]
        if evasion.get("suspected"):
            out += [
                "The heuristic flagged limited API activity. These counts alone cannot "
                "determine why activity was sparse or whether execution completed.",
                "",
                f"- **Trigger flags**: {', '.join(f'`{f}`' for f in evasion.get('flags', []))}",
                f"- Encryption API attempts `{evasion.get('encrypt_calls', 0)}`",
                f"- File writes observed: `{evasion.get('file_writes', 0)}`",
                f"- RNG API attempts `{evasion.get('rng_calls', 0)}` "
                  f"(ratio {evasion.get('rng_ratio', 0.0):.2f})",
                f"- Sleep / delay calls: `{evasion.get('sleep_calls', 0)}`",
            ]
        else:
            out += [
                "The recorded events did not trigger this heuristic. "
                "Execution completion remains unverified.",
                "",
                f"- Encryption API attempts `{view['encryption_api_attempts']}`",
                f"- File writes: `{evasion.get('file_writes', 0)}`",
            ]

    out += [
        "",
        "## 10. Decryption Tool Synthesis Evidence",
        "",
        "This section lists cryptographic findings, observed loop iterations and file I/O.",
        "",
        "### 10.1 Cryptographic findings",
        "",
        *finding_table(view),
        "",
        "### 10.2 Observed loop iterations",
        "",
    ]
    crypto_loops = [l for l in view["top_scored_loops"] if (l.get("label") or "").startswith("crypto.")]
    out.append(f"Crypto-labelled loops across all processes: {view['totals']['loops_crypto_all']}.")
    if crypto_loops:
        out += [
            "",
            "| cluster | label | observed iters | header IP |",
            "|---|---|---:|---|",
        ]
        for l in crypto_loops:
            out.append(f"| `{l.get('cluster_id') or ''}` | `{l['label']}` | {l['iters']} | `{l.get('header') or ''}` |")
    else:
        out.append("No crypto-labelled loops appear in the ten displayed rows.")

    out += [
        "",
        "### 10.3 I/O chunk size analysis",
        "",
        f"- **Status**: `{'detected' if totals['writes'] > 0 else 'not_detected'}`",
        f"- writes_total: {totals['writes']}, deletes_total: {totals['deletes']}",
        "",
        "## References",
        "",
        "All technical claims in this dossier are grounded in either an international standard "
        "(NIST FIPS, RFC, IEEE, ISO/IEC), a peer-reviewed paper (USENIX, ACM, Elsevier, IEEE), "
        "official vendor documentation (Microsoft Learn, Intel SDM), or a published "
        "decryptor/analysis from a recognised vendor (Bitdefender, ESET, AVAST, Trend Micro, Trellix, "
        "Comae, Mandiant, AdvIntel, CISA).",
        "",
        "- **Luk C-K. et al., Pin: Building Customized Program Analysis Tools with Dynamic Instrumentation** "
        "(2005) — ACM PLDI 2005 — <https://doi.org/10.1145/1065010.1065034>",
        "- **NIST FIPS 197** — Advanced Encryption Standard (AES).",
        "- **RFC 7539** — ChaCha20 and Poly1305 for IETF Protocols.",
        "- **Wheeler & Needham, TEA: A Tiny Encryption Algorithm** (FSE 1994).",
        "- **Kolodenker E. et al., PayBreak: Defense Against Cryptographic Ransomware** (AsiaCCS 2017).",
        "- **Continella A. et al., ShieldFS: A Self-healing, Ransomware-aware Filesystem** (ACSAC 2016).",
        "",
    ]
    return "\n".join(out)


def write_unified_report(view: dict) -> str:
    """unified_report.md — consolidates flow_report + report into one paper-aligned view."""
    out: list[str] = []
    fam = view["family"]
    sid = view["session_id"]
    eq = view["execution_quality"]
    rec = view["recovery"]
    totals = view["totals"]
    pm = view["paper_metrics"]

    out += [
        f"# Sample Report — `{sid}`",
        *_process_scope(view),
        "",
        "> The report summarizes API observations, key evidence, recovery leads and loop labels.",
        "",
        "## 1. Identity",
        "",
        "| field | value |",
        "|---|---|",
        f"| family tag | `{fam}` |",
        f"| session | `{sid}` |",
        f"| execution_quality | **{eq}** |",
        f"| recovery tier | **{rec['tier']}** "
        f"({rec['passed_count']}/{rec['total_cases']} RC cases matched) |",
        f"| Encryption API attempts | {view['encryption_api_attempts']} |",
        f"| File validation | {rec['validation_status']} |",
        f"| Maximum key graph depth | {view['key_chain_depth']} |",
        f"| runtime_sec | {_fmt_num(view.get('runtime_sec'))} |",
        "",
        "### Cryptographic findings",
        "",
        *finding_table(view),
        "",
        "## 2. Recovery evidence",
        "",
    ]
    if rec["passed_cases"]:
        case_ids = ", ".join(map(_case_label, rec["passed_cases"]))
        out.append(f"- **Matched cases** {case_ids}")
    elif rec.get("tier") == "UNASSESSED":
        out.append("- **RC checklist** Unassessed because the trace or checklist was unavailable.")
    else:
        out.append("- **RC checklist** No predicate matched the available evidence.")

    out += [
        f"- **Cipher loop label observed** {pm['loop_recovery']}",
        f"- **RC and write API observed in one process** {pm['rc_with_write']}",
        f"- **File recovery validation** {rec['validation_status']}",
        "",
        *_key_metrics_table(view),
        "## 3. Cryptographic Behavior (API trace)",
        "",
        *_rng_rows(view),
        _encryption_note(view),
        "",
        "| metric | count | source |",
        "|---|---:|---|",
        f"| Encryption API attempts | {view['encryption_api_attempts']} | Observed calls across layers |",
        f"| Asym blobs captured | {totals['asym_blobs']} | "
        "MS Learn BCryptExportKey; PKCS#1 |",
        f"| Distinct buffers in the symmetric inventory | {totals['sym_keys_unique']} | "
        "RFC 5246 / FIPS-197 |",
        f"| Maximum key graph depth | {view['key_chain_depth']} | All edge types |",
        f"| Symmetric sinks without observed RNG ancestry | "
        f"{_ancestry(totals)} | "
        "RC-04 indicator (Bajpai & Enbody 2020) |",
        "",
        "## 4. File Operations",
        "",
        "| op | count |",
        "|---|---:|",
        f"| writes | {totals['writes']} |",
        f"| reads | {totals['reads']} |",
        f"| renames | {totals['moves']} |",
        f"| deletes | {totals['deletes']} |",
        "",
        "## 5. Loop Behavior Category Breakdown",
        "",
        "> 14-category classification from Ransack loop classifier, spec-grounded via "
        "the loop-pattern and cipher-constant catalogs.",
        "",
        "| Category | Clusters | Observed iterations | Meaning |",
        "|---|---:|---:|---|",
    ]
    cats_sorted = sorted(view["loop_by_category"].items(), key=lambda x: (-x[1]["clusters"], x[0]))
    for cat, info in cats_sorted:
        meaning = CATEGORY_DESCRIPTIONS.get(cat, "—")
        out.append(f"| `{cat}` | {info['clusters']} | {info['iters']} | {meaning} |")

    out += [
        "",
        "## 6. Top 10 scored loops",
        "",
        _iteration_note(view),
        "",
        "| rank | score | label | observed iters | header IP | cluster id | module |",
        "|---:|---:|---|---:|---|---|---|",
    ]
    for i, lp in enumerate(view["top_scored_loops"], 1):
        out.append(
            f"| {i} | {lp['score']} | `{lp['label']}` | {lp['iters']} | "
            f"`{lp.get('header') or ''}` | `{lp.get('cluster_id') or ''}` | "
            f"`{lp.get('image_module') or ''}` |"
        )

    out += [
        "",
        "## 7. References — Per-Claim Citation Map",
        "",
        "All technical claims in this dossier are grounded in international standards, peer-reviewed "
        "papers, official vendor documentation, or published decryptor/analysis from recognised vendors.",
        "",
        "- **Luk C-K. et al., Pin: Building Customized Program Analysis Tools with Dynamic Instrumentation** "
        "(2005) — ACM PLDI 2005 — <https://doi.org/10.1145/1065010.1065034>",
        "- **NIST FIPS 197** — Advanced Encryption Standard (AES).",
        "- **RFC 7539** — ChaCha20 and Poly1305 for IETF Protocols.",
        "- **FIPS 180-4** — Secure Hash Standard (SHS).",
        "- **Kolodenker E. et al., PayBreak: Defense Against Cryptographic Ransomware** (AsiaCCS 2017).",
        "- **Continella A. et al., ShieldFS: A Self-healing, Ransomware-aware Filesystem** (ACSAC 2016).",
        "- **Halderman et al., Lest We Remember: Cold-Boot Attacks on Encryption Keys** (USENIX Sec 2008).",
        "",
        "---",
        f"_Generated by the Ransack report generator from pipeline outputs. "
        f"See also `flow_report.md` and `report.md`._",
        "",
    ]
    return "\n".join(out)
