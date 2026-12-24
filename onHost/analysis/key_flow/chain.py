"""Build session-local key-flow graphs and summarize observed RNG ancestry."""
from __future__ import annotations

from .handle_lifetime import (
    DESTROY,
    KEY_USES,
    Lifetime,
    MODE_CONTEXTS,
    RNG_SETUP,
    SYMMETRIC_USES,
    api_basename,
    handle,
    sessions,
)


KEYGEN_KINDS = {"keygen", "kdf"}
KEYGEN_API_KINDS = {
    "BCryptGenerateSymmetricKey": "keygen", "BCryptGenerateKeyPair": "keygen",
    "BCryptFinalizeKeyPair": "keygen", "CryptGenKey": "keygen",
    "BCryptDeriveKey": "kdf", "CryptDeriveKey": "kdf", "BCryptDeriveKeyPBKDF2": "kdf",
}
RNG_KINDS     = {"rand", "rng"}
SINK_KINDS    = {"sym_enc", "asym_enc"}


HANDLE_CONSUMER_APIS = KEY_USES | {
    "BCryptExportKey", "CryptExportKey", "CPExportKey", "NCryptExportKey",
    "NCryptEncrypt", "NCryptDecrypt",
    "BCryptHashData", "CryptHashData", "CPHashData",
    "BCryptFinishHash", "CryptGetHashParam", "CPGetHashParam",
    "BCryptSignHash", "BCryptVerifySignature",
}
MAX_RNG_TO_KEYGEN_PATHS = 1000
NONCRYPTO_RNG = frozenset({"msvcrt.dll!rand", "ucrtbase.dll!rand"})


def _empty_node(tag: int) -> dict:
    return {
        "tag":             tag,
        "born_by":         None,           # (api, kind, ip) on first sight
        "parents":         set(),          # tags that derived to this
        "children":        set(),          # tags this derived into
        "is_src":          False,          # appeared in a `src` event
        "is_sink":         False,          # appeared in a `sink` event
        "is_embedded_root": False,         # parent-only, never src/child
        "sink_apis":       set(),          # which sinks consumed this
        "derived_via":     set(),          # (api, kind) tags seen as deriv source
        "first_bytes_hex": None,           # first non-empty key bytes captured
    }


def _ensure_node(nodes: dict, tag: int) -> dict:
    if tag not in nodes:
        nodes[tag] = _empty_node(tag)
    return nodes[tag]


def _maybe_record_bytes(node: dict, hex_str: str | None) -> None:
    """Stash the first non-empty hex we observe for this tag, so the
    later RC-04 "preserve key bytes" requirement is satisfied."""
    if node["first_bytes_hex"]:
        return
    if hex_str and isinstance(hex_str, str):
        node["first_bytes_hex"] = hex_str


def _edge_key(parent: int, child: int, api: str, kind: str, ip: str) -> tuple:
    return (parent, child, api or "", kind or "", ip or "")


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def _safe_int(x, default: int = 0) -> int:
    # Tolerate legacy tag encodings.
    try:
        if isinstance(x, str):
            s = x.strip()
            if not s:
                return default
            return int(s, 0)
        return x if type(x) is int else default
    except (ValueError, TypeError):
        return default


def build(crypto_events: list[dict]) -> dict:
    """Keep numeric tags local to the process and observed collector session."""
    graph = None
    for index, rows in enumerate(sessions(crypto_events)):
        part = _build_session(rows)
        if graph is None:
            graph = part
            continue
        # Qualify reused tags by session.
        for field in ("nodes", "edges", "rng_to_keygen_paths"):
            if index == 1:
                for row in graph[field]:
                    row["session_index"] = 0
            for row in part[field]:
                row["session_index"] = index
        for field in ("nodes", "edges", "src_tags", "sinks", "embedded_roots"):
            graph[field].extend(part[field])
        stats, other = graph["stats"], part["stats"]
        for key in ("node_count", "edge_count", "source_count", "embedded_root_count",
                    "sink_count", "sinks_with_rng_ancestor", "sinks_without_rng_ancestor",
                    "symmetric_sink_count", "symmetric_sinks_without_rng_ancestor"):
            stats[key] += other[key]
        stats["max_chain_depth"] = max(stats["max_chain_depth"], other["max_chain_depth"])
        stats["hardcoded_key_ratio"] = stats["sinks_without_rng_ancestor"] / (stats["sink_count"] or 1)
        paths = graph["rng_to_keygen_paths"]
        left = MAX_RNG_TO_KEYGEN_PATHS - len(paths)
        paths.extend(part["rng_to_keygen_paths"][:left])
        stats["rng_to_keygen_path_count"] = len(paths)
        stats["rng_to_keygen_total"] += other["rng_to_keygen_total"]
        stats["noncrypto_keygen_sources"] = sorted(set(stats["noncrypto_keygen_sources"])
                                                   | set(other["noncrypto_keygen_sources"]))
        stats["rng_to_keygen_truncated"] |= (
            other["rng_to_keygen_truncated"] or len(part["rng_to_keygen_paths"]) > left)
    return graph if graph is not None else _build_session(())


def _build_session(crypto_events):
    """Walk successful or legacy status-unknown observations in event order."""
    nodes: dict[int, dict] = {}
    edges: dict[tuple, dict] = {}

    live = Lifetime()
    symmetric_sinks = set()
    for ev in crypto_events:
        if ev.get("unpaired_phase"):
            continue
        kind_of_event = ev.get("ev")
        child = _safe_int(ev.get("child"))
        parent = _safe_int(ev.get("parent"))
        tag = _safe_int(ev.get("tag"))
        name = api_basename(ev.get("api") or "")
        if name in MODE_CONTEXTS:
            # Older records may label the IV as the parent. Use the live cipher
            # object only, before recording the new mode handle.
            ref = {"tid": ev.get("tid"), "handle": ev.get("parent_handle")}
            if not (parent in live.handles and live.agrees(ref, parent, require_handle=True)):
                parent = live.inferred_parent(ref) or 0
        live.update(ev, child, tag or parent)
        if name in DESTROY:
            continue
        if kind_of_event not in ("src", "deriv", "sink"):
            continue

        api = ev.get("api", "") or ""
        ip  = ev.get("ip", "")  or ""
        op_kind = (ev.get("kind") or "").lower()

        # Older collectors tagged RNG setup and reused message tags as key tags.
        if name in MODE_CONTEXTS:
            op_kind = "normal_op"
        if name in RNG_SETUP:
            continue
        if op_kind in SINK_KINDS and handle(ev.get("handle")) == 0:
            if kind_of_event == "sink" and tag in nodes:
                tag = 0
            elif (kind_of_event == "deriv" and parent in nodes
                  and nodes[parent]["born_by"] is not None):
                parent = 0

        if kind_of_event == "src":
            if tag <= 0 or (op_kind and op_kind not in RNG_KINDS):
                continue
            n = _ensure_node(nodes, tag)
            n["is_src"] = True
            if n["born_by"] is None:
                n["born_by"] = (api, op_kind, ip)
            continue

        if kind_of_event == "deriv":
            # Never let a failed or retired handle reconnect a downstream
            # derivation. Keep an explicit tag unless its owner contradicts it.
            if name in HANDLE_CONSUMER_APIS or op_kind in SINK_KINDS:
                if parent in live.retired or (parent in live.handles and not live.agrees(ev, parent)):
                    parent = 0
                elif not parent:
                    owner = live.inferred_parent(ev)
                    if owner and owner != child:
                        parent = owner
            if child <= 0:
                # Without a child tag there is no derivation edge.
                continue

            cnode = _ensure_node(nodes, child)
            if cnode["born_by"] is None:
                cnode["born_by"] = (api, op_kind, ip)
            cnode["derived_via"].add((api, op_kind))
            _maybe_record_bytes(cnode, ev.get("out_buf_hex"))

            if parent > 0:
                pnode = _ensure_node(nodes, parent)
                pnode["children"].add(child)
                cnode["parents"].add(parent)
                if name not in MODE_CONTEXTS and op_kind not in SINK_KINDS:
                    _maybe_record_bytes(pnode, ev.get("in_buf_hex"))

            key = _edge_key(parent, child, api, op_kind, ip)
            edge = edges.get(key)
            if edge is None:
                edge = {
                    "parent": parent, "child": child,
                    "api": api, "kind": op_kind, "ip": ip,
                    "count": 0,
                    "in_len_total":  0,
                    "out_len_total": 0,
                }
                edges[key] = edge
            edge["count"]          += 1
            edge["in_len_total"]   += _safe_int(ev.get("in_len"))
            edge["out_len_total"]  += _safe_int(ev.get("out_len"))
            continue

        if kind_of_event == "sink":
            # A successful call is still a sink when its reported producer
            # is stale. It cannot serve as evidence for the stale key.
            if tag in live.retired or (tag in live.handles and not live.agrees(ev, tag)):
                tag = 0
            if tag <= 0:
                # Keep tagless sinks separate from all numeric tags.
                anon = "__anon_sink__"
                an = _ensure_node(nodes, anon)
                an["is_sink"]          = True
                an["sink_apis"].add(api)
                continue
            # Only fill a missing producer, at the time of the observation.
            # A later use or handle reassignment cannot reparent this tag.
            if op_kind == "sym_enc" or (not op_kind and name in SYMMETRIC_USES):
                symmetric_sinks.add(tag)
            unseen = tag not in nodes
            n = _ensure_node(nodes, tag)
            n["is_sink"] = True
            n["sink_apis"].add(api)
            if unseen and (name in HANDLE_CONSUMER_APIS or op_kind in SINK_KINDS):
                producer = live.inferred_parent(ev)
                if producer and producer != tag and producer in nodes:
                    nodes[producer]["children"].add(tag)
                    n["parents"].add(producer)

    # A missing ancestor alone cannot prove a hardcoded key.
    for node in nodes.values():
        node["is_embedded_root"] = not node["is_src"] and not node["parents"]

    src_tags = {t for t, n in nodes.items() if n["is_src"]}
    embedded = {t for t, n in nodes.items() if n["is_embedded_root"]}
    sinks    = {t for t, n in nodes.items() if n["is_sink"]}

    # Compute source reachability once for all sinks.
    _src_reachable: set[int] = set()
    _stack = list(src_tags)
    while _stack:
        _t = _stack.pop()
        if _t in _src_reachable:
            continue
        _src_reachable.add(_t)
        _stack.extend(nodes[_t]["children"])
    sinks_with_rng    = sum(1 for s in sinks if s in _src_reachable)
    sinks_without_rng = len(sinks) - sinks_with_rng

    # Count all reachable tag pairs even when examples are capped.
    rng_to_keygen_paths: list[dict] = []
    noncrypto_sources = set()
    pair_count = 0
    truncated = False
    # Distribute diagnostic paths across sources.
    if src_tags:
        # Exclude setup, imports and duplication.
        def _is_keygen_node(n: dict) -> bool:
            if any(k in KEYGEN_KINDS for _, k in n["derived_via"]):
                return True
            bb = n["born_by"]
            return bool(bb and api_basename(bb[0]) in KEYGEN_API_KINDS)
        keygen_nodes = {t for t, n in nodes.items() if _is_keygen_node(n)}
        # Distribute the capped diagnostics across reachable sources.
        per_src_reach: list[tuple[int, list[int]]] = []
        for src in sorted(src_tags):
            seen: set[int] = set()
            stack = [src]
            while stack:
                t = stack.pop()
                if t in seen:
                    continue
                seen.add(t)
                for c in nodes[t]["children"]:
                    if c not in seen:
                        stack.append(c)
            reach = sorted(seen & keygen_nodes)
            if reach:
                pair_count += len(reach)
                per_src_reach.append((src, reach))
                origin = nodes[src]["born_by"]
                if origin and origin[0].casefold() in NONCRYPTO_RNG:
                    noncrypto_sources.add(origin[0].casefold())
        cursors = [0] * len(per_src_reach)
        any_progress = True
        while any_progress and len(rng_to_keygen_paths) < MAX_RNG_TO_KEYGEN_PATHS:
            any_progress = False
            for i, (src, reach) in enumerate(per_src_reach):
                if cursors[i] >= len(reach):
                    continue
                kg = reach[cursors[i]]
                cursors[i] += 1
                any_progress = True
                keygen = [(a, k) for a, k in nodes[kg]["derived_via"] if k in KEYGEN_KINDS]
                if not keygen:
                    api = nodes[kg]["born_by"][0]
                    keygen = [(api, KEYGEN_API_KINDS[api_basename(api)])]
                rng_to_keygen_paths.append({
                    "rng_tag": src,
                    "rng_api": nodes[src]["born_by"][0],
                    "keygen_tag": kg,
                    "keygen_apis": sorted({a for a, _ in keygen}),
                    "target_kinds": sorted({k for _, k in keygen}),
                })
                if len(rng_to_keygen_paths) >= MAX_RNG_TO_KEYGEN_PATHS:
                    break
        truncated = any(cursors[i] < len(reach)
                        for i, (_, reach) in enumerate(per_src_reach))

    # Track cycles on the DFS stack and memoize only resolved depths.
    depth_memo: dict[int, int] = {}
    def _depth_iter(start: int) -> int:
        if start in depth_memo:
            return depth_memo[start]
        # Stack entries track the tag, parent iterator and skipped cycle edges.
        stack: list = []
        on_stack: set[int] = set()
        stack.append((start, iter(nodes[start]["parents"]), set()))
        on_stack.add(start)
        while stack:
            tag, parent_iter, skipped = stack[-1]
            next_parent = None
            for p in parent_iter:
                if p in depth_memo:
                    continue
                if p in on_stack:
                    # Skip this backedge without finalising the parent's depth.
                    skipped.add(p)
                    continue
                next_parent = p
                break
            if next_parent is not None:
                on_stack.add(next_parent)
                stack.append((next_parent, iter(nodes[next_parent]["parents"]), set()))
                continue
            # Use only resolved, acyclic parents.
            parents = nodes[tag]["parents"]
            usable = [depth_memo[p] for p in parents
                       if p in depth_memo and p not in skipped]
            if not usable and skipped:
                # Leave unresolved cycles uncached so later paths can establish depth.
                on_stack.discard(tag)
                stack.pop()
                continue
            if not usable:
                depth_memo[tag] = 0          # genuinely parentless root
            else:
                depth_memo[tag] = 1 + max(usable)
            on_stack.discard(tag)
            stack.pop()
        return depth_memo.get(start, 0)

    max_depth = 0
    for t in nodes:
        if t not in depth_memo:
            _depth_iter(t)
        max_depth = max(max_depth, depth_memo.get(t, 0))

    def _node_serialise(n: dict) -> dict:
        return {
            "tag":              n["tag"],
            "born_by":          (None if n["born_by"] is None
                                  else list(n["born_by"])),
            "parents":          sorted(n["parents"]),
            "children":         sorted(n["children"]),
            "is_src":           n["is_src"],
            "is_sink":          n["is_sink"],
            "is_embedded_root": n["is_embedded_root"],
            "sink_apis":        sorted(n["sink_apis"]),
            "derived_via":      sorted(list(n["derived_via"])),
            "first_bytes_hex":  n["first_bytes_hex"],
        }

    return {
        "nodes":           [_node_serialise(n) for n in nodes.values()],
        "edges":           list(edges.values()),
        "stats": {
            "node_count":             len(nodes),
            "edge_count":             len(edges),
            "source_count":           len(src_tags),
            "embedded_root_count":    len(embedded),
            "sink_count":             len(sinks),
            "symmetric_sink_count": len(symmetric_sinks),
            "symmetric_sinks_without_rng_ancestor": len(symmetric_sinks - _src_reachable),
            "sinks_with_rng_ancestor":    sinks_with_rng,
            "sinks_without_rng_ancestor": sinks_without_rng,
            "hardcoded_key_ratio":    (sinks_without_rng / len(sinks)
                                        if sinks else 0.0),
            "max_chain_depth":        max_depth,
            "rng_to_keygen_path_count": len(rng_to_keygen_paths),
            "rng_to_keygen_total": pair_count,
            "rng_to_keygen_truncated":  truncated,
            "noncrypto_keygen_sources": sorted(noncrypto_sources),
        },
        "rng_to_keygen_paths": rng_to_keygen_paths,
        # Tagless sinks use a string sentinel alongside numeric tags.
        "src_tags":            sorted(src_tags, key=str),
        "sinks":               sorted(sinks, key=str),
        "embedded_roots":      sorted(embedded, key=str),
    }
