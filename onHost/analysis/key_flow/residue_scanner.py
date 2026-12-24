"""Scan key-birth memory snapshots for captured key bytes.

Paper §III specifies the {NONE, LOW, MID, HIGH} tier scheme with three axes
(absolute-count, unique-tag, ratio).  Tier cutoffs are not published by the
paper; _classify() uses the minimum spec-grounded rules (see its docstring).

Inputs (from `loaders.load_bundle`):
  bundle["keybirth_snapshots"]   parsed key_residue_snapshots.jsonl rows
  bundle["crypto_events"]        for the captured-key inventory
  trace_dir                       to read each `snapshot_file` from disk
"""

# Keep the original residue class so each case can reject unrelated promotions.
from __future__ import annotations

import os
from collections import Counter


def _captured_keys(crypto_events: list[dict]) -> list[dict]:
    """Pull every distinct key-shaped bytes blob from in_buf_hex /
    out_buf_hex on rand / keygen / kdf / key_import / key_export events.

    NOTE (data-availability): the shipped PinTool emits in_buf/out_buf as
    POINTER addresses, not *_hex content, so under the current feed this
    literal scan returns [] and scan() reports residue_class=NONE. The
    ACTIVE residue path is apply_byte_sig_promotion() below (byte-signature
    scanners over the crypto_<N>.bin key-birth dumps). This literal scan is
    kept as the corroborating axis for any future feed that does carry
    key-byte content; it is not currently load-bearing.
    """
    out: list[dict] = []
    seen: set[str] = set()
    from .handle_lifetime import has_effect

    for ev in crypto_events:
        if not has_effect(ev):
            continue
        kind = ev.get("kind")
        if kind not in ("rand", "keygen", "kdf", "key_import", "key_export"):
            continue
        for field in ("in_buf_hex", "out_buf_hex"):
            hexstr = ev.get(field)
            if not hexstr or len(hexstr) < 16:
                continue
            if hexstr in seen:
                continue
            seen.add(hexstr)
            try:
                raw = bytes.fromhex(hexstr)
            except ValueError:
                continue
            # Require at least eight bytes to limit accidental matches.
            if len(raw) < 8:
                continue
            out.append({
                "hex":      hexstr,
                "bytes":    raw,
                "api":      ev.get("api"),
                "kind":     kind,
                "source":   field,
                "call_id":  ev.get("call_id"),
                "loop_id":  ev.get("loop_id"),
                "tag":      ev.get("call_id"),  # call_id acts as the tag
            })
    return out


def _read_snapshot_bytes(trace_dir: str, rel_path: str) -> bytes:
    # Resolve snapshot paths within this trace.
    if not rel_path or os.path.isabs(rel_path):
        return b""
    abs_base = os.path.realpath(trace_dir)
    abs_p = os.path.realpath(os.path.join(trace_dir, rel_path))
    # Compare complete path components.
    if not (abs_p == abs_base or abs_p.startswith(abs_base + os.sep)):
        return b""
    if not os.path.isfile(abs_p):
        return b""
    with open(abs_p, "rb") as f:
        return f.read()


def _classify(matches: int, unique_tags: int, total_tags: int) -> str:
    """Spec-grounded tier assignment (paper §III axes, no unpublished cutoffs).

    Rules derived directly from §4.3's three axes:
      * Any match at all          → at least LOW.
      * unique_tags >= 2          → at least MID  (two independent call-sites
                                    is the minimum non-trivial corroboration
                                    on the distinct-evidence axis).
      * unique_tags == total_tags and total_tags >= 2
                                  → HIGH (every tagged call-site confirmed;
                                    ratio == 1.0 is the strongest ratio signal).
    """
    if matches <= 0:
        return "NONE"
    if total_tags >= 2 and unique_tags == total_tags:
        return "HIGH"
    if unique_tags >= 2:
        return "MID"
    return "LOW"


def scan(bundle: dict) -> dict:
    """Run the residue scan. Returns:

        {
          "residue_class":         "HIGH" | "MID" | "LOW" | "NONE",
          "total_matches":         N,
          "unique_tags_with_hit":  N,
          "total_captured_keys":   N,
          "snapshots_scanned":     N,
          "matches_per_snapshot":  {file: count},
          "matches_per_tag":       {call_id: count},
          "first_hit_per_tag":     {call_id: {file, offset}},
        }

    Returns class NONE when scanner cannot run (no keys or no snapshots).
    """
    snaps = bundle.get("keybirth_snapshots") or []
    crypto = bundle.get("crypto_events") or []
    trace_dir = bundle["trace_dir"]

    keys = _captured_keys(crypto)
    if not keys or not snaps:
        return {
            "residue_class":        "NONE",
            "total_matches":         0,
            "unique_tags_with_hit":  0,
            "total_captured_keys":   len(keys),
            "snapshots_scanned":     0,
            "matches_per_snapshot":  {},
            "matches_per_tag":       {},
            "first_hit_per_tag":     {},
            "note":                  "no captured keys or no snapshots",
        }

    matches_per_snapshot: Counter = Counter()
    matches_per_tag:      Counter = Counter()
    first_hit_per_tag:    dict[int, dict] = {}
    snapshots_scanned = 0

    for snap_meta in snaps:
        rel = snap_meta.get("snapshot_file")
        if not rel:
            continue
        data = _read_snapshot_bytes(trace_dir, rel)
        if not data:
            continue
        snapshots_scanned += 1
        for k in keys:
            needle = k["bytes"]
            # Include overlapping matches.
            offset = data.find(needle)
            if offset < 0:
                continue
            count = 1
            while True:
                nxt = data.find(needle, offset + 1)
                if nxt < 0:
                    break
                count += 1
                offset = nxt
            matches_per_snapshot[rel] += count
            matches_per_tag[k["tag"]] += count
            first_hit_per_tag.setdefault(k["tag"], {
                "file":   rel,
                "offset": data.find(needle),
                "api":    k["api"],
                "kind":   k["kind"],
            })

    total_matches = sum(matches_per_tag.values())
    unique_tags = len(matches_per_tag)
    total_tags = len({k["tag"] for k in keys if k["tag"] is not None})
    cls = _classify(total_matches, unique_tags, total_tags)

    return {
        "residue_class":        cls,
        "total_matches":        total_matches,
        "unique_tags_with_hit": unique_tags,
        "total_captured_keys":  len(keys),
        "total_tags":           total_tags,
        "snapshots_scanned":    snapshots_scanned,
        "matches_per_snapshot": dict(matches_per_snapshot.most_common()),
        "matches_per_tag":      dict(matches_per_tag),
        "first_hit_per_tag":    first_hit_per_tag,
    }


# Byte signatures can supply evidence when events contain only pointers.
_CLASS_ORDER = {"NONE": 0, "LOW": 1, "MID": 2, "HIGH": 3}
_CLASS_BY_ORDER = ["NONE", "LOW", "MID", "HIGH"]


def signature_counts(sigs: dict) -> dict[str, int]:
    """Count only evidence that can support residue and recovery predicates."""
    counts = {name: int(sigs.get(name + "_count") or 0)
              for name in ("aeskeyfind", "wanakiwi_prime", "plaintext_key_blob")}
    for name in ("bcrypt_rsa_blob", "cryptoapi_rsa_blob"):
        counts[name] = sum(1 for hit in sigs.get(name + "_hits") or ()
                           if hit.get("is_private") and hit.get("validated"))
    counts["avaddon_session"] = sum(1 for h in sigs.get("avaddon_session_hits") or ()
                                    if h.get("key_offset") is not None)
    counts["chacha_state"] = sum(1 for h in sigs.get("chacha_state_hits") or ()
                                 if h.get("validated"))
    return counts


def apply_byte_sig_promotion(residue: dict, byte_sigs: dict) -> dict:
    """Retain each independent promotion reason for case-specific review."""
    if not residue or not byte_sigs:
        return residue
    current = (residue.get("residue_class") or "NONE").upper()
    cur_rank = _CLASS_ORDER.get(current, 0)
    reasons = [f"{name}:{n}" for name, n in signature_counts(byte_sigs).items() if n]
    new_rank = _CLASS_ORDER["HIGH"] if reasons else cur_rank
    if new_rank > cur_rank:
        residue = dict(residue)
        residue["residue_class"] = _CLASS_BY_ORDER[new_rank]
        residue["byte_sig_promotion"] = {
            "from":    current,
            "to":      _CLASS_BY_ORDER[new_rank],
            "reasons": reasons,
        }
    return residue
