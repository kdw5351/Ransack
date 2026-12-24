"""Classify decoded instruction windows using the loop catalog and image roles."""
from __future__ import annotations

import json
import ntpath
import os
from collections import Counter

from . import family_shapes, loop_clustering, loop_evidence as ev, round_evidence
from .instructions import instruction_views
from .instructions.disasm import data_immediates
from .quarter_round import committed_quarter
from .verifiers import native, vector_rounds


CRYPTO_CAPABLE_ROLES = {
    "crypto.provider",
    "crypto.primitive",
    "executable.target",
}
CRYPTO_LABEL_PREFIX = "crypto."

_PRIORITY_LABELS = frozenset({
    ev.NI, ev.SBOX, ev.MIX, *family_shapes.ARX, family_shapes.TEA,
    "crypto.des_feistel_round",
    "crypto.bignum_montgomery", "crypto.bignum_modexp",
})

_MAX_MATCHES_OUT = 5
_MAX_SUPPRESSED_OUT = 3

# Use a weak score when a rule omits confidence.
_DEFAULT_PATTERN_CONFIDENCE = 0.5


# Older activity records can lack individual counters.
def _act_pass(act_filter: dict, c: dict) -> bool:
    if not act_filter:
        return True
    a = c["activity"]
    for fld, val in act_filter.items():
        if fld == "mem_r_min" and a.get("mem_r", 0) < val: return False
        if fld == "mem_r_max" and a.get("mem_r", 0) > val: return False
        if fld == "mem_w_min" and a.get("mem_w", 0) < val: return False
        if fld == "mem_w_max" and a.get("mem_w", 0) > val: return False
        if fld == "calls_min" and a.get("calls", 0) < val: return False
        if fld == "calls_max" and a.get("calls", 0) > val: return False
        if fld == "calc_min"  and a.get("calc",  0) < val: return False
        if fld == "calc_max"  and a.get("calc",  0) > val: return False
        if fld == "xor_min"   and a.get("xor",   0) < val: return False
        if fld == "xor_max"   and a.get("xor",   0) > val: return False
    return True


def _seq_match(seq: list, mnems: list) -> bool:
    # Check every start so overlapping contiguous sequences can match.
    n, m = len(mnems), len(seq)
    if m == 0:
        return True
    if m > n:
        return False
    for i in range(n - m + 1):
        if mnems[i:i + m] == seq:
            return True
    return False


def _set_match(req: list, mnem_counts: Counter) -> bool:
    return all(mnem_counts[r] > 0 for r in req)


def _any_match(opts: list, mnem_set: set) -> bool:
    return any(o in mnem_set for o in opts)


def _any_mnem_count(constraints: list, mnem_counts: Counter) -> bool:
    return all(mnem_counts[m] >= n for m, n in constraints)


def _norm(h) -> str:
    """Keep wide hex values intact. Map negative immediates to unsigned 64-bit values."""
    s = str(h).lower().strip()
    neg = s.startswith("-")
    s = s.removeprefix("-").removeprefix("0x")
    if neg:
        try:
            val = int(s, 16)
            s = format(((-val) & 0xFFFFFFFFFFFFFFFF), "x")
        except ValueError:
            return s
    return s.zfill(8)


def _match_pattern(p: dict, c: dict) -> tuple[bool, float]:
    m = p.get("match", {})
    name = p.get("name")
    if name in native.LABELS or "native_proof" in m:
        if (name not in native.LABELS or m.get("native_proof") != native.LABELS[name]
                or name not in c.get("_native", ())):
            return False, 0.0
        return True, float(p.get("confidence", _DEFAULT_PATTERN_CONFIDENCE))
    if (p.get("name") == "crypto.sha1_round" or m.get("sha1_round")) and not c.get("_sha1_round"):
        return False, 0.0
    if p.get("name") == "crypto.sha2_round":
        # The verified round accepts equivalent left and right rotations.
        if not c.get("_sha2_round"):
            return False, 0.0
        return True, float(p.get("confidence", _DEFAULT_PATTERN_CONFIDENCE))
    if not _act_pass(m.get("act", {}), c):
        return False, 0.0
    if "insts_min" in m and c["instructions"] < m["insts_min"]: return False, 0.0
    if "insts_max" in m and c["instructions"] > m["insts_max"]: return False, 0.0
    if "iters_min" in m and (c["iters"] is None or c["iters"] < m["iters_min"]):
        return False, 0.0
    # Capture counts provide only a lower bound.
    if "iters_max" in m and (not c.get("iters_final") or c["iters"] > m["iters_max"]):
        return False, 0.0
    mns          = c["mnemonics"]
    mnem_counts  = c["_mnem_counts"]
    mnem_set     = c["_mnem_set"]
    imm_set      = c["_imm_set"]
    if "aes_shape" in m and c.get("_aes_shape") != m["aes_shape"]:
        return False, 0.0
    if "seq" in m and not _seq_match(m["seq"], mns):
        return False, 0.0
    if "set" in m and not _set_match(m["set"], mnem_counts):
        return False, 0.0
    if "any" in m and not _any_match(m["any"], mnem_set):
        return False, 0.0
    if "any_mnem_count" in m and not _any_mnem_count(m["any_mnem_count"], mnem_counts):
        return False, 0.0
    if "imm_const_required_any" in m:
        needles = {_norm(x) for x in m["imm_const_required_any"]}
        if not (needles & imm_set):
            return False, 0.0
    if "imm_const_forbidden_any" in m:
        needles = {_norm(x) for x in m["imm_const_forbidden_any"]}
        if needles & imm_set:
            return False, 0.0
    # Limit distinct rotation amounts to avoid incidental schedule matches.
    if "rot_schedule" in m:
        spec = m["rot_schedule"]
        want = set(spec.get("amounts") or [])
        seen = c["_rot_set"]
        cap = spec.get("max_distinct")
        if cap is not None and len(seen) > int(cap):
            return False, 0.0
        if len(want & seen) < int(spec.get("min") or len(want)):
            return False, 0.0
    return True, float(p.get("confidence", _DEFAULT_PATTERN_CONFIDENCE))


def load_patterns(path: str) -> list:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)["patterns"]


def load_dll_roles(path: str) -> dict[str, str]:
    if not path or not os.path.isfile(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    return {k.lower(): v if isinstance(v, str) else "library.unknown"
            for k, v in (doc.get("roles") or {}).items() if not k.startswith("_comment")}


def resolve_role(image_path: str, main_exe_base: str,
                 roles: dict[str, str], *, main=None) -> tuple[str, str]:
    """Return (module_basename, role).  Sample's own image gets the
    `executable.target` role which permits crypto.* labels."""
    base = ntpath.basename(image_path if isinstance(image_path, str) else "").lower()
    if main is True or (main is None and main_exe_base and base == main_exe_base):
        return base, "executable.target"
    if not base:
        return "", "library.unknown"
    if base in roles:
        return base, roles[base]
    if main is None and not main_exe_base and base.endswith(".exe"):
        return base, "executable.target"
    return base, "library.unknown"


def structural_role(role):
    """Only the collector knows whether system images were opted in."""
    return role != "instrumentation"


def _structural_match(name, ops, bitness, shape):
    """Outside target/provider images require independent instruction evidence.

    Generic frequency matches, context-free key setup and incomplete AES
    software pairs cannot turn an unrelated library into a cipher finding.
    """
    if name in native.LABELS:
        return name in native.proofs(ops, bitness)
    if name in ("crypto.sha1_round", "crypto.sha2_round"):
        return True  # _match_pattern already required the structural verifier
    if name == ev.TABLE:
        return shape in ("word_table_round", "word_table_structure")
    if name == ev.NI:
        return shape == "aes_instruction"
    if round_evidence.verified_round(name, ops):
        return True
    if name == "crypto.tea_round" and bitness == 32 and round_evidence.infer_tea_structure(ops):
        return True
    return False


def _round_match(pattern, context, ops, *, block, bitness):
    """Require a connected computation before accepting alternative encodings."""
    name = pattern["name"]
    if not ops or hasattr(ops, "paths"):
        return False, 0.0
    if name in family_shapes.ARX:
        # Apply the catalog to a proven quarter's turns, excluding unrelated turns.
        # Only the count heuristic is superseded by the actual four state updates.
        amounts = family_shapes.ARX[name][1]
        if not set(amounts) <= context["_rot_set"]:
            return False, 0.0
        match = pattern.get("match", {})
        act = dict(match.get("act", {}))
        act.pop("xor_min", None)
        single = dict(pattern, match=dict(match, act=act))
        relevant = set(amounts) | {32 - n for n in amounts}
        ok, confidence = _match_pattern(single, dict(context, _rot_set=relevant))
        if ok and (family_shapes.complete(name, ops, register_outputs=not block)
                   or (block and bitness == 32 and name == "crypto.chacha_quarter"
                       and committed_quarter(ops))):
            return True, confidence
        return False, 0.0
    if name == "crypto.tea_round":
        offsets = {_norm(x) for x in round_evidence.arithmetic_offsets(ops)}
        if not offsets:
            return False, 0.0
        candidate = dict(context, _imm_set=context["_imm_set"] | offsets)
        ok, confidence = _match_pattern(pattern, candidate)
        if ok and round_evidence.verified_round(name, ops, require_updated_sum=True):
            return True, confidence
        return False, 0.0

    return False, 0.0


def _match_window(d, patterns, role, *, loop=None, joined=False):
    """Prepare alternative paths before applying the same catalog to each view."""
    observed = structural_role(role) and (loop is None or ev.observed(loop))
    views = list(instruction_views.normalized(d, loop)) if observed else []
    c, matches, suppressed, shape, hardware = _match_one(
        d, patterns, role, loop=loop, strict=joined)
    counts = c["_mnem_counts"]
    if (observed and counts["xor"] >= 2
            and (views or counts["ror"] + counts["rol"] >= 4
                 or (counts["shr"] >= 2 and counts["shl"] + counts["sal"] >= 2))):
        active = {p.get("name") for p in patterns}
        enabled = active & (set(family_shapes.ARX) | {family_shapes.TEA, family_shapes.SHA2})
        raw = ev._cycle(loop) if loop is not None else d.get("instructions") or ()
        hints = {}
        for path in (raw, *(v["instructions"] for v in views)):
            if not enabled - hints.keys():
                break
            for hint in family_shapes.candidates(path, enabled - hints.keys()):
                hints[hint["rule"]] = hint
        if hints:
            c.setdefault("_family_candidates", []).extend(hints.values())
    if not views:
        return c, matches, suppressed, shape, hardware

    # Keep raw counts, constant scans and physical call attribution unchanged.
    indexed = {entry["name"]: entry for entry in matches}
    used = {}
    for view in views:
        _, hits, _, local_shape, _ = _match_one(
            view, patterns, role, loop=loop, strict=True, region=view["instructions"])
        for hit in hits:
            name = hit["name"]
            if name in used or not name.startswith(CRYPTO_LABEL_PREFIX):
                continue
            prior = indexed.get(name)
            if prior:
                raw = ev._cycle(loop) if loop is not None else d["instructions"]
                if _structural_match(name, raw, d.get("bitness"), shape):
                    continue
            # Do not reclassify a physical AES-NI runtime hash or replace a direct site.
            if name == ev.NI and (hardware or {}).get("cycle_is_hash"):
                continue
            if name in ev.AES:
                if shape in ("aes_instruction", "word_table_round", "word_table_structure") and shape != local_shape:
                    continue
                shape = local_shape
            hit["word_region"] = dict(rule=name, pcs=list(view["range"]), basis=view["basis"])
            if prior:
                prior.update(hit)
            else:
                matches.append(hit)
            used[name] = view
    if used:
        c["_verified_views"] = used
        suppressed = [m for m in suppressed if m["name"] not in used]
    return c, matches, suppressed, shape, hardware


def _match_one(d, patterns, role, *, loop=None, strict=False, region=None):
    """A derived region must independently verify its arithmetic."""
    block = loop is None
    iters = None
    if not block:
        iters = loop.get("final_iterations")
        if iters is None:
            iters = loop.get("iteration_at_capture") or 0
    mnems_list = d.get("mnemonics") or []
    imms_list  = data_immediates(d)
    rot_list   = d.get("rot_amounts") or []
    # A zero decoded count must override the metadata count.
    if "instruction_count_disasm" in d:
        _inst_count = d["instruction_count_disasm"] or 0
    else:
        _inst_count = d.get("instruction_count_meta", 0) or 0
    c = {
        "iters":        None if block else int(iters or 0),
        "iters_final":  not block and loop.get("final_iterations") is not None,
        "instructions": _inst_count,
        "mnemonics":    mnems_list,
        "apis_called":  d.get("apis_called") or [],
        "imm_consts":   imms_list,
        "rot_amounts":  rot_list,
        "activity":     d.get("activity") or {"mem_r": 0, "mem_w": 0,
                                                "calls": 0, "calc": 0,
                                                "xor": 0},
        # Share opcode counts and sets across all rules.
        "_mnem_counts": Counter(mnems_list),
        "_mnem_set":    set(mnems_list),
        "_imm_set":     {_norm(i) for i in imms_list},
        "_rot_set":     set(rot_list),
    }
    crypto_allowed = role in CRYPTO_CAPABLE_ROLES

    # Skip control-flow reconstruction for loops below the shape thresholds.
    counts = c["_mnem_counts"]
    aes = counts["xor"] >= 4 or c["_mnem_set"] & (ev._ROUND | ev._KEYGEN)
    turns = counts["ror"] + counts["rol"]
    sha1 = (counts["add"] + counts["sub"] + counts["lea"] >= 4 and
            turns + min(counts["shr"], counts["shl"] + counts["sal"]) >= 3)
    sha2 = (turns >= 6 and counts["xor"] >= 2 and counts["and"]
            and (counts["add"] or counts["lea"]))
    observed = structural_role(role) and (block or c["iters"] > 0)
    ops = region or ()
    if not ops and observed and (aes or sha1 or sha2):
        ops = d["instructions"] if block else ev._cycle(loop)
    shape = ev._shape(ops) if aes and ops else None
    hardware = None
    if (region is None and observed and (block or ev.valid_snapshot(loop))
            and c["_mnem_set"] & (ev._ROUND | ev._KEYGEN)
            and any(p.get("name") == ev.NI for p in patterns)):
        hardware = vector_rounds.inspect(d.get("instructions") or (), ops)
        if hardware["cycle_is_hash"]:
            # Keep runtime hash mixing out of cipher evidence.
            shape = None
    c["_sha1_round"] = bool(sha1 and ops and ev.sha1_round(ops))
    c["_sha2_round"] = bool(sha2 and ops and ev.sha2_round(ops))
    c["_aes_shape"] = "word_table_round" if shape == "word_table_structure" else shape

    # Native proofs use the captured instructions only. Derived views can
    # replace real register clobbers with scalar pseudo-operations.
    if (observed and region is None and native.eligible(counts)
            and d.get("disasm_ok") is not False and not d.get("snapshot_issue")
            and (block or ev.observed(loop))):
        if not ops:
            ops = d.get("instructions") if block else ev._cycle(loop)
        partial = {}
        c["_native"] = native.proofs(ops, d.get("bitness"), hints=partial)
        if partial:
            for pattern in patterns:
                rule = pattern.get("name")
                if (rule in partial and pattern.get("match", {}).get("native_proof")
                        == native.LABELS[rule]):
                    c.setdefault("_family_candidates", []).append(dict(
                        rule=rule, family=native.LABELS[rule], status="candidate",
                        evidence=partial[rule]))

    matches, suppressed = [], []
    for p in patterns:
        # Skip unnamed patterns and supply a default category.
        pname = p.get("name")
        if not isinstance(pname, str) or not pname:
            continue
        pcat = p.get("category") or "uncategorized"
        ok, conf = _match_pattern(p, c)
        structural = ok and pname in native.LABELS
        if not ok and counts["xor"] >= 4 and ops:
            ok, conf = _round_match(p, c, ops, block=block, bitness=d.get("bitness"))
            structural = ok
        if not ok:
            continue
        entry = {"name": pname, "category": pcat,
                 "confidence": conf}
        if pname.startswith(CRYPTO_LABEL_PREFIX) and (strict or not crypto_allowed):
            if observed and not ops:
                ops = d["instructions"] if block else ev._cycle(loop)
            if not structural and not (ops and _structural_match(
                    pname, ops, d.get("bitness"), shape)):
                suppressed.append(entry)
                continue
        matches.append(entry)
    return c, matches, suppressed, shape, hardware


def _classify_one(loop, patterns, main_exe_base, roles):
    """Return the best standalone label and any provisional AES site."""
    image_module, role = resolve_role(loop.get("image_path") or "", main_exe_base, roles)
    c, matches, suppressed, shape, hardware = _match_window(
        loop.get("_disasm") or {}, patterns, role, loop=loop)
    matches.sort(key=lambda m: (m["name"] not in _PRIORITY_LABELS,
                                -float(m["confidence"] or 0), m["name"]))

    # An incidental count match cannot hide a verified computation.
    if any(m["name"].startswith(CRYPTO_LABEL_PREFIX) for m in matches):
        raw = ev._cycle(loop)
        bits = (loop.get("_disasm") or {}).get("bitness")
        verified = [m for m in matches if m["name"].startswith(CRYPTO_LABEL_PREFIX) and
                    (m["name"] in native.LABELS or m.get("word_region") or
                     (raw and _structural_match(m["name"], raw, bits, shape)))]
        matches.sort(key=lambda m: m not in verified)
    else:
        verified = []

    # Generic software patterns require a complementary site.
    provisional = None
    if (matches and matches[0]["name"] in (ev.SBOX, ev.MIX)
            and shape in ("byte_substitution", "field_reduction")):
        raw = {"label": matches[0]["name"], "image_module": image_module}
        region = ev._interval(loop, raw)
        if region:
            # The catalog match and the observed arithmetic are independent.
            provisional = (region, loop_clustering.fingerprint(loop, raw), shape, raw["label"])

    direct = {"aes_instruction": ev.NI, "word_table_round": ev.TABLE,
              "word_table_structure": ev.TABLE}.get(shape)
    winner = next((m for m in matches if m["name"] == direct), None)
    matches = [m for m in matches if m["name"] not in ev.AES]
    if winner:
        matches.insert(0, winner)
    else:
        # A verified hash round outranks incidental generic operations.
        matches.sort(key=lambda item: item["name"] not in ("crypto.sha1_round", "crypto.sha2_round"))
    if matches:
        top = matches[0]
        out = {
            "label":     top["name"],
            "category":  top["category"],
            "confidence": round(float(top["confidence"]), 2),
        }
    else:
        out = {"label": "unknown.utility", "category": "fallback",
               "confidence": 0.0}

    if matches and "word_region" in matches[0]:
        out["word_region"] = matches[0]["word_region"]
    # The display label and its truncated match list never limit the inventory.
    if verified:
        out["verified_rules"] = [
            dict(label=m["name"], **({"word_region": m["word_region"]} if m.get("word_region") else {}))
            for m in verified
        ]
    if c.get("_family_candidates"):
        out["family_candidates"] = c["_family_candidates"]
    out.update({
        "iters":        c["iters"],
        "instructions": c["instructions"],
        "header":       loop.get("header"),
        "image_module": image_module,
        "image_role":   role,
        "activity":     c["activity"],
        "matches":      matches[:_MAX_MATCHES_OUT],
        "suppressed_crypto": suppressed[:_MAX_SUPPRESSED_OUT],
    })
    # Limit wider snapshot evidence to target and provider images.
    if (role in CRYPTO_CAPABLE_ROLES and hardware
            and (hardware["runtime_hash"] or hardware["blocks"] or hardware["key_expansion"])):
        out["aes_ni"] = hardware
    return out, provisional


def classify_loop(loop: dict, patterns: list, main_exe_base: str,
                  roles: dict[str, str]) -> dict:
    """One loop can establish a direct shape, but cannot form a pair."""
    row, _ = _classify_one(loop, patterns, main_exe_base, roles)
    return row


def classify_all(bundle: dict, patterns_path: str,
                   roles_path: str | None = None) -> dict[int, dict]:
    patterns = load_patterns(patterns_path)
    roles    = load_dll_roles(roles_path) if roles_path else {}
    main_exe_base = ""
    if bundle.get("main_exe"):
        main_exe_base = ntpath.basename(bundle["main_exe"]).lower()
    out: dict[int, dict] = {}
    pair_enabled = {ev.SBOX, ev.MIX}.issubset(
        p["name"] for p in patterns if isinstance(p.get("name"), str))
    sites = {}
    for lid in sorted(bundle["loops"]):
        out[lid], proposal = _classify_one(bundle["loops"][lid], patterns, main_exe_base, roles)
        if proposal and pair_enabled and bundle["loops"][lid].get("thread_id") is not None:
            sites[lid] = proposal

    paired = ev.paired_ids((region, group, lid, shape)
                           for lid, (region, group, shape, _) in sites.items())
    for lid in paired:
        _, _, shape, rule = sites[lid]
        out[lid].setdefault("family_candidates", []).append(family_shapes.hint(
            "AES", rule, "Separate substitution and mixing patterns without a proven state link",
            shape=shape))
    from . import variant_analysis
    variant_analysis.attach(bundle["loops"], out, patterns)
    return out
