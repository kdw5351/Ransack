"""Verify individual blocks and proven static fall-through paths.

Counts belong to entry points. They establish no dynamic ordering or thread identity.
"""
from pathlib import Path

from ..common import catalogs as catalog_loader
from ..cross_axis import corroboration as cross_axis
from ..findings import algorithm_findings as findings
from . import (
    block_paths,
    cipher_constants,
    family_shapes,
    loop_classifier,
    loop_evidence,
    round_evidence,
    variant_analysis,
)
from .instructions import disasm, instruction_views
from .verifiers import native


def _decode(base, span, code, engine, *, bitness=32):
    if span.instructions > disasm.MAX_BLOCK_INSTRUCTIONS:
        return None
    start = base + span.rva
    window = dict(header_int=start, instruction_count=span.instructions,
                  _snapshot_bytes=code[span.offset:span.offset + span.size])
    d = disasm.disasm_loop(window, bitness, bitness_source="block-image", engine=engine)
    ops = d["instructions"]
    if (not d["disasm_ok"] or len(ops) != span.instructions
            or d.get("decoded_end") != start + span.size
            or any(disasm.BLOCK_END.match(op) for _, op, _ in ops[:-1])):
        return None
    return d


def _one_local_round(rule, ops, parts):
    """Reject a single in-block round borrowing unrelated neighbor counts."""
    if rule not in round_evidence._CHECKS:
        return False
    if rule in family_shapes.ARX or rule == family_shapes.TEA:
        # Validate the complete path before suppressing a single local fragment.
        if family_shapes.complete(rule, ops):
            return False
    hits = 0
    start = 0
    for span in parts:
        end = span.image_base + span.rva + span.size
        stop = start
        while stop < len(ops) and ops[stop][0] < end:
            stop += 1
        if round_evidence.verified_round(rule, ops[start:stop]):
            hits += 1
        start = stop
    return hits == 1


def scan(base, spans, code, patterns_path=None, catalogs=None, *, bitness=32, image_roles=None,
         complete_image=False):
    assets = Path(__file__).resolve().parents[3] / "assets"
    path = Path(patterns_path) if patterns_path else assets / "loop_patterns.json"
    patterns = [p for p in loop_classifier.load_patterns(path)
                if isinstance(p.get("name"), str)
                and p["name"].startswith(loop_classifier.CRYPTO_LABEL_PREFIX)]
    if catalogs is None:
        catalogs = catalog_loader.load_catalogs(str(path.parent))
    needles = cipher_constants.build_needle_index(catalogs)
    engine = disasm._md_for(bitness)
    spans = tuple(spans)
    scanned = 0
    raw, sites, candidates = [], {}, {}
    variants = {}
    enabled = {p["name"] for p in patterns}
    standalone, hints = set(), set()

    def marker(span, family):
        return getattr(span, "image_id", None), span.rva, span.size, family

    def note_candidate(span, parts, item):
        family = item["family"]
        if parts and any(marker(b, family) in standalone or marker(b, family) in hints
                         for b in parts):
            return
        if not parts:
            hints.add(marker(span, family))
        key = item.get("image_id"), family, item["rule"], item["rva"]
        if key not in candidates or item["size"] < candidates[key]["size"]:
            candidates[key] = item

    def decode(span):
        image_id = getattr(span, "image_id", None)
        default = "executable.target" if getattr(span, "main", True) else "library.unknown"
        role = (image_roles or {}).get(image_id, default)
        decoded = _decode(getattr(span, "image_base", base), span, code, engine, bitness=bitness)
        return decoded, role

    def evaluate(span, decoded, role, parts=()):
        context, matches, _, shape, hardware = loop_classifier._match_window(
            decoded, patterns, role, joined=bool(parts))
        proposals = context.get("_family_candidates", ())
        proofs = (variant_analysis.block_sites(decoded, bitness, enabled, image=complete_image)
                  if loop_classifier.structural_role(role) else ())
        if not matches and not proposals and not proofs:
            return
        image_id = getattr(span, "image_id", None)
        identity = ({} if image_id is None else
                    dict(image_id=image_id, image_base=span.image_base, main=span.main, image_role=role))
        size = span.size
        if parts:
            size = sum(b.size for b in parts)
            identity["fallthrough_rvas"] = [b.rva for b in parts]
        for variant in proofs:
            # A larger fall-through can establish a missing write, but never
            # credit the same round a second time for its neighboring bytes.
            form = (variant["family"], variant["form"])
            key = marker(span, form)
            prior = [marker(b, form) for b in parts if marker(b, form) in variants]
            if not prior or (variant["status"] == "inferred" and
                             all(variants[k]["status"] == "candidate" for k in prior)):
                for k in prior:
                    del variants[k]
                site = dict(variant, rva=span.rva, size=size, entries=span.entries, **identity)
                site.update(image_role=role, bitness=bitness, structural_only=True)
                for field, target in (("update_pc", "update_rva"), ("first_lookup", "first_lookup_rva"),
                                      ("last_xor", "last_xor_rva")):
                    if field in site:
                        site[target] = site.pop(field) - getattr(span, "image_base", base)
                site["block_rvas"] = [s.rva for s in parts] or [span.rva]
                if parts:
                    site["evidence"] += " (static fall-through, execution order unobserved)"
                variants[key] = site
        for proposal in proposals:
            entry = dict(proposal, status="candidate", rva=span.rva, size=size,
                         entries=span.entries, **identity)
            note_candidate(span, parts, entry)
        if not matches:
            return
        # Constant conflicts and instruction addresses always use physical bytes.
        constants = cipher_constants.scan_proc(
            {span.rva: decoded}, catalogs, needles=needles)["by_loop"]
        for match in matches:
            rule = match["name"]
            view = context.get("_verified_views", {}).get(rule, decoded)
            ops, basis = view["instructions"], view.get("basis")
            if parts and (any(marker(b, findings.LABELS.get(rule)) in standalone for b in parts)
                          or _one_local_round(rule, ops, parts)):
                continue
            entry = dict(rule=rule, rva=span.rva, size=size, entries=span.entries, **identity)
            if "word_region" in match:
                entry["word_region"] = match["word_region"]
            raw.append(entry)
            conflict = cross_axis.apply_loop_constants({span.rva: dict(label=rule)}, constants)
            if conflict:
                entry["conflict"] = conflict[0]["s3_other"]
                continue
            if rule in findings.HASH_RULES:
                verified = findings.verified_hash(ops, rule, basis=basis)
            else:
                verified = findings.verified_rule(rule, ops, bitness, shape, hardware or {},
                                                  block=True, basis=basis)
            for family, status, reason in verified:
                if status == "candidate":
                    note_candidate(span, parts, dict(family=family, status=status,
                                                     evidence=reason, **entry))
                    continue
                if not parts:
                    standalone.add(marker(span, family))
                elif rule in family_shapes.ARX and not any(h["rule"] == rule for h in proposals):
                    # A partial block may start mid-quarter. Retire its shifted
                    # window once the complete, linked path resolves the phase.
                    standard = family_shapes.ARX[rule][1]
                    shifts = {standard[i:] + standard[:i] for i in range(1, len(standard))}
                    for b in parts:
                        partial = (image_id, family, rule, b.rva)
                        hint = candidates.get(partial)
                        if (hint and hint["size"] == b.size and
                                (tuple(hint.get("rotation_amounts", ())) in shifts or
                                 "variant" not in hint)):
                            del candidates[partial]
                key = (image_id, family, rule, span.rva + size, reason)
                if key in sites and size >= sites[key]["size"]:
                    continue
                if parts:
                    status = "inferred"
                    reason += " (static fall-through, execution order unobserved)"
                site = dict(family=family, status=status, evidence=reason, **entry)
                if rule in native.LABELS or (rule == findings.TABLE and shape == "word_table_structure"):
                    site["structural_only"] = True
                if rule == findings.NI and family == "AES":
                    site["directions"] = loop_evidence.aes_directions(ops)
                if rule == "crypto.chacha_quarter" and not parts and bitness == 32:
                    proof = loop_classifier.committed_quarter(ops)
                    if proof and proof.get("index_aliasing") == "unresolved":
                        site.update(structural_only=True, index_slots=proof["index_slots"])
                sites[key] = site

    def singles():
        nonlocal scanned
        for span in spans:
            decoded, role = decode(span)
            if decoded is not None:
                scanned += 1
                evaluate(span, decoded, role)
            yield span, decoded, role

    # Stream the decoded blocks. Revisit only those in an eligible path.
    for chain in block_paths.paths(singles()):
        chain_spans = [spans[i] for i in chain]
        for selected in block_paths.linked_ranges(chain_spans, code, engine):
            parts = chain_spans[selected]
            decoded, roles = zip(*(decode(span) for span in parts))
            if all(decoded):
                evaluate(parts[0], instruction_views.fallthrough(decoded), roles[0], parts)

    # Deduplicate common starts without adding entry counts.
    unique = {}
    for site in sites.values():
        key = (site.get("image_id"), site["family"], site["rule"], site["rva"], site["evidence"])
        if key not in unique or site["size"] < unique[key]["size"]:
            unique[key] = site
    return dict(rules=[p["name"] for p in patterns], scanned=scanned,
                rule_matches=raw, rule_sites=list(unique.values()),
                variant_sites=list(variants.values()),
                family_candidates=list(candidates.values()))
