"""Keep length-based key hypotheses separate from cipher identities.

Only a uniquely tagged producer with observed encryption or decryption is
eligible for these hints. The rules describe a partial list of possibilities.
Rule order and a singleton candidate set are never evidence of identity.
"""
from __future__ import annotations

from collections import Counter

from ..common.catalogs import Catalogs
from ..findings.algorithm_findings import (
    UNRESOLVED_USE,
    _bindings,
    _key_decision,
    _kind,
    _nonkey_observation,
    _normalize,
    _number,
    _used_producer,
    length_candidates,
)
from . import operation_evidence


def _matches(cond: dict, key_len_bytes: int, context: str, key_hex: str = "") -> bool:
    ctx_l = (context or "").lower()
    if "key_len_bytes" in cond and cond["key_len_bytes"] != key_len_bytes:
        return False
    if "key_len_bytes_in" in cond and key_len_bytes not in cond["key_len_bytes_in"]:
        return False
    if "context" in cond and cond["context"] not in ctx_l:
        return False
    if "context_in" in cond and not any(c in ctx_l for c in cond["context_in"]):
        return False
    if "context_not_in" in cond and any(c in ctx_l for c in cond["context_not_in"]):
        return False
    if "byte_match_any" in cond:
        # A required byte pattern cannot be inferred from key length.
        kh = (key_hex or "").lower()
        if not kh or not any(str(p).lower() in kh for p in cond["byte_match_any"]):
            return False
    return True


def candidates(catalogs: Catalogs, size: int, context: str, key_hex: str = "") -> list[str]:
    """Return family hints, restricted to cipher names in the local catalogue."""
    if size <= 0 or _nonkey_observation({"api": context}):
        return []
    families = length_candidates(size)
    for rule in catalogs.sym_key_inference or ():
        cond = rule.get("if") or {}
        if not _matches(cond, size, context, key_hex):
            continue
        infer = rule.get("infer") or {}
        # Structured family lists are hypotheses, never a winner or a key binding.
        hints = infer.get("families")
        if not isinstance(hints, list):
            hints = [infer.get("algorithm")]
        for hint in hints:
            name = _normalize(hint)
            if _kind(name) == "cipher":
                families.add(name)
    return sorted(families)


def annotate_sym_keys(catalogs: Catalogs, sym_keys: list[dict], *, bundle=None, signatures=None) -> dict:
    """Annotate candidates without assigning a key to other sites in the PID.

    Signatures remain independent inventory items. Even an import with a
    compatible length in this process cannot identify a different producer.
    """
    bindings = _bindings(bundle) if bundle and sym_keys else {}
    by_hint = Counter()
    verified = Counter()
    explicit = ambiguous = 0
    unresolved, eligible = [], {}
    for key in sym_keys:
        key.pop("algorithm_candidates", None)
        if _nonkey_observation(key):
            continue
        event = _used_producer(key, bindings)
        name, reason = _key_decision(key, event)
        if name:
            explicit += 1
            continue
        if not event:
            continue
        unresolved.append((key, event))
        if (reason == UNRESOLVED_USE and event["api"] == operation_evidence.GEN
                and operation_evidence.ENC in event["uses"]
                and key.get("hex") and key.get("snapshot_provenance")):
            eligible[event["producer_tag"]] = key
    # Derive verification from the current process, then reuse it in reports.
    checks = operation_evidence.verify(bundle, eligible)
    if bundle is not None:
        bundle["_operation_checks"] = checks
    for key, event in unresolved:
        check = checks.get(event["producer_tag"])
        if check:
            verified[check["family"]] += 1
            continue
        context = " ".join(filter(None, (key.get("api"), key.get("source"), key.get("kind"))))
        hints = candidates(catalogs, _number(key.get("len")), context, key.get("hex") or "")
        if hints:
            key["algorithm_candidates"] = hints
            ambiguous += 1
            by_hint.update(hints)
    return dict(total_keys=len(sym_keys), with_algorithm_in=explicit,
                verified_operations=sum(verified.values()), by_verified_family=dict(verified),
                inferred=0, by_inferred_algo={}, candidate_only=ambiguous,
                by_candidate_family=dict(by_hint),
                rules_loaded=len(catalogs.sym_key_inference or ()))
