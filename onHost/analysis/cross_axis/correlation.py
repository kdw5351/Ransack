"""Same-process observations. Retain the broader rule-based screen for comparison."""
from __future__ import annotations

from itertools import islice

from ..findings.stage_profile import _ENCRYPT as ENCRYPT_APIS
from ..key_flow.crypto_summary import _basename
from ..key_flow.handle_lifetime import has_effect

TOP_K = 3
LOOP_RULES = frozenset({
    "crypto.aes_ni", "crypto.aes_software_sbox", "crypto.aes_mixcolumns",
    "crypto.aes_ttable", "crypto.chacha_quarter", "crypto.salsa20_quarter",
    "crypto.des_feistel_round", "crypto.tea_round", "crypto.xor_stream",
    "crypto.xor_rotate", "crypto.xor_chain_double", "crypto.xor_pointer_walk_double",
})


def is_encrypt_event(event):
    if event.get("ev") != "sink":
        return False
    api = _basename(event.get("api") or "")
    if api not in ENCRYPT_APIS:
        return False
    return has_effect(event)


def loop_candidate(loop):
    """Retain the original ranking across all categories, including non-crypto."""
    for rank, match in enumerate(islice(loop.get("matches") or (), TOP_K), 1):
        name = match.get("name")
        if name in LOOP_RULES:
            return rank, name
    return None


def report_ciphers(inventory, *, include_material=False):
    """Family evidence for the file screen, excluding neighboring code alone."""
    return tuple(item["algorithm"] for item in inventory["cryptographic_findings"]
                 if item["kind"] == "cipher" and item["status"] in ("supported", "inferred")
                 and not item.get("structural_only")
                 and (include_material or not item.get("material_only")))


def assess(file_ops, loops, crypto_events, *, identified_ciphers=()):
    """Evaluate one PID. Only the boolean is aggregated across PIDs and runs."""
    io = any((file_ops.get(name) or 0) > 0 for name in ("reads", "writes"))
    if not io:
        return False
    return bool(identified_ciphers) or any(is_encrypt_event(event) for event in crypto_events)


def explain(file_ops, loops, crypto_events, *, identified_ciphers=(), material_ciphers=()):
    """Keep broad historical leads distinct from operation evidence."""
    eligible = any((file_ops.get(k) or 0) > 0 for k in ("reads", "writes"))
    names = sorted(set(identified_ciphers))
    material = sorted(set(material_ciphers) - set(names))
    apis = sorted({_basename(ev["api"]) for ev in crypto_events if is_encrypt_event(ev)})
    hits = [dict(loop_id=lid, rank=item[0], rule=item[1])
            for lid, loop in loops.items() if (item := loop_candidate(loop))]
    return dict(has_file_activity=eligible, cipher_families=names, api_attempts=apis,
                material_only_families=material, loop_hits=hits,
                loop_rule_only=bool(eligible and hits and not names and not apis and not material),
                broad_matched=bool(eligible and (names or hits or apis or material)),
                matched=bool(eligible and (names or apis)))


def combine(flags):
    """Keep missing historical results and reduced profiles unevaluated."""
    flags = tuple(flags)
    if any(value is True for value in flags):
        return True
    if flags and all(value is False for value in flags):
        return False
    return None
