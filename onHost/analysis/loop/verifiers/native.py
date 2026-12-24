"""Dispatch catalog-backed implementation checks on one reachable region at a time."""
from ..calls.leaf_calls import regions
from ..loop_evidence import _number
from . import indexed_rounds, lane_rounds, substitution_rounds


LABELS = {
    "crypto.rc4_round": "RC4", "crypto.rc5_round": "RC5", "crypto.rc6_round": "RC6",
    "crypto.blowfish_round": "Blowfish", "crypto.aria_round": "ARIA",
    "crypto.chacha_simd": "ChaCha", "crypto.salsa20_simd": "Salsa20",
}
_RULE = {family: rule for rule, family in LABELS.items()}


def eligible(counts):
    # Cheap rejection only. No opcode counts or constants can establish a hit.
    return (counts.get("xor", 0) or counts.get("paddd", 0) or counts.get("vpaddd", 0))


def proofs(ops, bits, *, hints=None):
    if not ops or bits not in (32, 64):
        return {}
    found, partial = {}, {}
    for region in regions(ops, {}):
        if len(region) < 6:
            continue
        _, branch, target = ops[-1]
        closed = (len(region) + 1 == len(ops) and branch.startswith("j")
                  and branch != "jmp" and target.startswith("0x")
                  and _number(target) == region[0][0]
                  and all(0 < b[0] - a[0] <= 15 for a, b in zip(ops, ops[1:])))
        for family, reason in indexed_rounds.detect(region, bits, backedge=closed, hints=partial):
            found.setdefault(_RULE[family], reason)
        for verifier in (substitution_rounds, lane_rounds):
            for family, reason in verifier.detect(region, bits):
                found.setdefault(_RULE[family], reason)
    if hints is not None:
        for family, reason in partial.items():
            if _RULE[family] not in found:
                hints[_RULE[family]] = reason
    return found
