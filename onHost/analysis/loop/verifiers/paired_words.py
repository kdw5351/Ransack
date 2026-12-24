"""Prove loop-carried TEA-family dependencies. No sample or file identity is used."""
import re

from .. import loop_evidence as ev
from ..instructions import memory_model as mem
from ..instructions.word_flow import RecurrenceFlow, pairs as _pairs

_DELTA = 0x9e3779b9
_WIDE = re.compile(r"\br(?:[abcd]x|[ds]i|[bs]p|(?:[89]|1[0-5])[dwb]?)\b")


def _index(g, key, total, high):
    swapped = g[key][0] == "bswap"
    if swapped:
        key = g[key][1]
    if g[key][0] != "input":
        return None
    slot = g[key][1]
    if not isinstance(slot, tuple) or slot[0] != "lookup":
        return None
    for offset, mask in _pairs(g, slot[3], "and"):
        if g[mask] != ("imm", 3):
            continue
        if (not high and offset == total) or (high and g[offset] in (
                ("shr", total, 11), ("sar", total, 11))):
            return (*slot[1:3], swapped)
    return None


def _shift_pair(g, term, word):
    for left, right in _pairs(g, term, "xor"):
        if g[left] == ("shl", word, 4) and g[right] in (("shr", word, 5), ("sar", word, 5)):
            return g[right][0]
    return None


def _mix(g, expr, word, total, high, bits):
    if bits == 16:
        # Three terms may occur in any XOR order.
        terms = []
        for a, b in _pairs(g, expr, "xor"):
            if g[b][0] == "xor":
                terms = [a, *g[b][1:]]
                break
        if (len(terms) == 3 and any((word, total) in _pairs(g, t, "add") for t in terms)
                and ("shr", word, 5) in [g[t] for t in terms]
                and ("shl", word, 4) in [g[t] for t in terms]):
            yield "tea_narrow", None
        return
    for one, two in _pairs(g, expr, "xor"):
        for state, shifts in _pairs(g, one, "add"):
            if state != word or not (turn := _shift_pair(g, shifts, word)):
                continue
            for s, key in _pairs(g, two, "add"):
                if s == total and (base := _index(g, key, total, high)):
                    yield ("xtea_signed" if turn == "sar" else "xtea"), base
        for mix, s in _pairs(g, one, "add"):
            if s != total:
                continue
            for x, left in _pairs(g, mix, "xor"):
                if x != word:
                    continue
                for a, ka in _pairs(g, left, "add"):
                    for b, kb in _pairs(g, two, "add"):
                        if (g[a] == ("shl", word, 4) and g[b] == ("shr", word, 5)
                                and ka != kb and g[ka][0] == g[kb][0] == "input"):
                            yield "tea_reordered", (ka, kb)
    # XETA combines the state and sum with XOR before adding a selected word.
    for key, rest in _pairs(g, expr, "add"):
        source = _index(g, key, total, high)
        if source:
            for x, y in _pairs(g, rest, "add"):
                if (word, total) in _pairs(g, y, "xor") and _shift_pair(g, x, word) == "shr":
                    yield "xeta", source


_NAMES = {
    "tea_narrow": ("TEA", "16-bit TEA-like", "16-bit reciprocal state updates, no separate key terms proven"),
    "tea_reordered": ("TEA", "TEA-like (reordered)", "altered addition and XOR order with four distinct operands"),
    "xtea_signed": ("XTEA", "XTEA-like (signed shift)", "arithmetic right shifts on both data words"),
    "xtea": ("XTEA", "XTEA", "logical right shifts and linked indexed key terms"),
    "xeta": ("TEA", "XETA-like", "state and sum XOR before indexed addition"),
}


def _recognize(machine, begin, old, step):
    pairs = {(v, machine.env[k]) for k, v in old.items() if k in machine.env}
    inputs = set(old.values())
    g = machine.nodes
    prior, advanced, forward = step
    operation = "add" if forward else "sub"
    for u in range(begin, len(g)):
        for a, left in _pairs(g, u, operation):
            if a not in inputs or (a, u) not in pairs:
                continue
            for v in range(u + 1, len(g)):
                for b, right in _pairs(g, v, operation):
                    if b not in inputs or len({a, b, prior}) != 3 or (b, v) not in pairs:
                        continue
                    # A copy of the old sum can remain live past its update.
                    # Test the two consumed definitions, not instruction order.
                    plain = advanced if forward else prior
                    options = ((prior, advanced, True), (plain, plain, False))
                    for first, second, indexed in options:
                        if indexed and machine.bits != 32:
                            continue
                        for form, key in _mix(g, left, b, first, not forward, machine.bits):
                            if indexed != (form in ("xtea", "xtea_signed", "xeta")):
                                continue
                            keys = [k for other, k in _mix(g, right, u, second, forward, machine.bits)
                                    if other == form]
                            if not keys or (indexed and key not in keys):
                                continue
                            if indexed and (key[0] in (a, b, prior, advanced, u, v) or any(
                                    base == key[0] and mem.overlaps(key[1], 16, off, size, machine.address_bits)
                                    for base, off, size in machine.writes)):
                                continue
                            if form == "tea_reordered" and not any(
                                    len({*key, *k, prior, a, b}) == 7 for k in keys):
                                continue
                            family, name, why = _NAMES[form]
                            direction = "forward" if forward else "reverse"
                            return dict(family=family, name=name, form=form, word_bits=machine.bits,
                                        direction=direction, status="inferred", scope="round core",
                                        evidence=f"{name} {direction} core. Two linked updates, common sum, {why}.")
    return None


def observe(ops, bitness=None):
    """Analyze one complete recurrence, including spilled low-word aliases."""
    if (not ops or len(ops) > 192 or hasattr(ops, "paths")
            or sum(op in ("shr", "sar") for _, op, _ in ops) < 2
            or sum(op in ("shl", "sal") for _, op, _ in ops) < 2):
        return None
    start, end = ops[0][0], ops[-1][0]
    if not ops[-1][1].startswith("j") or ev._number(ops[-1][2]) != start:
        return None
    body = []
    for _, op, arg in ops[:-1]:
        if op.startswith("j"):
            if op == "jmp" or start <= ev._number(arg) <= end:
                return None
            continue
        body.append((op, arg))
    if (any(op in ("push", "pop") for op, _ in body)
            and any(re.search(r"\b[er]?sp\b", arg) for _, arg in body)):
        return None
    wide = any(_WIDE.search(arg) for _, arg in body)
    if bitness is None:
        bitness = 64 if wide else 32
    if bitness not in (32, 64) or (wide and bitness == 32):
        return None
    for bits in (32, 16):
        if bits == 16 and not any(op == "shr" and arg.split(",")[0] in
                                  {"ax", "bx", "cx", "dx", "si", "di", "bp"} for op, arg in body):
            continue
        state = RecurrenceFlow(bits, bitness)
        try:
            # One warm-up pass exposes loop-carried copies without assuming
            # distinct registers have equal values at entry.
            for op, arg in body:
                state.step(op, arg)
            if state.stack:
                continue
            old = state.env.copy()
            begin = len(state.nodes)
            state.offsets.clear()
            for op, arg in body:
                state.step(op, arg)
            steps = [(a, b, d == (_DELTA & state.mask)) for a, b, d in state.offsets
                     if d in (_DELTA & state.mask, -_DELTA & state.mask)]
            if len(steps) != 1:
                continue
            step, = steps
            if not any(v == step[0] and state.env.get(k) == step[1] for k, v in old.items()):
                continue
            hit = _recognize(state, begin, old, step)
            if hit:
                return hit
        except ValueError:
            continue
    return None
