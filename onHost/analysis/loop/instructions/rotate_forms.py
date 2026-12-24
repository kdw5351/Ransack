"""Recognize 32-bit rotates in a straight-line word computation."""
import re

from ..loop_evidence import _GPR_FAMILY, _INDEX_REGS, _number


_REG = {r for r, (_, width) in _INDEX_REGS.items() if width == 32}
_LOW = {_GPR_FAMILY[r]: r for r in _REG}
_PAIR = re.compile(r"\[(\w+) \+ (\w+)\]")
_WORD_OPS = {"mov", "lea", "add", "sub", "xor", "or", "and",
             "shr", "shl", "sal", "rol", "ror"}


def normalize(ops):
    """Return a PC-preserving word-flow view. It does not model flags."""
    result = list(ops)
    kinds = {op for _, op, _ in result}
    if not ({"shr", "or"} <= kinds and {"shl", "sal"} & kinds):
        return result

    values, sums, shifts = {}, {}, {}

    def value(reg):
        return values.setdefault(reg, object())

    def total(a, b):
        # Two additions commute only for the same pair of register definitions.
        return sums.setdefault(frozenset((value(a), value(b))), object())

    for i, (pc, op, arg) in enumerate(result):
        dst, _, src = arg.partition(", ")
        if op == "nop":
            continue
        if op not in _WORD_OPS or (dst not in _REG and not dst.startswith("dword ptr [")):
            values.clear()
            shifts.clear()
            sums.clear()
            continue

        # If a shifted result escapes before OR, its defining shift must stay.
        target, source = shifts.get(dst), shifts.get(src)
        if shifts:
            for token in re.findall(r"\b\w+\b", arg):
                shifts.pop(_LOW.get(_GPR_FAMILY.get(token)), None)
        if dst not in _REG:
            continue

        current = object()
        if op == "mov" and src in _REG:
            current = value(src)
        elif op == "lea":
            pair = _PAIR.fullmatch(src)
            if pair and pair[1] in _REG and pair[2] in _REG:
                current = total(pair[1], pair[2])
        elif op == "add" and src in _REG:
            current = total(dst, src)
        elif op in ("shr", "shl", "sal"):
            count = _number(src) % 32
            if 0 < count < 32:
                shifts[dst] = (value(dst), op == "shr", count, i)
        elif op == "or" and target and source:
            base, reverse, bits, pos = target
            if base is source[0] and reverse != source[1] and bits + source[2] == 32:
                amount = source[2] if reverse else bits
                result[pos] = (result[pos][0], "nop", "")
                result[i] = (pc, "rol", f"{dst}, {amount}")
        values[dst] = current
    return result
