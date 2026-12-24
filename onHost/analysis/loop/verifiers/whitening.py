"""Structural DESX evidence from connected, unrolled 32-bit register paths.

Two adjacent input words and two output stores must each have a separate
mask. The masks must come from disjoint slots in the same context. No table
bytes, mask values, API names or data from other functions are used.
"""
from itertools import product

from ..instructions.disasm import MAX_BLOCK_INSTRUCTIONS
from ..instructions.memory_model import offset
from ..loop_evidence import _number
from . import feistel as des


def _stride(words):
    if words[0][0] != words[1][0]:
        return None
    delta = offset(words[1][1] - words[0][1])
    return delta if delta in (4, offset(-4)) else None


def _layout(before, after, schedule):
    # The first XOR is symmetric. Try both possible data/mask assignments,
    # using the context base of the output masks to disambiguate.
    stores = [row[0] for row in after]
    final = [row[1] for row in after]
    if not _stride(stores) or _stride(stores) != _stride(final) or len(set(schedule)) != 32:
        return False
    if len({base for base, _ in schedule}) != 1:
        return False
    for x, y in product((0, 1), repeat=2):
        inputs = before[0][x], before[1][y]
        initial = before[0][1-x], before[1][1-y]
        if (not _stride(inputs) or _stride(inputs) != _stride(initial)
                or initial[0][0] != final[0][0]):
            continue
        slots = set(initial) | set(final)
        if len(slots) != 4 or not slots.isdisjoint(schedule):
            continue
        context = {initial[0][0], schedule[0][0]}
        if inputs[0][0] not in context and stores[0][0] not in context:
            return True
    return False


def _connected(ops):
    """Use the DES recognizer's word identities for the two boundary pairs."""
    names = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")
    regs = {r: des._Word() for r in names}
    pointers = {r: (r, 0) for r in names}
    reads, initial, final, stores, rounds = {}, {}, {}, {}, []
    for pc, op, text in ops:
        dst, _, arg = text.partition(", ")
        if des.neutral(op, dst, arg):
            continue
        if op == "mov" and dst.startswith("dword ptr ["):
            if len(rounds) != 16 or arg not in regs or regs[arg] not in final:
                return None
            address = des._address(dst[10:], pointers)
            source, mask = final[regs[arg]]
            if not address or address[1] % 4 or source in stores:
                return None
            stores[source] = address, mask
            continue
        if dst not in regs:
            return None
        if op == "mov" and arg in regs:
            regs[dst] = regs[arg]
            if arg in pointers:
                pointers[dst] = pointers[arg]
            else:
                pointers.pop(dst, None)
            continue
        if op == "lea":
            address = des._address(arg, pointers)
            if not address:
                return None
            pointers[dst] = address
            regs[dst] = des._Word()
            continue
        old = regs[dst]
        if op in ("mov", "xor"):
            if arg in regs:
                value = regs[arg]
            elif arg.startswith("dword ptr ["):
                address = des._address(arg[10:], pointers)
                if address:
                    if address[1] % 4:
                        return None
                    value = des._Word()
                    reads[value.token] = address
                else:
                    value = des._lookup(arg, regs, pc)
                    if not value:
                        return None
            else:
                return None
            if op == "xor":
                pair = old, value
                value = des._xor(old, value, rounds, pc)
                if not rounds and all(w.token in reads and w == des._Word(token=w.token) for w in pair):
                    initial[value.token] = tuple(reads[w.token] for w in pair)
                if len(rounds) == 16:
                    last = {row.result for row in rounds[-2:]}
                    for source, mask in (pair, pair[::-1]):
                        if (source.token in last and source == des._Word(token=source.token)
                                and mask.token in reads and mask == des._Word(token=mask.token)):
                            final[value] = source.token, reads[mask.token]
        else:
            value = des.transform(old, op, arg)
            if value is None:
                return None
        pointers.pop(dst, None)
        regs[dst] = value
    if len(rounds) != 16 or len(stores) != 2:
        return None
    before = [initial.get(t) for t in (rounds[0].source, rounds[0].target)]
    schedule = [reads.get(token) for r in rounds for token in r.operands]
    if None in before or None in schedule or not _layout(before, list(stores.values()), schedule):
        return None
    return rounds[0].first_lookup, rounds[-1].final_xor


def observe(ops, bitness=32):
    """Recognize explicit input and output whitening on one validated DES core."""
    if bitness != 32 or not isinstance(ops, (list, tuple)) or not 128 <= len(ops) <= MAX_BLOCK_INSTRUCTIONS:
        return None
    if not all(isinstance(r, (list, tuple)) and len(r) == 3 and type(r[0]) is int
               and isinstance(r[1], str) and isinstance(r[2], str) for r in ops):
        return None
    if (sum(op == "and" for _, op, _ in ops) < 128
            or any(r[0] >= s[0] for r, s in zip(ops, ops[1:]))):
        return None
    if ops[-1][1] == "ret" or (ops[-1][1].startswith("j") and _number(ops[-1][2]) == ops[0][0]):
        ops = ops[:-1]
    try:
        connection = _connected(ops)
        if not connection:
            return None
        core = des._match([(None, ops)], {})
        if (not core or core[1] != "unrolled"
                or connection != (core[0][0].first_lookup, core[0][-1].final_xor)):
            return None
    except (ValueError, TypeError, IndexError, KeyError):
        return None
    return dict(name="DESX", family="DES", form="desx", status="inferred",
                scope="block structure", block_bytes=8, table_contents="unobserved",
                first_lookup=connection[0], last_xor=connection[1],
                rounds_in_code=16, table_reads=128,
                evidence="Both halves of a 16-round DES core connect to separate input and "
                         "output XOR masks in four disjoint context words. "
                         "Mask and table contents are unobserved.")
