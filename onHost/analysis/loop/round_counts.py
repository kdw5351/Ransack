"""Recover a ChaCha round count from a matched outer loop and a full data-flow cycle."""
import re

from . import family_shapes, loop_evidence as ev, round_evidence as rr
from .instructions import memory_model as mem

_MOVES = {"mov", "movups", "movaps", "movdqa", "movdqu", "movq"}
_PASS = {"nop", "endbr32", "endbr64"}


def _overlaps(dst, counter):
    if dst == counter:
        return True
    field, slot = mem.frame_slot(dst), mem.frame_slot(counter)
    if field and slot:
        return (field[0] != slot[0] or
                mem.overlaps(field[1], field[2], slot[1], slot[2], mem.register(slot[0])[1]))
    if slot and "[" in dst:
        return True
    reg = mem.register(dst)
    target = mem.register(slot[0] if slot else counter)
    return bool(reg and target and reg[0] == target[0])


def _counter(body):
    if body[-1][1] not in ("jne", "jnz") or ev._number(body[-1][2]) != body[0][0]:
        return None
    for i in range(len(body)-2, -1, -1):
        _, op, arg = body[i]
        if op in _PASS or op == "mov":
            continue
        dst, _, src = arg.partition(", ")
        step = 1 if op == "dec" else ev._number(src) if op == "sub" else 0
        if step <= 0 or not (mem.frame_slot(dst) or re.fullmatch(r"e(?:[abcd]x|[sd]i|bp)|r\d+d", dst)):
            return None
        if any(j != i and m not in _PASS and _overlaps(a.partition(", ")[0], dst)
               for j, (_, m, a) in enumerate(body[:-1])):
            return None
        return i, dst, step
    return None


def _prepare(outer, inner, counter):
    ops = outer["_disasm"]["instructions"]
    lo, hi = inner["header_int"], inner["backedge_int"]
    # Matching bytes alone do not place the inner body on an outer path.
    reachable = {p for p, _, _ in ev._cycle(outer)}
    if not {lo, hi} <= reachable:
        return None
    prefix = []
    first = lo
    jumped = False
    for addr, op, arg in reversed(ops):
        if addr >= lo or op in _PASS:
            continue
        if op == "jmp" and not prefix and not jumped and lo <= ev._number(arg) < hi:
            first = ev._number(arg)
            jumped = True
            continue
        dst, _, src = arg.partition(", ")
        if op not in _MOVES | {"lea", "xor", "add", "sub"}:
            return None
        if _overlaps(dst, counter):
            if (addr not in reachable or op != "mov" or dst != counter
                    or not re.fullmatch(r"0x[0-9a-f]+|\d+", src)):
                return None
            # An alternate entry must not be able to bypass initialization.
            if any(m.startswith(("j", "loop")) and addr < ev._number(a) <= hi
                   for p, m, a in ops if p < addr or p > hi):
                return None
            return int(src, 0), first, list(reversed(prefix))
        prefix.append((addr, op, arg))
    return None


def _linked_rounds(quarters):
    """Require all sixteen words, four independent columns and a cyclic diagonal."""
    initial = [row for *_, inputs in quarters[:4] for row in inputs]
    if len(set(initial)) != 16:
        return False
    # Column identities follow the first input of each quarter regardless of ordering.
    mapping = {node: (i, j) for i, row in enumerate(quarters[:4])
               for j, node in enumerate(row[2])}
    previous = None
    for start in range(4, len(quarters), 4):
        layer = quarters[start:start+4]
        paths = [[mapping.get(node) for node in row[-1]] for row in layer]
        if any(not elem or elem[1] != j for row in paths for j, elem in enumerate(row)):
            return False
        if len({item for row in paths for item in row}) != 16:
            return False
        perm = {p[0][0]: p[1][0] for p in paths}
        for path in paths:
            if (len({x for x, _ in path}) != 4 or
                    any(perm[path[j-1][0]] != path[j][0] for j in range(4))):
                return False
        if previous and any(previous[perm[i]] != i for i in range(4)):
            return False
        previous = perm
        mapping = {node: (path[0][0], j) for path, row in zip(paths, layer)
                   for j, node in enumerate(row[2])}
    return True


def _double_rounds(body, prefix, first):
    # Include only the scalar copies following the last initialization barrier.
    tail = []
    for _, op, arg in reversed(prefix):
        if op not in ("mov", "lea") or "mm" in arg or arg.startswith("qword"):
            break
        tail.append((op, *arg.split(", ", 1)))
    if any(op not in ("mov", "lea", "rol", "ror", "xor", "add", "nop")
           for _, op, _ in body):
        return 0
    positions = {pc: i for i, (pc, _, _) in enumerate(body)}
    if first not in positions or any(op not in ("mov", "nop") for _, op, _ in body[:positions[first]]):
        return 0
    turns = sum(op in ("rol", "ror") for _, op, _ in body)
    if not turns or turns % 32:
        return 0
    sequence = [(op, *arg.split(", ", 1)) for _, op, arg in body[positions[first]:] + body
                if op != "nop"]
    if any(len(inst) != 3 for inst in sequence):
        return 0
    graph = rr._graph(tail[::-1] + sequence)
    rule = "crypto.chacha_quarter"
    quarters = [q for q in family_shapes._quarters(graph, rule)
                if q[0] == family_shapes.ARX[rule][1]]
    if len(quarters) * 4 != turns * 2 or len({i for q in quarters for i in q[1]}) != turns * 2:
        return 0
    return turns // 32 if _linked_rounds(quarters) else 0


def chacha(inner, outers):
    """Infer counts from the enclosing code, never from capture iteration indices."""
    body = list(ev._cycle(inner))
    if not body or len(body) > 1024 or not (check := _counter(body)):
        return None
    index, slot, step = check
    del body[index]
    body.pop()
    begin = inner["header_int"]
    raw = inner.get("_snapshot_bytes")
    if not raw or len(raw) != inner.get("loop_end_int", 0) - begin:
        return None
    counts = {}
    # Prefer the smallest proving span independently of directory order.
    for lid, outer in sorted(outers, key=lambda pair: (
            pair[1]["backedge_int"] - pair[1]["header_int"], ev._number(pair[0]), str(pair[0]))):
        offset = begin - outer["header_int"]
        if (offset <= 0 or inner["backedge_int"] >= outer["backedge_int"] or
                outer.get("_snapshot_bytes", b"")[offset:offset + len(raw)] != raw):
            continue
        prep = _prepare(outer, inner, slot)
        if not prep:
            continue
        initial, first, prefix = prep
        if initial % step or initial <= step:
            continue
        doubles = _double_rounds(body, prefix, first)
        if not doubles:
            continue
        turns = 2 * doubles * (initial // step)
        if 0 < turns <= 256:
            counts.setdefault(turns, (lid, initial, doubles))
    if len(counts) == 1:
        rounds, (lid, initial, doubles) = next(iter(counts.items()))
        return dict(name=f"ChaCha{rounds}", form="chacha_rounds", rounds=rounds,
                    status="inferred", scope="round core", context_loops=[lid],
                    evidence=f"ChaCha{rounds} core. Linked columns and diagonals, "
                             f"{doubles} double round(s) per iteration, counter {initial} "
                             f"decremented by {step} in the enclosing snapshot (loop {lid}).")
    return None
