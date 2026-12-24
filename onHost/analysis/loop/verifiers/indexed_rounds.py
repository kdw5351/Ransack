"""Recognize dependent permutations and variable rotations in a single decoded path."""
from __future__ import annotations

from ..instructions import memory_model as mem
from ..instructions.value_inputs import state_inputs
from ..instructions.scalar_flow import (
    ScalarFlow, fits_unsigned, low as _low, may_overlap, separate_origin,
)


def _literal(value, n):
    return value.kind == "literal" and value.args[0] == n


def _pairs(value, op):
    if value.kind == op:
        yield value.args
        if op != "sub":
            yield value.args[::-1]


def _indexed(load, *, output=False):
    if load.kind != "load" or load.width not in (1, 4):
        return
    _, version, (base, index, stride, disp) = load.args
    if index is None or (base is None and not disp):
        return
    # A byte result can directly use the low lane of a four-byte state cell.
    if stride != load.width and not (output and load.width == 1 and stride == 4):
        return
    for root, sub in ((base, index), (index, base)) if stride == 1 and base is not None else ((base, index),):
        if fits_unsigned(sub, 1):
            yield (root, stride, disp), _low(sub), version


def _touches_table(table, write, bits):
    root, stride, start = table
    cell, size, _ = write
    return may_overlap((root, None, 1, start), 256 * stride, cell, size, bits)


def _current_read(table, version, writes, before, bits, *, prefetched=False):
    """A carried lookup can precede one output byte from the previous swap."""
    if version > before:
        return False
    for pos in range(version, before):
        write = writes[pos]
        if not _touches_table(table, write, bits):
            continue
        address, size, value = write
        if (not prefetched or address is None or size != 1 or not separate_origin(address, table[0], bits)
                or value.kind != "xor" or not any(
                    t == table and v == version for operand in value.args
                    for t, _, v in _indexed(_low(operand), output=True))):
            return False
        prefetched = False
    return True


def _permutation(value, frame):
    """Check the two latest writes that may have changed this permutation."""
    writes, bits, carried = frame.writes, frame.bits, frame.carried

    def byte(v):
        return frame.part(v, 1)

    while value.kind == "extend":
        value = value.args[0]
    if value.width != 1 or len(writes) < 2:
        return False
    for table, total, end in _indexed(_low(value), output=True):
        relevant = (i for i in range(end - 1, -1, -1)
                    if _touches_table(table, writes[i], bits))
        last, first = next(relevant, None), next(relevant, None)
        if first is None:
            continue
        swap = (writes[first], writes[last])
        for (_, _, y), (_, _, x) in (swap, swap[::-1]):
            if x is y or x.kind != "load" or y.kind != "load":
                continue
            if carried is not None and x not in carried:
                continue
            if {(x.args[0], x.width, y), (y.args[0], y.width, x)} != set(swap):
                continue
            increments = [(a, i) for t, i, v in _indexed(x)
                          if t == table and _current_read(t, v, writes, first, bits, prefetched=True)
                          for a, b in _pairs(i, "add")
                          if _literal(b, 1) and _low(a).kind != "literal"]
            if not increments:
                continue
            accumulators = [b for t, j, v in _indexed(y)
                            if t == table and _current_read(t, v, writes, first, bits)
                            for a, b in _pairs(j, "add")
                            if byte(a) is byte(x) and byte(b) is not byte(x) and byte(b).kind != "literal"]
            if not accumulators:
                continue

            def swapped(operand):
                word = _low(operand)
                if word.kind == "load" and last < word.args[1] <= end:
                    for cell, size, stored in swap:
                        if cell == word.args[0] and size == word.width:
                            return stored
                return word

            for a, b in _pairs(total, "add"):
                if {byte(swapped(a)), byte(swapped(b))} == {byte(x), byte(y)}:
                    if any(state_inputs(frame.origins, prior, second, forbidden=(current, x), mask=0xff)
                           for prior, current in increments for second in accumulators):
                        return True
                    frame.hints["RC4"] = "Indexed swap and output XOR without two independent index inputs"
    return False


def _product(value):
    """Identify a word multiplied by its own doubled, incremented value."""
    if value.kind != "rotate" or value.args[1] != (5 if value.width == 4 else 6):
        return None
    for word, odd in _pairs(value.args[0], "imul"):
        for double, one in _pairs(odd, "add"):
            if (_literal(one, 1) and double.kind == "add" and double.args == (word, word)
                    and word.kind != "literal"):
                return word
    return None


def _arms(result):
    for turn, key in _pairs(result, "add"):
        if turn.kind == "rol" and key.kind == "load":
            mixed, count = turn.args
            for word, other in _pairs(mixed, "xor"):
                yield "forward", key, word, other, count
    for turn, other in _pairs(result, "xor"):
        if turn.kind == "ror":
            mixed, count = turn.args
            for word, key in _pairs(mixed, "sub"):
                if key.kind == "load":
                    yield "inverse", key, word, other, count


class _Path(ScalarFlow):
    def __init__(self, bits, hits, hints):
        super().__init__(bits)
        self.hits = hits
        self.hints = hints
        self.arms = {}
        self.carried = None

    def observe(self, result):
        if result.kind == "xor":
            x, y = result.args
            if (_low(x) is not _low(y) and "literal" not in (_low(x).kind, _low(y).kind)
                    and any(_permutation(v, self) for v in (x, y))):
                self.hits["RC4"] = "Dependent byte indices, reciprocal state swap and indexed output XOR"
        self.rounds(result)

    def rounds(self, result):
        width = result.width
        if width not in (4, 8):
            return
        # Both XOR operands can supply the same projected count. Resolve the
        # orientation from the next dependency, not from traversal order.
        current = {}
        for direction, key, word, other, count in _arms(result):
            if len({word, other, key}) != 3 or word.kind == "literal" or other.kind == "literal":
                continue
            source = self.count_source(other, width)
            if count is not source and not (_product(other) and _product(count)):
                continue
            cell, version, _ = key.args
            for delta in (width, -width):
                neighbor = (*cell[:3], mem.offset(cell[3] - delta, self.bits))
                prior = self.arms.get((direction, width, neighbor), ())
                for old, peer, shift, updated, previous in prior:
                    if not self.intact(neighbor, cell, width, previous, version):
                        continue
                    if (peer is word and updated is other
                            and shift is self.count_source(peer, width) and count is source
                            and delta == (width if direction == "forward" else -width)):
                        if state_inputs(self.origins, old, peer):
                            self.hits["RC5"] = f"Paired {direction} XOR and dependent rotations with adjacent subkeys"
                        else:
                            self.hints["RC5"] = "Paired rotations without two traceable state inputs"
                    if peer is count and shift is other:
                        left, right = _product(peer), _product(other)
                        if left and right:
                            if state_inputs(self.origins, old, word, left, right, forbidden=(updated, peer, other)):
                                self.hits["RC6"] = f"Crossed {direction} rotations from two quadratic products and adjacent subkeys"
                            else:
                                self.hints["RC6"] = "Crossed rotations without four independent state inputs"
            current.setdefault((direction, width, cell), []).append((word, other, count, result, version))
        self.arms.update(current)


def detect(ops, bits, *, backedge=False, hints=None):
    """Require a complete computation. A table size or key schedule constant is insufficient."""
    if bits not in (32, 64) or len(ops) < 6:
        return []
    if (sum(op in ("rol", "ror") and arg.endswith(", cl") for _, op, arg in ops) < 2
            and sum(op == "mov" and " ptr [" in arg.partition(", ")[0] or op == "xchg" and " ptr [" in arg
                    for _, op, arg in ops) < 2):
        return []
    hits = {}
    hints = {} if hints is None else hints
    path = _Path(bits, hits, hints)
    for _, op, args in ops:
        try:
            path.step(op, args)
        except ValueError:
            backedge = False
            path = _Path(bits, hits, hints)
    # One symbolic transfer over a direct edge can connect a prefetched
    # state cell to its consumer. It is not an observed iteration count.
    if backedge and len(path.writes) >= 2 and "RC4" not in hits:
        # Require the swap to consume a live, prefetched definition. A fresh
        # load during this pass cannot repair an invalid standalone iteration.
        path.carried = {_low(v) for v in path.regs.values() if _low(v).kind == "load"}
        path.reset_loads()
        carried = {}
        path.hits = carried
        for _, op, args in ops:
            try:
                path.step(op, args)
            except ValueError:
                break
            if "RC4" in carried:
                hits["RC4"] = carried["RC4"] + " across a direct backedge"
                break
    return list(hits.items())
