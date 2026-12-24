"""Recognize connected, byte-indexed word substitutions in decoded code."""
from __future__ import annotations

from collections import defaultdict
from itertools import combinations

from ..instructions import memory_model as mem
from ..instructions.word_flow import IndexedFlow, Unsupported, pairs


class _Tables(IndexedFlow):
    """Preserve byte selection, pointer aliases and whole-word stack spills."""

    def __init__(self, bits):
        super().__init__(bits)
        self.spills = {}
        self.writes = defaultdict(set)

    def invalidate(self, cell, size):
        for root, span in self.spans(cell, size):
            self.writes[root].add(span)
        for saved, value in list(self.spills.items()):
            if self.invalidated(cell, size, saved, 8, value):
                del self.spills[saved]
        super().invalidate(cell, size)

    def step(self, pc, op, text, following):
        operands = self.operands(op, text)
        if operands is None:
            return
        dst, src = operands
        if op == "movzx" and mem.width(dst) == 4 and mem.width(src) == 1 and mem.register(src):
            parent = mem.register(src)[0]
            value = self.reg(parent if self.address_bits == 64 else "e" + parent[1:])
            self.store(dst, self.node("byte", value, int(src.endswith("h"))), pc)
        elif op == "lea" and src.startswith("[rip ") and self.address_bits == 64:
            if not following or not 0 < following - pc <= 15:
                raise Unsupported
            delta = int(src[7:-1], 0) * (-1 if src[5] == "-" else 1)
            self.apply(pc, op, f"{dst}, [{following+delta}]")
        elif op == "mov" and dst.startswith("qword ptr "):
            key = self.address(dst[10:])
            value = self.pointer(src) if mem.register(src) else self.node("imm", mem.offset(int(src, 0), 64), width=64)
            if self.spills.get(key) != value and self.write_bits(key, 8, self.facts(value)):
                self.spills[key] = value
        elif op == "mov" and src.startswith("qword ptr ") and mem.width(dst) == 8:
            key = self.address(src[10:])
            if key not in self.spills:
                facts = self.memory_bits(key, 8)
                if facts.integer is not None:
                    self.spills[key] = self.node("imm", facts.integer, width=64)
                else:
                    self.spills[key] = self.node("pointer", key, width=64)
                    self.loaded_bits[self.spills[key]] = facts
            self.store(dst, self.spills[key], pc)
        elif op in ("rol", "ror", "bswap", "or") and mem.width(dst) == 4:
            x = self.read(dst)
            if op == "or":
                value = self.binary(op, x, self.read(src))
            elif op == "bswap":
                prev = self.nodes[x]
                value = prev[1] if prev[0] == op else self.node(op, x)
            else:
                count = int(src, 0) * (-1 if op == "ror" else 1)
                if self.nodes[x][0] == "rol":
                    _, x, rotation = self.nodes[x]
                    count += rotation
                value = self.node("rol", x, count % 32) if count % 32 else x
            self.store(dst, value, pc)
        elif op == "shr" and mem.width(dst) == 8:
            if self.facts(self.pointer(dst)).may > self.mask or not 0 < int(src, 0) < 32:
                raise Unsupported
            self.store(dst, self.shift(op, self.read(dst), src, 32), pc)
        else:
            self.apply(pc, op, text)


def _lookup(frame, address):
    nodes = frame.nodes
    base, index, scale, off = address
    if index is None or scale != 4:
        return None
    op, *args = nodes[index]
    if op == "byte":
        word, lane = args
    elif op == "and" and nodes[args[1]] == ("imm", 255):
        word, lane = args[0], 0
    elif op == "shr" and args[1] == 24:
        word, lane = args[0], 3
    else:
        return None
    if nodes[word][0] == "shr" and nodes[word][2] % 8 == 0:
        _, word, shift = nodes[word]
        lane += shift // 8
    if lane > 3 or frame.facts(word).slice(8, lane * 8).integer is not None:
        return None
    if any(mem.overlaps(off, 1024, *span, frame.address_bits)
           for span in frame.writes.get(base, ())):
        return None
    return word, lane, (base, off)


def _separate(tables, bits, nodes):
    # A different arithmetic expression alone cannot establish a new table.
    def opaque(base):
        return base is not None and nodes[base][0] not in ("input", "load", "pointer")

    for (a, x), (b, y) in combinations(tables, 2):
        if a == b:
            if mem.overlaps(x, 1024, y, 1024, bits):
                return False
        elif opaque(a) or opaque(b):
            return False
    return True


def _blowfish_mix(nodes, reads, i, bits):
    """All four indices must be distinct bytes of one word in F's order."""
    for cross, d in pairs(nodes, i, "add"):
        for pair, c in pairs(nodes, cross, "xor"):
            for a, b in pairs(nodes, pair, "add"):
                if not all(j in reads for j in (a, b, c, d)):
                    continue
                words, lanes, tables = zip(*(reads[j] for j in (a, b, c, d)))
                if (len(set(words)) == 1 and lanes in ((3, 2, 1, 0), (0, 1, 2, 3))
                        and _separate(tables, bits, nodes)):
                    return words[0], lanes, tables


def _arms(nodes, mixes, i):
    # Either half may already include the next independent subkey.
    for x, y in pairs(nodes, i, "xor"):
        if x in mixes:
            yield x, y, None
            for state, key in pairs(nodes, y, "xor"):
                if nodes[key][0] in ("input", "load"):
                    yield x, state, key
        for mix, key in pairs(nodes, x, "xor"):
            if mix in mixes and y != key and nodes[key][0] in ("input", "load"):
                yield mix, y, key


def _alternates(nodes, mixes, i):
    for final, other, second_key in _arms(nodes, mixes, i):
        right, lanes, tables = mixes[final]
        for prior, opposite, first_key in _arms(nodes, mixes, right):
            left, first_lanes, first_tables = mixes[prior]
            if other != left or (first_lanes, first_tables) != (lanes, tables):
                continue
            if first_key == second_key or left in (right, opposite, first_key, second_key):
                continue
            if nodes[opposite][0] != "imm":
                return True
    return False


_EMPTY = frozenset()
_LANES = range(4)


def _linear(parts, nodes, i):
    """XOR provenance per output byte, including folded byte permutations."""
    op, x, *tail = nodes[i]
    if op == "xor":
        result = tuple(a ^ b for a, b in zip(parts[x], parts[tail[0]]))
        if all(len(v) <= 40 for v in result):
            return result
    if op == "or" and all(not a or not b for a, b in zip(parts[x], parts[tail[0]])):
        return tuple(a or b for a, b in zip(parts[x], parts[tail[0]]))
    if op == "bswap":
        return parts[x][::-1]
    if op in ("shl", "shr", "rol") and tail[0] in (8, 16, 24):
        n = tail[0] // 8
        if op == "rol":
            return parts[x][-n:] + parts[x][:-n]
        if op == "shr":
            return parts[x][n:] + (_EMPTY,) * n
        return (_EMPTY,) * n + parts[x][:-n]
    if op == "and" and nodes[tail[0]][0] == "imm":
        mask = mem.offset(nodes[tail[0]][1]).to_bytes(4, "little")
        if all(v in (0, 255) for v in mask):
            return tuple(a if v else _EMPTY for a, v in zip(parts[x], mask))
    return tuple(frozenset(((i, j),)) for j in _LANES)


def _diffusion(parts, reads, nodes, bits):
    """Each ARIA output contains three differently permuted triples of columns."""
    if len(parts[0]) not in (36, 37):
        return
    layout = {}
    triples = defaultdict(set)
    extra = set()
    for i, lane in parts[0]:
        if i not in reads:
            if lane or nodes[i][0] not in ("input", "load"):
                return
            extra.add(i)
            continue
        source, digit, table = reads[i]
        if layout.setdefault(digit, table) != table:
            return
        triples[lane].add((source, digit))
    if (len(extra) > 1 or len(layout) != 4 or not _separate(layout.values(), bits, nodes)
            or len(triples) != 3 or any(len(group) != 12 for group in triples.values())):
        return
    omissions = {}
    groups = {p: {word for word, _ in group} for p, group in triples.items()}
    words = frozenset().union(*groups.values())
    if len(words) != 4 or any(len(group) != 3 for group in groups.values()):
        return
    for p, group in groups.items():
        omissions[p], = words - group
    if len(set(omissions.values())) != 3:
        return
    absent, = set(_LANES) - triples.keys()
    omissions[absent], = words - set(omissions.values())
    for k in (1, 2, 3):
        if parts[k] != {(i, p ^ k) for i, p in parts[0]}:
            return
    return (tuple(layout[k] for k in _LANES), tuple(omissions[k] for k in _LANES)), absent


def _recognize(frame, found):
    nodes, bits = frame.nodes, frame.address_bits
    if len(nodes) < 16:
        return
    reads = {}
    for i, node in enumerate(nodes):
        if node[0] == "load" and (lookup := _lookup(frame, node[1])):
            reads[i] = lookup
    if len(reads) < 8:
        return
    mixes = {}
    parts = []
    columns = defaultdict(set)
    for i, node in enumerate(nodes):
        if node[0] == "add" and (mix := _blowfish_mix(nodes, reads, i, bits)):
            mixes[i] = mix
        if node[0] == "xor" and len(mixes) >= 2 and _alternates(nodes, mixes, i):
            found["Blowfish"] = "Linked Feistel updates with four byte-indexed add/XOR/add tables"
        if len(reads) < 16:
            continue
        parts.append(_linear(parts, nodes, i))
        if node[0] == "xor" and (match := _diffusion(parts[-1], reads, nodes, bits)):
            identity, missing = match
            columns[identity].add(missing)
            if len(columns[identity]) == 4:
                found["ARIA"] = "Four substitution columns with both diffusion layers and byte permutations"


def detect(ops, bits):
    """One straight-line region. Unknown semantics cut the evidence chain."""
    if (bits not in (32, 64) or len(ops) < 16
            or sum(o in ("shr", "movzx", "and") for _, o, _ in ops) < 8
            or sum("dword ptr" in s for _, _, s in ops) < 8):
        return []
    frame, found = _Tables(bits), {}
    for i, (pc, op, text) in enumerate(ops):
        following = ops[i + 1][0] if i + 1 < len(ops) else None
        try:
            frame.step(pc, op, text, following)
        except ValueError:
            _recognize(frame, found)
            frame = _Tables(bits)
    _recognize(frame, found)
    return sorted(found.items())
