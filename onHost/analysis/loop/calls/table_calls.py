"""Structural AES and DES evidence across complete 32-bit direct callees.

The expressions describe code, never observed runtime arguments or table bytes.
Unsupported instructions, unresolved calls and unbalanced frames fail closed.
"""
from collections import defaultdict
import re

from ..instructions.memory_model import offset, overlaps
from .call_paths import caller


_REGS = frozenset("eax ebx ecx edx esi edi ebp".split())
_SAVED = frozenset("ebx esi edi ebp".split())
_BYTE = {c + "l": "e" + c + "x" for c in "abcd"}
_IMM = re.compile(r"-?(?:0x[\da-f]+|\d+)")
_STACK = ("stack",)
_ABS = ("absolute",)
_ZERO = ("address", _ABS, 0)


class _Unknown(Exception):
    pass


def _require(ok):
    if not ok:
        raise _Unknown


def _terms(x):
    return x[1] if x[0] == "xor" else frozenset((x,))


def _xor(a, b):
    if a == _ZERO or b == _ZERO:
        return b if a == _ZERO else a
    terms = _terms(a) ^ _terms(b)
    if not terms:
        return _ZERO
    _require(len(terms) <= 16)
    return next(iter(terms)) if len(terms) == 1 else ("xor", terms)


def _disp(base, value):
    return offset(value) if base == _ABS else offset(value + (1 << 31)) - (1 << 31)


def _ptr(value, delta=0):
    if value[0] == "address":
        return value[1], _disp(value[1], value[2] + delta)
    _require(value[0] in ("arg", "reg", "stack", "absolute"))
    return value, _disp(value, delta)


def _address(base, disp):
    off = _disp(base, disp)
    if off == 0 and base[0] in ("arg", "reg"):
        return base
    return "address", base, off


def _lane(word, shift=0, mask=0xffffffff):
    if word[0] == "lane":
        _, word, bits, old = word
        mask &= old >> shift
        shift += bits
    _require(0 <= shift < 32 and word[0] in ("arg", "load", "xor", "ror"))
    mix = word[1] if word[0] == "ror" else word
    if mix[0] == "xor":
        _require(all(x[0] in ("arg", "load") or (x[0] == "ror" and x[1][0] == "arg")
                     for x in mix[1]))
    return "lane", word, shift, mask & (0xffffffff >> shift)


class _State:
    def __init__(self):
        self.reg = {r: ("reg", r) for r in _REGS}
        self.mem = {}
        self.stack = {}
        self.sp = 0
        self.steps = 0

    def push(self, value):
        self.sp -= 4
        self.stack[self.sp] = value

    def stack_at(self, off):
        if off in self.stack:
            return self.stack[off]
        _require(off >= 4 and off % 4 == 0)
        return "arg", off

    def address(self, src):
        _require(src.startswith("[") and src.endswith("]"))
        base, disp, index = None, 0, None
        for part in src[1:-1].replace(" - ", " + -").split(" + "):
            if _IMM.fullmatch(part):
                disp += int(part, 0)
                continue
            reg, _, scale = part.partition("*")
            if reg == "esp":
                _require(not scale)
                val = ("address", _STACK, self.sp)
            else:
                _require(reg in self.reg)
                val = self.reg[reg]
            if val[0] == "lane":
                _require(index is None and scale in ("", "4"))
                index = val, 4 if scale else 1
            else:
                _require(not scale and base is None)
                base, disp = _ptr(val, disp)
        base = base or _ABS
        return base, _disp(base, disp), index

    def read(self, src):
        if src == "esp":
            return "address", _STACK, self.sp
        if src in self.reg:
            return self.reg[src]
        if _IMM.fullmatch(src):
            return _address(_ABS, int(src, 0))
        if src in _BYTE:
            return _lane(self.reg[_BYTE[src]], mask=255)
        kind, _, loc = src.partition(" ptr ")
        _require(kind in ("byte", "dword"))
        base, off, index = self.address(loc)
        if index:
            _require(kind == "dword" and base[0] in ("absolute", "arg"))
            return "lookup", (base, off), *index
        shift = off % 4
        _require(kind == "byte" or not shift)
        off -= shift
        if base == _STACK:
            value = self.stack_at(off)
        else:
            value = self.mem.get((base, off), ("load", base, off))
        return _lane(value, 8 * shift, 255) if kind == "byte" else value

    def write(self, dst, value):
        if dst in self.reg:
            self.reg[dst] = value
        else:
            _require(dst.startswith("dword ptr "))
            base, disp, index = self.address(dst[10:])
            _require(base[0] == "arg" and not index and disp % 4 == 0)
            self.mem[base, disp] = value

    def step(self, op, args):
        if op in ("nop", "cmp", "test", "clc", "stc", "cmc", "cld", "std"):
            return
        if op == "leave":
            self.step("mov", "esp, ebp")
            self.step("pop", "ebp")
            return
        if op == "push":
            _require(args not in _BYTE and not args.startswith("byte "))
            self.push(self.read(args))
            return
        if op == "pop":
            _require(args in _REGS and self.sp in self.stack)
            self.reg[args] = self.stack.pop(self.sp)
            self.sp += 4
            return
        dst, _, src = args.partition(", ")
        if dst == "esp" and op in ("mov", "lea", "add"):
            if op == "add":
                n = int(src, 0)
            elif op == "mov":
                base, offset = _ptr(self.read(src))
                _require(base == _STACK)
                n = offset - self.sp
            else:
                base, offset, index = self.address(src)
                _require(base == _STACK and index is None)
                n = offset - self.sp
            _require(n >= 0 and n % 4 == 0 and self.sp + n <= 0)
            for off in range(self.sp, self.sp + n, 4):
                self.stack.pop(off, None)
            self.sp += n
            return
        if op == "lea":
            base, off, index = self.address(src)
            _require(index is None and dst in self.reg)
            value = _address(base, off)
        elif dst in _REGS and (op in ("inc", "dec") or
                               (op in ("add", "sub") and _IMM.fullmatch(src))):
            delta = int(src, 0) if src else 1
            if op in ("dec", "sub"):
                delta = -delta
            base, off = _ptr(self.reg[dst], delta)
            value = _address(base, off)
        elif op in ("mov", "movzx"):
            _require((src in _BYTE or src.startswith("byte ")) == (op == "movzx"))
            value = self.read(src)
        elif op in ("xor", "sub") and dst == src and dst in _REGS:
            value = _ZERO
        elif op == "xor":
            value = _xor(self.read(dst), self.read(src))
        elif op in ("shr", "and"):
            n = int(src, 0)
            value = (_lane(self.read(dst), shift=n & 31) if op == "shr"
                     else _lane(self.read(dst), mask=n))
        elif op in ("ror", "rol"):
            word = self.read(dst)
            _require(word[0] in ("arg", "xor"))
            if word[0] == "xor":
                _require(all(x[0] in ("load", "arg") for x in word[1]))
            value = ("ror", word, (int(src, 0) * (1 if op == "ror" else -1)) % 32)
        else:
            raise _Unknown
        self.write(dst, value)

    def execute(self, image, target, ancestors=()):
        _require(len(ancestors) < 8 and target not in ancestors)
        body = image.body(target)
        _require(body and body[-1][1:] == ("ret", ""))
        self.steps += len(body)
        _require(self.steps <= 2048)
        saved = {r: self.reg[r] for r in _SAVED}
        sp = self.sp
        for pc, op, args in body[:-1]:
            if op == "call":
                self.push(("return", pc))
                self.execute(image, int(args, 0), ancestors + (target,))
                _require(self.stack.pop(self.sp) == ("return", pc))
                self.sp += 4
            else:
                self.step(op, args)
            _require(self.sp <= sp)
        _require(self.sp == sp and all(self.reg[r] == saved[r] for r in saved))


def _disjoint(tables, size):
    offsets = sorted(off for _, off in tables)
    return (len({base for base, _ in tables}) == 1
            and not any(overlaps(a, size, b, size) for a, b in zip(offsets, offsets[1:] + offsets[:1]))
            and (tables[0][0] != _ABS or 0 < offsets[0] <= offsets[-1] <= 2**32 - size))


def _positions(words):
    """Four words in a contiguous array or four distinct formal parameters."""
    slots = {}
    for word in words:
        if word[0] == "arg":
            base, off = _STACK, word[1]
        elif word[0] == "load" and word[1][0] == "arg":
            _, base, off = word
        else:
            raise _Unknown
        slots[word] = (base, off)
    _require(len(slots) == 4 and len({b for b, _ in slots.values()}) == 1)
    lo = min(v[1] for v in slots.values())
    result = {k: (x - lo) // 4 for k, (_, x) in slots.items()}
    _require(set(result.values()) == {0, 1, 2, 3})
    return result


def _aes(outputs):
    """Each key word combines one byte per lane from cyclically shifted sources."""
    _require(len(outputs) == 4)
    columns, by_lane = {}, {}
    for (base, off), value in outputs.items():
        parts = _terms(value)
        keys = [v for v in parts if v[0] == "load"]
        _require(len(keys) == 1 and len(parts) == 5 and keys[0] not in columns)
        cells = {}
        for term in parts - {keys[0]}:
            _require(term[0] == "lookup")
            _, table, (_, word, shift, mask), stride = term
            _require(mask == 255 and stride == 4 and shift in (0, 8, 16, 24))
            _require(by_lane.setdefault(shift, table) == table and shift not in cells)
            cells[shift] = word
        columns[keys[0]] = (base, off), cells
    key_order = _positions(columns)
    order = _positions(word for _, cells in columns.values() for word in cells.values())
    _require(_disjoint(list(by_lane.values()), 1024))
    outputs_by_key = [columns[k][0] for k in sorted(key_order, key=key_order.get)]
    _require(len({b for b, _ in outputs_by_key}) == 4 or
             (len({b for b, _ in outputs_by_key}) == 1 and
              [x - outputs_by_key[0][1] for b, x in outputs_by_key] == [0, 4, 8, 12]))
    key = next(iter(key_order))[1]
    _require(all((w if w[0] == "arg" else w[1]) != key for w in order))
    _require(any(all((bias + dc * key_order[key] + dr * (shift // 8)) % 4 == order[word]
                     for key, (_, cells) in columns.items() for shift, word in cells.items())
                 for bias in range(4) for dc in (-1, 1) for dr in (-1, 1)))
    return outputs_by_key, order, key_order, tuple(by_lane.values())


def _rotated(word):
    return word[1:] if word[0] == "ror" else (word, 0)


def _des(value):
    """The F result must consist entirely of two complete six-bit lane groups."""
    groups = defaultdict(set)
    tables, masks = [], set()
    for term in _terms(value):
        _require(term[0] == "lookup")
        _, table, (_, word, shift, mask), stride = term
        _require((mask, stride) in ((63, 4), (252, 1)))
        groups[word].add(shift)
        tables.append(table)
        masks.add(mask)
    _require(len(tables) == 8 and len(masks) == 1 and _disjoint(tables, 256))
    _require(len(groups) == 2 and all(x == {0, 8, 16, 24} for x in groups.values()))
    states, rotations, keys = set(), [], []
    for word in groups:
        mix, post = _rotated(word)
        _require(mix[0] == "xor" and len(mix[1]) == 2)
        left, right = sorted(mix[1], key=lambda x: x[0] == "load")
        state, pre = _rotated(left)
        _require(state[0] == "arg" and right[0] == "load" and right[1][0] == "arg")
        states.add(state)
        rotations.append(pre + post)
        keys.append(right)
    _require(len(states) == 1 and (rotations[0] - rotations[1]) % 32 in (4, 28))
    _require(keys[0][1] == keys[1][1] and abs(keys[0][2] - keys[1][2]) == 4)
    state = states.pop()
    table_arg = tables[0][0]
    key_arg = keys[0][1]
    _require(len({state, key_arg, table_arg}) == 3)
    return state, key_arg, table_arg, min(k[2] for k in keys), tables


def _arguments(image, pc):
    """Lift the contiguous argument setup, with formal registers at its boundary."""
    path = caller(image, image.blocks[pc][-1][0])
    _require(path and path[-1] == image.blocks[pc][-1])
    # Cutting the prefix at an unmodelled operation can make two aliases
    # appear independent. Use the complete witnessed setup or fail closed.
    state = _State()
    for _, op, args in path[:-1]:
        state.step(op, args)
    return state


def _arg(state, formal):
    offset = state.sp + formal[1] - 4
    _require(state.sp <= offset < 0 and offset in state.stack)
    return state.stack[offset]


def _buffer(value, delta=0, size=4):
    base, off = _ptr(value, delta)
    # Caller ESP at the start of argument setup is offset zero. Negative
    # slots belong to pushes, the return word or the callee's working frame.
    if base == _STACK:
        _require(0 <= off <= (1 << 31) - size)
    if base == _ABS:
        _require(0 < off <= (1 << 32) - size)
    return base, off


def _distinct_outputs(frame, layout):
    outputs, inputs, keys, tables = layout
    locations = [_buffer(_arg(frame, base), off) for base, off in outputs]
    _require(all(b == _STACK and x % 4 == 0 for b, x in locations) and len(set(locations)) == 4)
    key_slots = {_buffer(_arg(frame, base), off) for _, base, off in keys}
    table_slots = [_buffer(_arg(frame, base) if base != _ABS else _ABS, disp, 1024)
                   for base, disp in tables]

    def separate(slot, others, size=4):
        base, off = slot
        return all(other != base or not overlaps(off, 4, pos, size) for other, pos in others)

    _require(all(separate(slot, locations) for slot in key_slots))
    _require(all(separate(slot, table_slots, 1024) for slot in (*key_slots, *locations)))
    words = set()
    for word in inputs:
        if word[0] == "load":
            base, off = _buffer(_arg(frame, word[1]), word[2])
            _require(base == _STACK and separate((base, off), locations)
                     and separate((base, off), key_slots)
                     and separate((base, off), table_slots, 1024))
            words.add((base, off))
        else:
            value = _arg(frame, word)
            if value[0] == "arg":
                slot = (_STACK, value[1])
                _require(separate(slot, key_slots) and separate(slot, table_slots, 1024))
            words.add(value)
    _require(len(words) == 4)
    return True


def _returned(frame, tag):
    # Only callee-saved registers and the verified return value cross a call.
    for r in _REGS - _SAVED:
        frame.reg[r] = ("clobber", tag, r)
    frame.reg["eax"] = ("result", tag)


def _continuation(image, pc):
    """A call's return path must not start at a second entry."""
    nxt = pc + image.spans[pc].size
    ops = image.blocks.get(nxt)
    branches = getattr(image, "branches", ())
    _require(ops and not any(address in branches for address, _, _ in ops))
    if hasattr(image, "predecessor"):
        path = list(ops)
        while len(path) < 128:
            successor = nxt + image.spans[nxt].size
            if image.predecessor.get(successor) != nxt:
                break
            nxt = successor
            path.extend(image.blocks[nxt])
        ops = tuple(path)
    return nxt, ops


def _feedback(image, pc, target, frame, layout):
    state, key, table, first, lookup = layout
    a = _arg(frame, state)
    saved = {frame.reg[r] for r in _SAVED}
    _require(a in saved and all(t[0] == "reg" for t in _terms(a)))
    key_base, off = _buffer(_arg(frame, key), first, 16)
    tables = _arg(frame, table) if table != _ABS else None
    for _, displacement in lookup:
        base, start = _buffer(tables if tables is not None else _ABS, displacement, 256)
        _require(base != key_base or not overlaps(off, 16, start, 256))
    _returned(frame, 1)
    mid, ops = _continuation(image, pc)
    _require(ops[-1][1] == "call" and int(ops[-1][2], 0) == target)
    for _, op, args in ops[:-1]:
        frame.step(op, args)
    b = _arg(frame, state)
    _require(b[0] == "xor" and ("result", 1) in b[1])
    source = _xor(b, ("result", 1))
    _require(source in saved and source != a and all(t[0] == "reg" for t in _terms(source)))
    _require(key_base not in (_terms(a) | _terms(source)))
    _require(_buffer(_arg(frame, key), first, 8) == (key_base, _disp(key_base, off + 8)))
    _require(tables is None or _arg(frame, table) == tables)
    _returned(frame, 2)
    _, tail = _continuation(image, mid)
    for _, op, args in tail:
        frame.step(op, args)
        if op == "xor" and _xor(a, ("result", 2)) in frame.reg.values() and b in frame.reg.values():
            return True
    return False


def _connected(image, callers, layout, target, family):
    for pc in callers:
        try:
            state = _arguments(image, pc)
            if family == "AES":
                found = _distinct_outputs(state, layout)
            else:
                found = _feedback(image, pc, target, state, layout)
            if found:
                return image.blocks[pc][-1][0]
        except (_Unknown, ValueError):
            continue
    return None


def find(image):
    """Report complete family structures separately from incomplete caller links."""
    callers = defaultdict(list)
    for pc, ops in image.blocks.items():
        _, op, dst = ops[-1]
        if op == "call" and _IMM.fullmatch(dst):
            callers[int(dst, 0)].append(pc)
    for target in sorted(image.targets):
        try:
            state = _State()
            state.execute(image, target)
            if state.mem:
                layout = _aes(state.mem)
                family, rule = "AES", "crypto.aes_ttable"
                reason = "Four cyclic byte-lane columns, four disjoint word tables and four key-word XORs"
                link = "distinct caller output slots"
            else:
                layout = _des(state.reg["eax"])
                family, rule = "DES", "crypto.des_feistel_round"
                reason = "Eight six-bit word tables from two keyed mixes offset by four bits"
                link = "alternating caller Feistel updates and adjacent subkey pairs"
        except (_Unknown, ValueError):
            continue
        caller = _connected(image, callers[target], layout, target, family)
        status = "inferred" if caller is not None else "candidate"
        detail = link if caller is not None else "unverified " + link
        yield dict(family=family, rule=rule, pc=target, status=status,
                   evidence=f"{reason}, {detail} (code structure only, table contents unobserved)",
                   caller_pc=caller, table_contents="unobserved")
