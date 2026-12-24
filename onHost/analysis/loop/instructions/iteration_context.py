"""Find a nested, counted loop with an unambiguous preheader in two saved views."""
import operator
import re
from dataclasses import dataclass

from .. import loop_evidence as ev
from . import disasm, memory_model as mem


@dataclass(frozen=True)
class KnownBits:
    """Masks of bits that are forced to one and those that could be one."""
    must: int
    may: int

    @classmethod
    def unknown(cls, bits):
        return cls(0, (1 << bits) - 1)

    @classmethod
    def literal(cls, value, bits):
        word = mem.offset(value, bits)
        return cls(word, word)

    @property
    def integer(self):
        return self.must if self.must == self.may else None

    def slice(self, bits, shift=0):
        return KnownBits(mem.offset(self.must >> shift, bits), mem.offset(self.may >> shift, bits))

    def span(self, bits, signed=False):
        sign = 1 << (bits - 1)
        if not signed or not self.may & sign:
            return self.must, self.may
        if self.must & sign:
            return _signed(self.must, bits), _signed(self.may, bits)
        return self.must - sign, self.may - sign

    def intersect(self, other):
        return KnownBits(self.must & other.must, self.may & other.may)

    def union(self, other):
        return KnownBits(self.must | other.must, self.may | other.may)

    def xor(self, other):
        return KnownBits((self.must & ~other.may) | (other.must & ~self.may),
                         (self.may & ~other.must) | (other.may & ~self.must))

    def add(self, other, bits=32):
        # Carry into a bit is monotone in both lower portions.
        carry = KnownBits((self.must + other.must) ^ self.must ^ other.must,
                          (self.may + other.may) ^ self.may ^ other.may)
        return self.xor(other).xor(carry).slice(bits)

    def sub(self, other, bits=32):
        borrow = KnownBits((self.may - other.must) ^ self.may ^ other.must,
                           (self.must - other.may) ^ self.must ^ other.may)
        return self.xor(other).xor(borrow).slice(bits)

    def mul(self, other, bits=32):
        """Enclose the low word of a product, including partially known factors."""
        def rank(v):
            return (v.may ^ v.must).bit_count(), v.may.bit_count(), v.may, v.must

        multiplier, word = sorted((self.slice(bits), other.slice(bits)), key=rank)
        if multiplier.integer is not None and word.integer is not None:
            return KnownBits.literal(multiplier.integer * word.integer, bits)
        result = KnownBits.literal(0, bits)
        remaining = multiplier.may
        while remaining:
            bit = remaining & -remaining
            row = word.shift(bit.bit_length() - 1, bits)
            if not multiplier.must & bit:
                # The entire row can also be zero.
                row = KnownBits(0, row.may)
            result = result.add(row, bits)
            if result == KnownBits.unknown(bits):
                break
            remaining ^= bit
        return result

    def neutral_low(self, op, mask):
        """Does this right operand preserve every bit of a low-bit projection?"""
        if mask <= 0 or mask & (mask + 1):
            return False
        if op == "and":
            return self.must & mask == mask
        if op in ("add", "sub", "or", "xor"):
            return self.may & mask == 0
        if op in ("mul", "imul"):
            return self.must & mask == self.may & mask == 1
        return False

    def shift(self, count, bits=32):
        if count < 0:
            return self.slice(bits).slice(bits, -count)
        return KnownBits(self.must << count, self.may << count).slice(bits)

    def rotate(self, count, bits=32):
        count %= bits
        return self.shift(count, bits).union(self.shift(count - bits, bits))


@dataclass(frozen=True)
class Iteration:
    initial: tuple
    body: tuple
    cursor: str
    stride: int
    inner_id: int
    guard: str
    latch: str

    def bounds(self, read):
        """Reject a provably skipped loop or impossible first backedge."""
        if self.guard:
            _, op, args = self.initial[-1]
            left, _, right = args.partition(", ")
            width = mem.width(left)
            if not width or op not in ("cmp", "test"):
                raise ValueError("unresolved entry condition")
            bits = width * 8
            a, source = read(left, bits)
            b, other = read(right, bits)
            if op == "test":
                a, b = a.intersect(b), KnownBits.literal(0, bits)
            elif left == right or (source is not None and source == other):
                a = b = KnownBits.literal(0, bits)
            if _taken(self.guard, a, b, bits):
                raise ValueError("preheader skips body")
        bits = mem.width(self.cursor) * 8
        start, origin = read(self.cursor, bits)
        stop, limit = read(self.body[-1][2].partition(", ")[2], bits)
        if _taken(self.latch, start, stop, bits, self.stride,
                  same=origin is not None and origin == limit) is False:
            raise ValueError("no second iteration")
        start, stop = start.integer, stop.integer
        if start is None or stop is None:
            return None
        if self.latch in ("jl", "jg"):
            start, stop = _signed(start, bits), _signed(stop, bits)
        if (stop - start) * self.stride <= 0:
            raise ValueError("cursor wraps around")
        return min(start, stop), max(start, stop)


def _signed(value, bits):
    sign = 1 << (bits-1)
    return mem.offset(value + sign, bits) - sign


_ORDER = {"jb": operator.lt, "ja": operator.gt, "jbe": operator.le, "jae": operator.ge,
          "jl": operator.lt, "jg": operator.gt, "jle": operator.le, "jge": operator.ge}


def _taken(jump, a, b, bits, stride=0, *, same=False):
    """Only decide when every value consistent with both operands agrees."""
    if jump in ("je", "jz", "jne", "jnz"):
        difference = a.xor(b)
        if not difference.must and difference.may:
            return None
        return bool(difference.must) == (jump in ("jne", "jnz"))
    if jump not in _ORDER:
        raise ValueError("unsupported condition")
    signed = jump in ("jl", "jg", "jle", "jge")
    left = a.span(bits, signed)
    right = b.span(bits, signed)
    if stride:
        convert = _signed if signed else mem.offset
        advanced = tuple(value + stride for value in left)
        left = tuple(convert(value, bits) for value in advanced)
        if same and left == advanced:
            return _ORDER[jump](stride, 0)
        if left[0] > left[1]:  # The translated interval crosses the machine boundary.
            left = KnownBits.unknown(bits).span(bits, signed)
    outcomes = {_ORDER[jump](x, y) for x in left for y in right}
    return outcomes.pop() if len(outcomes) == 1 else None


def _transfer(op):
    return disasm.BLOCK_END.match(ev.control_op(op)) or op in ev._RETURN or op == "xbegin"


def _induction(body):
    """Accept a bottom test with one direct, monotonic update of its counter."""
    if len(body) < 4 or body[-2][1] != "cmp":
        return
    reg, _, limit = body[-2][2].partition(", ")
    ref = mem.register(reg)
    if not ref or ref[0] == "rsp" or ref[1] < 32:
        return
    sign = {"jb": 1, "jl": 1, "ja": -1, "jg": -1}.get(body[-1][1])
    if not sign:
        return
    updates, spills, reads = [], [], []
    for pc, op, text in body[:-2]:
        if op in mem.FLAGS_ONLY:
            continue
        dst, _, src = text.partition(", ")
        target = mem.register(dst)
        if target and target[0] == ref[0]:
            if dst != reg:
                return
            if op == "lea":
                slot = mem.parse_address(src, lambda name: name, ref[1], lambda _: None)
                if slot[:3] != (reg, None, 1):
                    return
                updates.append(_signed(slot[3], ref[1]))
            elif op in ("inc", "dec", "add", "sub"):
                delta = 1 if op in ("inc", "dec") else ev._number(src)
                updates.append(_signed(delta if op in ("inc", "add") else -delta, ref[1]))
            else:
                return
        if target and (target[0] == "rsp" or
                       (mem.register(limit) and mem.register(limit)[0] == target[0])):
            return
        if slot := mem.frame_slot(dst):
            if op != "mov" or slot[0] not in ("esp", "rsp"):
                return
            spills.append((pc, slot))
        if slot := mem.frame_slot(src):
            reads.append(slot)
    bound = mem.frame_slot(limit)
    if bound:
        reads.append(bound)
    if not (mem.register(limit) or (bound and bound[0] in ("esp", "rsp"))
            or re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", limit)):
        return
    # Only drop write-only stack spills separated from all frame reads.
    if any(other != frame or mem.overlaps(off, size, at, n, mem.register(frame)[1])
           for _, (frame, off, size) in spills for other, at, n in reads):
        return
    if len(updates) == 1 and 0 < updates[0] * sign < (1 << (ref[1] - 1)):
        return reg, updates[0], {pc for pc, _ in spills}


def nested(loop, peers):
    """The outer view supplies definitions. The inner view confirms the exact backedge."""
    if not loop or not peers or not (scope := ev.capture_scope(loop)):
        return
    raw = loop["_snapshot_bytes"]
    ops = loop["_disasm"]["instructions"]
    if len(ops) > 1024 or list(ev._cycle(loop)) != list(ops):
        return
    if ev._number(ops[-1][2]) != ops[0][0]:
        return
    positions = {x[0]: i for i, x in enumerate(ops)}
    for lid, inner in peers:
        start, end = inner.get("header_int"), inner.get("backedge_int")
        i, j = positions.get(start), positions.get(end)
        if (i is None or j is None or not 0 < i < j < len(ops)-1
                or ev.capture_scope(inner) != scope):
            continue
        offset = start - loop["header_int"]
        data = inner.get("_snapshot_bytes")
        if (not data or inner["loop_end_int"] != ops[j+1][0] or len(data) != ops[j+1][0]-start
                or raw[offset:offset+len(data)] != data):
            continue
        body = ops[i:j+1]
        if (list(ev._cycle(inner)) != list(body) or ev._number(body[-1][2]) != start
                or any(_transfer(op) for _, op, _ in body[:-1])):
            continue
        # Allow only a direct skip of the whole inner loop. No alternate incoming edge.
        pre, guard = ops[:i], ""
        if (pre[-1][1].startswith("j") and pre[-1][1] != "jmp"
                and ev._number(pre[-1][2]) == ops[j+1][0]):
            guard, pre = pre[-1][1], pre[:-1]
        if not pre or any(_transfer(op) for _, op, _ in [*pre, *ops[j+1:-1]]):
            continue
        try:
            cursor = _induction(body)
        except ValueError:
            continue
        if cursor:
            reg, step, spills = cursor
            if spills and any(re.search(r"\b[er]sp\b", arg) and not mem.frame_slot(arg)
                              for _, _, text in (*pre, *body) for arg in text.split(", ")):
                continue
            kept = tuple(row for row in body[:-1] if row[0] not in spills)
            yield Iteration(tuple(pre), kept, reg, step, lid, guard, body[-1][1])
