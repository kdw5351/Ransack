"""Scalar definitions, partial registers and versioned memory for a decoded path."""
from __future__ import annotations

from dataclasses import dataclass
import re

from . import affine, memory_model as mem
from .iteration_context import KnownBits


# Operations with a known write footprint but no modelled expression.
_DEST_ONLY = {
    "adc", "sbb", "shrd", "shld", "rcl", "rcr",
    "movbe", "bsf", "bsr", "popcnt", "tzcnt", "lzcnt", "rorx",
    "bts", "btr", "btc", "movd", "movq", "movnti", "movdqa", "movdqu", "movups",
    "movaps", "movapd", "movupd", "pmovmskb", "movmskps", "movmskpd",
}
_NO_INTEGER_WRITE = {
    "bt", "lfence", "sfence", "mfence", "endbr32", "endbr64", "vzeroupper", "vzeroall",
    "ptest", "comiss", "comisd", "ucomiss", "ucomisd", "pcmpistrm", "pcmpestrm",
}


@dataclass(eq=False, frozen=True)
class Value:
    kind: str
    width: int
    args: tuple
    facts: KnownBits


def literal(size, n):
    facts = KnownBits.literal(n, size * 8)
    return Value("literal", size, (facts.integer,), facts)


def node(kind, size, args=(), facts=None):
    facts = facts or KnownBits.unknown(size * 8)
    if facts.integer is not None:
        return literal(size, facts.integer)
    return Value(kind, size, args, facts)


def same(a, b):
    return a is b or (a.width == b.width and a.kind == b.kind == "literal" and a.args == b.args)


def fits_unsigned(value, size):
    """Prove a width bound from all represented values, not the register name."""
    return isinstance(value, Value) and value.facts.may < 1 << (size * 8)


def low(value):
    """Definition supplying the low byte, independent of upper lanes."""
    fixed = value.facts.slice(8).integer
    if fixed is not None:
        return literal(1, fixed)
    while value.kind in ("low", "extend", "signed", "merge", "pieces"):
        value = value.args[1] if value.kind == "merge" and value.args[2] else value.args[0]
    return value


def may_overlap(cell, width, other, size, bits):
    if cell is None or other is None:
        return True
    if not mem.same_terms(cell, other) and affine.terms(cell, bits) != affine.terms(other, bits):
        return True
    return mem.overlaps(cell[3], width, other[3], size, bits)


def separate_origin(cell, root, bits):
    """Require distinct, traceable pointer origins for a possible output stream."""
    origins = {v for v, _ in affine.parts(root)}
    terms = affine.terms(cell, bits)
    return bool(terms) and all(v.kind in ("input", "load") and v not in origins for v, _ in terms)


class ScalarFlow:
    def __init__(self, bits):
        self.bits = bits
        self.regs = {}
        self.whole = {}
        self.slices = {}
        self.addresses = {}
        self.expressions = {}
        self.terms = {}
        self.loads = {}
        self.input_bytes = {}
        self.read_ranges = {}
        self.origins = {}
        self.written_bytes = {}
        self.writes = []

    def reset_loads(self):
        """Do not equate unresolved reads across a symbolic loop edge."""
        self.loads.clear()
        self.input_bytes.clear()

    def read_range(self, origins, cell, version, view):
        """Canonicalize a byte sequence, even across partial overwrites."""
        if origins in self.read_ranges:
            return self.read_ranges[origins]
        value, start = origins[0]
        if value is not None and all(src is value and pos == start + i
                                     for i, (src, pos) in enumerate(origins)):
            return self.part(value, len(origins), start)
        if all(src is None for src, _ in origins):
            result = node("load", len(origins), (cell, version, view))
        else:
            pieces = []
            for i, (src, pos) in enumerate(origins):
                if src is not None:
                    pieces.append(self.part(src, 1, pos))
                else:
                    address = (*cell[:3], mem.offset(cell[3] + i, self.bits))
                    at = (*view[:3], mem.offset(view[3] + i, self.bits))
                    pieces.append(self.read_range((origins[i],), address, version, at))
            result = self.combine(pieces)
        self.read_ranges[origins] = result
        self.origins[result] = origins, cell, version, view
        return result

    def part(self, value, size, offset=0):
        """Follow a byte range through writes that cover it or leave it intact."""
        while True:
            if not offset and value.width == size:
                return value
            if value in self.origins and offset + size <= value.width:
                origins, cell, version, view = self.origins[value]
                if offset:
                    cell = (*cell[:3], mem.offset(cell[3] + offset, self.bits))
                    view = (*view[:3], mem.offset(view[3] + offset, self.bits))
                return self.read_range(origins[offset:offset + size], cell, version, view)
            if value.kind == "merge":
                piece, prior, start = value.args
                if start <= offset and offset + size <= start + piece.width:
                    value, offset = piece, offset - start
                    continue
                if offset + size <= start or start + piece.width <= offset:
                    value = prior
                    continue
            elif value.kind == "extend" and not offset:
                value = value.args[0]
                continue
            elif value.kind in ("extend", "signed") and offset + size <= value.args[0].width:
                value = value.args[0]
                continue
            elif value.kind == "slice" and offset + size <= value.width:
                value, start = value.args
                offset += start
                continue
            elif value.kind == "low" and (offset + size <= value.width or fits_unsigned(value.args[0], value.width)):
                value = value.args[0]
                continue
            break
        key = value, size, offset
        if key not in self.slices:
            kind = "slice" if offset else "extend" if size > value.width else "low"
            self.slices[key] = node(kind, size, (value, offset), value.facts.slice(size*8, offset*8))
        return self.slices[key]

    def reg(self, name):
        root, bits = mem.register(name)
        if root not in self.regs:
            self.regs[root] = node("input", self.bits//8)
        return self.part(self.regs[root], bits//8, int(name.endswith("h")))

    def address(self, text, *, retain_index=False):
        def definition(v):
            if v.kind == "literal":
                return None, None, 1, v.args[0]
            if retain_index and fits_unsigned(v, 1):
                return None
            return self.addresses.get(v.args[0] if v.kind == "extend" else v)

        return affine.parse(text, self.reg, self.bits, definition,
                            prefer=lambda v: fits_unsigned(v, 1),
                            order=self.terms)

    @staticmethod
    def combine(pieces):
        if len(pieces) == 1:
            return pieces[0]
        must = sum(v.facts.must << (8*i) for i, v in enumerate(pieces))
        may = sum(v.facts.may << (8*i) for i, v in enumerate(pieces))
        return node("pieces", len(pieces), tuple(pieces), KnownBits(must, may))

    def load(self, cell, size, text):
        # A byte comes from a known write or a versioned external input.
        origins = tuple(self.written_bytes.get(k) or (None, self.input_bytes.setdefault(k, object()))
                        for k in mem.byte_keys(cell, size, self.bits))
        return self.read_range(origins, cell, len(self.writes), self.address(text, retain_index=True))

    def read(self, text, size):
        if mem.register(text):
            return self.reg(text)
        if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", text):
            return literal(size, int(text, 0))
        if not mem.width(text):
            raise ValueError
        address = text.partition(" ptr ")[2]
        cell = self.address(address)
        if (cell, size) not in self.loads:
            self.loads[cell, size] = self.load(cell, size, address)
        return self.loads[cell, size]

    def store(self, cell, size, value):
        # Only a still-current value at the same byte range proves a redundant store.
        if cell is not None:
            for (saved, width), original in self.loads.items():
                if width >= size and mem.same_terms(cell, saved):
                    delta = mem.offset(cell[3] - saved[3], self.bits)
                    if delta + size <= width and same(value, self.part(original, size, delta)):
                        return
        self.writes.append((cell, size, value if size > 1 else low(value)))
        for saved, width in list(self.loads):
            if may_overlap(cell, size, saved, width, self.bits):
                del self.loads[saved, width]
        for origins in (self.written_bytes, self.input_bytes):
            for address in list(origins):
                if may_overlap(cell, size, address, 1, self.bits):
                    del origins[address]
        if cell is not None:
            self.loads[cell, size] = value
            for i, address in enumerate(mem.byte_keys(cell, size, self.bits)):
                self.written_bytes[address] = value, i

    def write(self, dst, v):
        size = mem.width(dst)
        if v.width != size:
            raise ValueError
        reg = mem.register(dst)
        if not reg:
            self.store(self.address(dst.partition(" ptr ")[2]), size, v)
            return
        if size < 4:
            if same(self.reg(dst), v):
                return
            old = self.regs[reg[0]]
            whole = self.whole.setdefault(reg[0], old)
            offset = int(dst.endswith("h"))
            shift = 8 * offset
            keep = ~(((1 << (size*8)) - 1) << shift)
            facts = KnownBits((old.facts.must & keep) | (v.facts.must << shift),
                              (old.facts.may & keep) | (v.facts.may << shift))
            v = node("merge", old.width, (v, old, offset), facts)
            # Partial GPR writes touch at most the two low bytes.
            if all(same(self.part(v, 1, n), self.part(whole, 1, n)) for n in (0, 1)):
                v = whole
        elif size == 4 and self.bits == 64:
            old = self.regs.get(reg[0])
            if old and old.facts.may < 1 << 32 and same(v, self.part(old, size)):
                return
            v = self.part(v, 8)
        if size >= 4:
            self.whole.pop(reg[0], None)
        self.regs[reg[0]] = v

    def intact(self, first, second, width, start, stop):
        """Check for possibly overlapping stores between two load versions."""
        for pos in range(min(start, stop), max(start, stop)):
            cell, size, _ = self.writes[pos]
            if (may_overlap(cell, size, first, width, self.bits)
                    or may_overlap(cell, size, second, width, self.bits)):
                return False
        return True

    def record_address(self, result, x, y, scale, delta=0):
        """A narrow calculation distributes over widening only if it cannot wrap."""
        if result.kind == "literal" or result.width * 8 > self.bits:
            return
        if result.width * 8 < self.bits:
            lo = hi = delta
            for source, factor in ((x, 1), (y, scale)):
                if source is not None:
                    a, b = source.facts.must * factor, source.facts.may * factor
                    lo += min(a, b)
                    hi += max(a, b)
            if lo < 0 or hi >= 1 << (result.width * 8):
                return
            if x is not None:
                x = self.part(x, self.bits // 8)
            if y is not None:
                y = self.part(y, self.bits // 8)
        self.addresses[result] = x, y, scale, delta

    def expression(self, op, width, args, facts=None):
        """Value-number pure operations. Inputs, loads and clobbers keep their versions."""
        if facts is not None and facts.integer is not None:
            return literal(width, facts.integer)
        terms = tuple((v.width, v.args[0]) if isinstance(v, Value) and v.kind == "literal" else v
                      for v in args)
        if op in ("add", "and", "or", "xor", "imul"):
            terms = frozenset(terms)
        key = op, width, terms
        if key not in self.expressions:
            self.expressions[key] = node(op, width, args, facts)
        return self.expressions[key]

    def binary(self, op, x, y):
        size, bits = x.width, x.width * 8
        a, b = x.facts, y.facts
        if same(x, y):
            if op in ("and", "or"):
                return x
            if op in ("xor", "sub"):
                return literal(size, 0)
        for derived, original in ((x, y), (y, x)):
            if derived.kind in ("not", "neg") and same(derived.args[0], original):
                if derived.kind == "not" and op in ("and", "or", "xor", "add"):
                    return literal(size, 0 if op == "and" else -1)
                if derived.kind == "neg" and op == "add":
                    return literal(size, 0)
        if op == "xor":
            for outer, other in ((x, y), (y, x)):
                if outer.kind == "xor":
                    left, right = outer.args
                    if same(left, other):
                        return right
                    if same(right, other):
                        return left
        if op in ("and", "or", "xor", "add", "imul") and a.integer is not None and b.integer is None:
            return self.binary(op, y, x)
        if b.integer is not None:
            n = b.integer
            forced = mem.forced_value(op, n, bits)
            if forced is not None:
                return literal(size, forced)
            if mem.neutral(op, size, n):
                return x
            if op == "imul" and n == 1:
                return x
            if op == "imul" and n == (1 << bits) - 1:
                return self.unary("neg", x)
            if op == "imul" and n == 2:
                return self.binary("add", x, x)
            # A disjoint bit field cannot generate a carry or toggle an existing bit.
            if op in ("or", "xor") and not (a.may & n):
                return self.binary("add", x, y)
            if op == "and" and n in (0xff, 0xffff, 0xffffffff):
                return self.part(self.part(x, n.bit_length() // 8), size)
            if op in ("shl", "sal", "shr", "sar"):
                n %= 64 if bits == 64 else 32
                if op == "shr":
                    return self.expression(op, size, (x, n), a.shift(-n, bits))
                if op == "sar":
                    sign = 1 << (bits - 1)

                    def shift(v):
                        return mem.offset(((v ^ sign) - sign) >> n, bits)

                    return self.expression(op, size, (x, n), KnownBits(shift(a.must), shift(a.may)))
                if n == 1:
                    return self.binary("add", x, x)
                out = self.expression("shl", size, (x, n), a.shift(n, bits))
                self.record_address(out, None, x, 1 << n)
                return out
        if op in ("shl", "sal", "shr", "sar") and a.integer == 0:
            return x
        if op == "sar" and a.integer == (1 << bits) - 1:
            return x
        if op == "add":
            facts = a.shift(1, bits) if x is y else a.add(b, bits)
        elif op == "sub":
            facts = a.sub(b, bits)
        elif op == "and":
            facts = a.intersect(b)
        elif op == "or":
            facts = a.union(b)
        elif op == "xor":
            facts = a.xor(b)
        elif op == "imul":
            facts = a.mul(b, bits)
        else:
            facts = None
        out = self.expression(op, size, (x, y), facts)
        if op in ("add", "sub"):
            sign = 1 if op == "add" else -1
            if b.integer is None:
                self.record_address(out, x, y, sign)
            else:
                self.record_address(out, x, None, 1, sign * b.integer)
        elif op == "imul" and b.integer is not None:
            self.record_address(out, None, x, b.integer)
        return out

    def lea(self, text, size):
        base, index, scale, disp = mem.parse_address(text, self.reg, self.bits, lambda _: None)
        terms = []
        if base:
            terms.append(self.part(base, size))
        if index:
            term = self.part(index, size)
            # The effective coefficient can include a matching base (e.g. 1+2).
            while scale:
                if scale & 1:
                    terms.append(term)
                scale //= 2
                if scale:
                    term = self.binary("add", term, term)
        if disp or not terms:
            terms.append(literal(size, disp))
        result = terms[0]
        for term in terms[1:]:
            result = self.binary("add", result, term)
        return result

    def count_source(self, value, width):
        """Resolve each retained operand at the consumed byte's identity."""
        mask = width * 8 - 1
        while True:
            value = low(self.part(value, 1))
            if value.kind not in ("and", "or", "xor", "add", "sub", "imul"):
                return value
            x, y = value.args
            if y.facts.neutral_low(value.kind, mask):
                value = x
            elif value.kind != "sub" and x.facts.neutral_low(value.kind, mask):
                value = y
            else:
                return value

    def rotate(self, op, value, src):
        size = value.width
        bits = size * 8
        if value.facts.integer in (0, (1 << bits) - 1):
            return value
        if src == "cl":
            return self.expression(op, size, (value, self.count_source(self.reg(src), size)))
        n = int(src, 0)
        n = (n if op == "rol" else -n) % bits
        if value.kind == "rotate":
            value, previous = value.args
            n = (n + previous) % bits
        return self.expression("rotate", size, (value, n), value.facts.rotate(n, bits)) if n else value

    def unary(self, op, value):
        if value.kind == op:
            return value.args[0]
        bits = value.width * 8
        facts = value.facts
        if op == "not":
            mask = (1 << bits) - 1
            result = KnownBits(mask ^ facts.may, mask ^ facts.must)
        elif op == "neg":
            result = KnownBits.literal(0, bits).sub(facts, bits)
        else:
            def swap(v):
                return int.from_bytes(v.to_bytes(value.width, "little"), "big")
            result = KnownBits(swap(facts.must), swap(facts.may))
        return self.expression(op, value.width, (value,), result)

    def clobber(self, dst):
        """Retire the written value, keeping existing copies in other locations."""
        size = mem.width(dst)
        if not size:
            raise ValueError
        unknown = node("opaque", size)
        if mem.register(dst):
            self.write(dst, unknown)
            return
        try:
            cell = self.address(dst.partition(" ptr ")[2])
        except ValueError:
            cell = None
        self.store(cell, size, unknown)

    def bit_store(self, dst, src):
        """A register index can select a different word in a memory bit string."""
        size = mem.width(dst)
        bit = self.reg(src)
        if bit.kind != "literal":
            self.store(None, size, node("opaque", size))
            return
        width = bit.width * 8
        sign = 1 << (width - 1)
        index = (mem.offset(bit.args[0], width) ^ sign) - sign
        addr = self.address(dst.partition(" ptr ")[2])
        off = addr[3] + (index // (size * 8)) * size
        self.store((*addr[:3], mem.offset(off, self.bits)), size, node("opaque", size))

    def effects(self, op, dst, src):
        """Apply known explicit and implicit writes. Unknown effects remain barriers."""
        plain = op.removeprefix("v")
        if plain in _NO_INTEGER_WRITE or op.startswith("prefetch"):
            return True
        if mem.vector_to_gpr(op, dst, src):
            self.clobber(dst)
            return True
        if plain in ("pcmpistri", "pcmpestri"):
            self.clobber("ecx")
        elif op in ("mul", "div", "idiv", "imul") and not src:
            size = mem.width(dst)
            if size == 1:
                self.clobber("ax")
            elif size in (2, 4, 8):
                for reg in {2: ("ax", "dx"), 4: ("eax", "edx"), 8: ("rax", "rdx")}[size]:
                    self.clobber(reg)
            else:
                raise ValueError
        elif op in ("cmpxchg8b", "cmpxchg16b"):
            self.clobber(dst)
            self.clobber("rax" if op == "cmpxchg16b" else "eax")
            self.clobber("rdx" if op == "cmpxchg16b" else "edx")
        elif op in ("xadd", "cmpxchg"):
            self.clobber(dst)
            if op == "xadd":
                self.clobber(src)
            else:
                accumulator = {1: "al", 2: "ax", 4: "eax", 8: "rax"}.get(mem.width(dst))
                if not accumulator:
                    raise ValueError
                self.clobber(accumulator)
        elif op in ("bts", "btr", "btc") and " ptr " in dst and mem.register(src):
            self.bit_store(dst, src)
        elif plain in _DEST_ONLY or op.startswith(("set", "cmov")):
            if not re.fullmatch(r"[xyz]mm\d+", dst):
                self.clobber(dst)
        else:
            return False
        return True

    def step(self, op, args):
        if op in mem.FLAGS_ONLY or mem.vector_only(op, args):
            return
        op = op.removeprefix("lock ")
        dst, _, src = args.partition(", ")
        size = mem.width(dst)
        if size and src == "cl" and op in ("ror", "rol", "rcl", "rcr", "shl", "sal", "shr", "sar"):
            k = 6 if size == 8 else 5
            if op in ("rol", "ror"):
                k = (size * 8 - 1).bit_length()
            count = self.reg(src).facts.slice(k).integer
            if count is not None:
                src = str(count)
        if mem.identity(op, dst, src):
            # A dword identity in long mode still clears the high half.
            if self.bits == 64 and size == 4 and mem.register(dst):
                self.write(dst, self.reg(dst))
            return
        if op.startswith("cmov") and mem.register(src) and same(self.reg(dst), self.reg(src)):
            self.write(dst, self.reg(dst))
            return
        if self.effects(op, dst, src):
            return
        if size not in (1, 2, 4, 8):
            raise ValueError
        if op == "xchg":
            if size != mem.width(src):
                raise ValueError
            if mem.register(src):
                dst, src = src, dst
            if not mem.register(dst):
                raise ValueError
            try:
                out = self.read(src, size)
                self.write(src, self.reg(dst))
                self.write(dst, out)
            except ValueError:
                self.clobber(src)
                self.clobber(dst)
            return
        if op not in {"not", "neg", "bswap", "lea", "mov", "movzx", "movsx", "movsxd", "movabs",
                      "rol", "ror", "inc", "dec", "add", "sub", "xor", "or", "and", "imul",
                      "shl", "sal", "shr", "sar"}:
            raise ValueError
        try:
            self.assign(op, dst, src, size)
        except ValueError:
            # A known destination with an unresolvable input is a local kill.
            self.clobber(dst)

    def assign(self, op, dst, src, size):
        if op == "lea":
            out = self.lea(src, size)
        elif op in ("mov", "movzx", "movabs"):
            out = self.part(self.read(src, mem.width(src) or size), size)
        elif op in ("movsx", "movsxd"):
            value = self.read(src, mem.width(src) or size)
            sign = 1 << (value.width * 8 - 1)

            def extend(n):
                return mem.offset((n ^ sign) - sign, size * 8)

            if value.facts.may < sign:
                out = self.part(value, size)
            else:
                out = self.expression("signed", size, (value,), KnownBits(extend(value.facts.must), extend(value.facts.may)))
        elif op in ("rol", "ror"):
            out = self.rotate(op, self.read(dst, size), src)
        elif op in ("not", "neg", "bswap"):
            out = self.unary(op, self.read(dst, size))
        else:
            left = dst
            if op in ("inc", "dec"):
                op, src = ("add" if op == "inc" else "sub"), "1"
            elif op == "imul" and ", " in src:
                left, src = src.split(", ", 1)
            x, y = self.read(left, size), self.read(src, size)
            out = self.binary(op, x, y)
        self.write(dst, out)
        if op in ("add", "xor") and out.kind == op and out.args in ((x, y), (y, x)):
            self.observe(out)

    def observe(self, result):
        """Consume a new data-flow definition in a structural verifier."""
