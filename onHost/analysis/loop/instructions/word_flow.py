"""Word definitions for indexed storage and loop-carried recurrences."""
import re

from . import memory_model as mem
from .iteration_context import KnownBits

_FLOW = {"add", "sub", "xor", "and", "shl", "sal", "shr", "sar"}
_IMM = re.compile(r"-?(?:0x[0-9a-f]+|\d+)")


class Unsupported(ValueError):
    """The current path cannot establish a complete word definition."""


def pairs(nodes, i, kind):
    if nodes[i][0] != kind:
        return ()
    _, a, b = nodes[i]
    if kind in ("add", "xor", "and", "or", "mul"):
        return (a, b), (b, a)
    return ((a, b),)


def _reg(name):
    result = mem.register(name)
    if not result or result[1] < 16:
        raise Unsupported
    return result


def _full(name):
    return (mem.width(name) or 0) >= 4 and mem.register(name) is not None


class WordGraph:
    def __init__(self, bits, address_bits):
        self.bits = bits
        self.address_bits = address_bits
        self.mask = (1 << bits) - 1
        self.nodes = []
        self.addresses = {}
        self.wide = set()

    def node(self, *args):
        self.nodes.append(args)
        return len(self.nodes) - 1

    def address(self, text):
        return mem.parse_address(text, self.pointer, self.address_bits, self.addresses.get)

    def operands(self, op, text):
        if op in mem.FLAGS_ONLY or mem.vector_only(op, text):
            return None
        dst, _, src = text.partition(", ")
        if mem.identity(op, dst, src):
            if self.address_bits == 64 and mem.register(dst) and mem.width(dst) == 4:
                self.truncate(dst)
            return None
        return dst, src

    def immediate(self, text):
        return self.node("imm", int(text, 0) & self.mask)

    def shift(self, op, word, raw, width):
        if not _IMM.fullmatch(raw):
            raise Unsupported
        n = int(raw, 0) % (64 if width == 64 else 32)
        if not n:
            return word
        op = "shl" if op == "sal" else op
        result = self.node(op, word, n)
        if op == "shl" and width == self.address_bits:
            self.addresses[result] = None, word, 1 << n, 0
        return result

    def arithmetic_address(self, result, op, left, right, src, width):
        if width != self.address_bits:
            return
        if op in ("add", "sub") and _IMM.fullmatch(src):
            self.addresses[result] = left, None, 1, int(src, 0) * (1 if op == "add" else -1)
        elif op == "add" and self.nodes[right][0] != "imm":
            self.addresses[result] = left, right, 1, 0


class IndexedFlow(WordGraph):
    """Value definitions and exact dword cells for one straight-line region."""

    def __init__(self, bits):
        super().__init__(32, bits)
        self.regs = {}
        self.cells = {}
        self.stores = {}
        self.ptrs = {}
        self.narrowed = {}
        self.clobbered = set()
        self.previous_updates = None
        self.positions = None
        self.prior_writes = None
        self.iteration_writes = None
        self._facts = []
        self.known_bytes = {}
        self.loaded_bits = {}

    def node(self, *args, width=32):
        # Width belongs to the defining instruction. A copy may project the
        # result, but must not change the arithmetic of an existing definition.
        index = super().node(*args)
        if width > self.bits:
            self.wide.add(index)
        return index

    def address(self, text):
        def definition(i):
            fixed = self.facts(i).integer
            if fixed is not None:
                return None, None, 1, fixed
            return self.addresses.get(i)

        return mem.parse_address(text, self.pointer, self.address_bits, definition)

    def truncate(self, dst):
        self.store(dst, self.reg(dst), None)

    def _evaluate(self, index):
        op, a, *args = self.nodes[index]
        width = self.address_bits if index in self.wide else self.bits
        if op == "imm":
            return KnownBits.literal(a, width)
        if op in ("load", "pointer"):
            return self.loaded_bits.get(index, KnownBits.unknown(width))
        if op == "byte":
            return self._facts[a].slice(8, args[0] * 8)
        if op == "low":
            return self._facts[a].slice(self.bits)
        if op == "address":
            base, sub, scale, disp = a
            result = KnownBits.literal(disp, width)
            if base is not None:
                result = result.add(self._facts[base], width)
            if sub is not None:
                if scale <= 0 or scale & (scale - 1):
                    return KnownBits.unknown(width)
                result = result.add(self._facts[sub].shift(scale.bit_length() - 1, width), width)
            return result
        if op in ("add", "sub", "xor", "and", "or"):
            method = {"add": KnownBits.add, "sub": KnownBits.sub,
                      "xor": KnownBits.xor, "and": KnownBits.intersect,
                      "or": KnownBits.union}[op]
            return method(self._facts[a], self._facts[args[0]]).slice(self.bits)
        if op in ("shl", "shr"):
            return self._facts[a].slice(self.bits).shift(args[0] if op == "shl" else -args[0])
        if op == "rol":
            return self._facts[a].slice(self.bits).rotate(args[0], self.bits)
        if op == "bswap":
            bits = self._facts[a].slice(self.bits)
            return KnownBits(*(int.from_bytes(n.to_bytes(4, "little"), "big")
                               for n in (bits.must, bits.may)))
        return KnownBits.unknown(width)

    def facts(self, i):
        while len(self._facts) <= i:
            self._facts.append(self._evaluate(len(self._facts)))
        return self._facts[i]

    def arithmetic_address(self, result, op, left, right, src, width):
        if result in (left, right) or op not in ("add", "sub"):
            return
        if width == self.address_bits:
            super().arithmetic_address(result, op, left, right, src, width)
            return
        # Pull a displacement through zero extension only if the wrap count
        # is the same for every possible narrow operand.
        for source, constant in pairs(self.nodes, result, op):
            amount = self.facts(constant).slice(width).integer
            bounds = self.facts(source)
            if amount is None or bounds.may > self.mask:
                continue
            delta = amount if op == "add" else -amount
            modulus = 1 << width
            lo = (bounds.must + delta) // modulus
            hi = (bounds.may + delta) // modulus
            if lo == hi:
                self.addresses[result] = source, None, 1, delta - lo * modulus
                break

    def guard_value(self, operand, bits):
        """Return bit constraints and the exact slice of a shared definition."""
        if _IMM.fullmatch(operand):
            return KnownBits.literal(int(operand, 0), bits), None
        shift = 0
        if reg := mem.register(operand):
            i = self.regs.get(reg[0])
            if reg[1] == 64:
                i = self.ptrs.get(reg[0], i)
            if i is None or reg[0] in self.clobbered:
                return KnownBits.unknown(bits), None
            shift = 8 if operand.endswith("h") else 0
        elif operand.startswith("dword ptr "):
            i = self.read(operand)
        else:
            return KnownBits.unknown(bits), None
        return self.facts(i).slice(bits, shift), (i, shift)

    def operands(self, op, text):
        pair = super().operands(op, text)
        if not pair:
            return None
        dst, src = pair
        if mem.vector_to_gpr(op, dst, src):
            self.clobbered.add(mem.register(dst)[0])
            return None
        size = mem.width(dst)
        if size in (1, 2, 4, 8) and mem.register(src) and op in ("add", "sub", "xor", "and", "or"):
            value = self.guard_value(src, size * 8)[0].integer
            if value is not None and mem.neutral(op, size, value):
                if self.address_bits == 64 and size == 4 and mem.register(dst):
                    self.truncate(dst)
                return None
        return pair

    @classmethod
    def carried(cls, bits, cycle):
        """Compute an indexed update after one complete loop-carried transfer."""
        frame = cls(bits)
        for pc, op, text in cycle.initial:
            frame.apply(pc, op, text)
        stack = frame.pointer("esp" if bits == 32 else "rsp")
        if any(cell[:2] != (stack, None) for cell in frame.stores):
            raise Unsupported
        frame.stores.clear()
        frame.positions = cycle.bounds(frame.guard_value)
        # The initial value constrains entry, not every iteration. Keep the
        # position symbolic while checking the transfer between two iterations.
        _, width = frame.register(cycle.cursor)
        initial = frame.reg(cycle.cursor)
        frame.store(cycle.cursor, frame.node("induction", initial, width=width), None)
        origin = frame.pointer(cycle.cursor)
        frame.iteration_writes = []
        for pc, op, text in cycle.body:
            frame.apply(pc, op, text)
        cursor = frame.pointer(cycle.cursor)
        if not frame.stores or any(stack in cell[:2] for cell in frame.iteration_writes):
            raise Unsupported
        if mem.width(cycle.cursor) * 8 < bits:
            # A zero-extended index must not wrap on the way to its bound.
            if not frame.positions or not 0 <= frame.positions[0] < frame.positions[1] < 1 << 32:
                raise Unsupported
        else:
            change = frame.addresses.get(cursor)
            if (not change or change[:3] != (origin, None, 1)
                    or mem.offset(change[3] - cycle.stride, bits)):
                raise Unsupported
        frame.previous_updates = {
            pc: (value, base, cursor, scale, off, cycle.stride)
            for (base, index, scale, off), (value, _, pc) in frame.stores.items()
            if index == origin
        }
        if not frame.previous_updates:
            raise Unsupported
        # Rebase stores (not stale loads) to the next iteration's coordinate.
        # A reload of the previous word can now recover its actual definition.
        frame.addresses.pop(cursor, None)
        frame.prior_writes, frame.iteration_writes = frame.iteration_writes, []
        frame.cells = {k: v for k, v in frame.cells.items() if k[:2] == (stack, None)}
        frame.known_bytes.clear()
        for (base, index, scale, off), (value, _, _) in frame.stores.items():
            if index == origin:
                off = mem.offset(off - cycle.stride * scale, bits)
                frame.cells[base, cursor, scale, off] = value
        frame.stores.clear()
        for pc, op, text in cycle.body:
            frame.apply(pc, op, text)
        return frame

    def linked_update(self, pc, cell, source, stride):
        """Require the preceding store's actual value on a loop-carried edge."""
        if self.previous_updates is None:
            return True
        if self.previous_updates.get(pc) != (source, *cell, stride):
            return False
        # Additional writes to this array may change the adjacent input or
        # destroy a previous update. This proof covers one stream of writes.
        return all(sum(key[0] == cell[0] for key in writes) == 1
                   for writes in (self.prior_writes, self.iteration_writes))

    def separate_table(self, cell, table, size):
        """For a shared base, require disjoint ranges over the full traversal."""
        if table[0] != cell[0]:
            return self.previous_updates is None or not any(
                key[0] == table[0] for writes in (self.prior_writes, self.iteration_writes)
                for key in writes)
        if self.positions is None:
            return False
        lo, hi = self.positions
        first = cell[3] + lo * cell[2]
        extent = (hi - lo) * cell[2] + 4
        return not mem.overlaps(first, extent, table[3], size, self.address_bits)

    def register(self, name):
        if not _full(name):
            raise Unsupported
        family, width = _reg(name)
        if width > self.address_bits or (self.address_bits == 32 and family[1].isdigit()):
            raise Unsupported
        return family, width

    def reg(self, name):
        family, _ = self.register(name)
        if family in self.clobbered:
            raise Unsupported
        if family not in self.regs:
            self.regs[family] = self.node("input", family, width=self.address_bits)
        return self.regs[family]

    def pointer(self, name):
        family, _ = self.register(name)
        return self.ptrs.get(family, self.reg(name))

    def cell(self, text):
        if not text.startswith("dword ptr "):
            raise Unsupported
        return self.address(text[10:])

    def read(self, text):
        if _full(text):
            return self.reg(text)
        if _IMM.fullmatch(text):
            return self.immediate(text)
        key = self.cell(text)
        if key not in self.cells:
            same = next((old for old in self.cells if key[3] == old[3]
                         and mem.same_terms(key, old)), None) if key[2] == 1 else None
            if same is not None:
                return self.cells[same]
            facts = self.memory_bits(key, 4)
            if facts.integer is not None:
                return self.node("imm", facts.integer)
            self.cells[key] = self.node("load", key)
            self.loaded_bits[self.cells[key]] = facts
        return self.cells[key]

    def _byte_keys(self, cell, size):
        base, index, scale, offset = cell
        if scale == 1 and base is not None and index is not None and base > index:
            cell = index, base, scale, offset
        return mem.byte_keys(cell, size, self.address_bits)

    def memory_bits(self, cell, size):
        must = may = 0
        for i, key in enumerate(self._byte_keys(cell, size)):
            value = self.known_bytes.get(key, KnownBits.unknown(8))
            must |= value.must << (8 * i)
            may |= value.may << (8 * i)
        return KnownBits(must, may)

    def write_bits(self, cell, size, facts):
        if facts.integer is not None and self.memory_bits(cell, size).integer == facts.integer:
            return False
        self.invalidate(cell, size)
        for i, key in enumerate(self._byte_keys(cell, size)):
            value = facts.slice(8, 8 * i)
            if value != KnownBits.unknown(8):
                self.known_bytes[key] = value
        return True

    def invalidate(self, cell, size):
        if self.iteration_writes is not None:
            self.iteration_writes.append(cell)
        for saved in list(self.known_bytes):
            if self._overlap(cell, size, saved, 1) is not False:
                del self.known_bytes[saved]
        if (self.cells and not any(mem.same_terms(cell, old) for old in self.cells)
                and any(i is not None and self.nodes[i][0] not in ("input", "load", "imm", "low")
                        for i in cell[:2])):
            # A computed address outside the affine model may alias an
            # existing load or update. Its new node ID proves no separation.
            raise Unsupported
        for old, value in list(self.cells.items()):
            if self.invalidated(cell, size, old, 4, value):
                del self.cells[old]
                self.stores.pop(old, None)

    def spans(self, cell, size):
        """Conservative ranges relative to each possible unscaled base."""
        base, index, scale, off = cell
        if index is None:
            yield base, (off, size)
            return
        bounds = self.facts(index)
        start = mem.offset(off + bounds.must * scale, self.address_bits)
        yield base, (start, size + (bounds.may - bounds.must) * scale)
        if scale == 1 and base is not None:
            bounds = self.facts(base)
            start = mem.offset(off + bounds.must, self.address_bits)
            yield index, (start, size + bounds.may - bounds.must)

    def _overlap(self, cell, size, saved, width):
        if mem.same_terms(cell, saved):
            return mem.overlaps(cell[3], size, saved[3], width, self.address_bits)
        for base, left in self.spans(cell, size):
            for other, right in self.spans(saved, width):
                if base == other:
                    return mem.overlaps(*left, *right, self.address_bits)
        return None

    def invalidated(self, cell, size, saved, width, value):
        overlap = self._overlap(cell, size, saved, width)
        if overlap is not None:
            return overlap
        # A cached expression must not resurrect discarded byte constraints.
        bits = self.facts(value).slice(8 * width)
        return bits.must != 0 or bits.may != (1 << (8 * width)) - 1

    def store(self, dst, value, pc, pointer=None):
        if _full(dst):
            family, width = self.register(dst)
            self.clobbered.discard(family)
            self.regs[family] = value
            if width == 32 and value in self.wide:
                # A dword register copy preserves the low word, but truncates a wide pointer.
                if value not in self.narrowed:
                    self.narrowed[value] = self.node("low", value)
                pointer = self.narrowed[value]
            self.ptrs[family] = value if pointer is None else pointer
            return
        key = self.cell(dst)
        old = self.cells.get(key)
        if old == value or not self.write_bits(key, 4, self.facts(value).slice(32)):
            return
        self.cells[key] = value
        self.stores[key] = (value, old, pc)

    def binary(self, op, a, b):
        if a == b and op in ("xor", "sub"):
            return self.node("imm", 0)
        if a == b and op in ("and", "or"):
            return a
        if op in ("and", "or", "xor", "mul", "imul", "add", "sub"):
            for immediate, other in ((a, b), (b, a)):
                word = self.facts(immediate).slice(self.bits).integer
                if word is None:
                    continue
                if (fixed := mem.forced_value(op, word, self.bits)) is not None:
                    return self.node("imm", fixed)
                if (op != "sub" or immediate == b) and mem.neutral(op, self.bits // 8, word):
                    return other
        if a == b and op == "add":
            prior = self.nodes[a]
            if prior[0] == "shl":
                return self.node("shl", prior[1], prior[2] + 1)
            return self.node("shl", a, 1)
        result = self.node(op, a, b)
        value = self.facts(result).integer
        return self.node("imm", value) if value is not None else result

    def apply(self, pc, op, text):
        pair = self.operands(op, text)
        if not pair:
            return
        dst, src = pair
        reg = mem.register(dst)
        if (reg and reg[1] < 32
                and op in ("mov", "inc", "dec", "add", "sub", "xor", "and", "or", "neg", "not",
                           "rol", "ror", "shl", "sal", "shr", "sar")):
            # Reject use of the affected family until a full definition
            # replaces it. Unrelated cells and register copies are intact.
            self.clobbered.add(reg[0])
            return
        width = self.register(dst)[1] if _full(dst) else 32
        pointer = None
        if "[" in dst and (op not in ("mov", "add", "sub", "xor", "and", "shr", "shl", "sal")
                           or mem.width(dst) != 4):
            size = mem.width(dst)
            if not size or op not in ("mov", "add", "sub", "or", "and", "xor", "inc",
                                        "dec", "not", "neg", "shr", "shl", "sal", "sar"):
                raise Unsupported
            key = self.address(dst.partition(" ptr ")[2])
            if op == "mov" and (_IMM.fullmatch(src) or mem.register(src)):
                self.write_bits(key, size, self.guard_value(src, size * 8)[0])
            else:
                self.invalidate(key, size)
            return
        if op == "lea":
            loc = self.address(src)
            a, i, scale, off = loc
            if width == 32 and a is not None and i is not None and scale == 1 and not off:
                value = self.binary("add", a, i)
            elif width == 32 and a is None and i is not None and scale in (2, 4, 8) and not off:
                value = self.node("shl", i, scale.bit_length() - 1)
            elif a is not None and i is None and not off:
                value = a
            else:
                value = self.node("address", loc, width=width)
            if width == self.address_bits and value != a:
                self.addresses[value] = loc
        elif op == "mov":
            if _full(src) and self.register(src)[1] != width:
                raise Unsupported
            value = (self.node("imm", mem.offset(int(src, 0), width), width=width)
                     if width == 64 and _IMM.fullmatch(src) else self.read(src))
            if _full(src) and width == self.address_bits:
                pointer = self.pointer(src)
        elif op in ("inc", "dec") or (width == 64 and op in ("add", "sub")):
            if not src:
                src = "1"
            if not _IMM.fullmatch(src):
                raise Unsupported
            delta = int(src, 0) * (1 if op in ("inc", "add") else -1)
            loc = (self.pointer(dst) if width == 64 else self.read(dst)), None, 1, delta
            value = self.node("address", loc, width=width)
            if width == self.address_bits:
                self.addresses[value] = loc
        elif width != 32:
            raise Unsupported
        elif reg and dst == src and op in ("sub", "xor"):
            value = self.node("imm", 0)
        elif op in ("add", "sub", "xor", "and"):
            left, right = self.read(dst), self.read(src)
            value = self.binary(op, left, right)
            self.arithmetic_address(value, op, left, right, src, width)
        elif op in ("shr", "shl", "sal"):
            value = self.shift(op, self.read(dst), src, width)
        else:
            raise Unsupported
        self.store(dst, value, pc, pointer)


class RecurrenceFlow(WordGraph):
    """Project to low word bits only when all right shifts use the measured width."""
    def __init__(self, bits, address_bits):
        super().__init__(bits, address_bits)
        self.env = {}
        self.offsets = []
        self.stack = []
        self.partial = set()
        self.writes = []

    def truncate(self, dst):
        self.assign(dst, self.read(dst))

    def pointer(self, name):
        if _reg(name)[0] in self.partial:
            raise Unsupported
        return self.read(name)

    def slot(self, name):
        if "[" not in name:
            return _reg(name)
        width = (mem.width(name) or 0) * 8
        if width not in (16, 32, 64) or width > self.address_bits:
            raise Unsupported
        base, index, scale, off = self.address(name.partition(" ptr ")[2])
        if index is not None:
            if scale != 4 or width != 32:
                raise Unsupported
            return ("lookup", base, off, index), width
        return ("memory", base, off), width

    def read(self, name):
        if _IMM.fullmatch(name):
            return self.immediate(name)
        loc, width = self.slot(name)
        if width < self.bits:
            raise Unsupported
        if loc not in self.env:
            self.env[loc] = self.node("input", loc)
            if self.address_bits == 64 and (isinstance(loc, str) or width == 64):
                self.wide.add(self.env[loc])
        return self.env[loc]

    def assign(self, dst, value):
        loc, width = self.slot(dst)
        if width < self.bits:
            raise Unsupported
        if isinstance(loc, tuple):
            if loc[0] != "memory":
                raise Unsupported
            _, base, off = loc
            size = width // 8
            if base is not None and self.nodes[base][0] != "input":
                # Computed pointers that did not reduce to a known base and
                # offset cannot establish that the old state survived.
                raise Unsupported
            self.writes.append((base, off, size))
            # Narrow recurrences consume low words. Stores clobber their full encoded width.
            for k in list(self.env):
                if not isinstance(k, tuple) or k[1] != base:
                    continue
                span = 16 if k[0] == "lookup" else self.bits // 8
                if mem.overlaps(k[2], span, off, size, self.address_bits):
                    del self.env[k]
        elif width == 16 or (width == 32 and value in self.wide):
            self.partial.add(loc)
        else:
            self.partial.discard(loc)
            if width == 64:
                self.wide.add(value)
        self.env[loc] = value

    def step(self, op, text):
        pair = self.operands(op, text)
        if not pair:
            return
        dst, src = pair
        if op in ("push", "pop") and _reg(dst)[1] == self.address_bits:
            if op == "push":
                self.stack.append(self.read(dst))
            elif self.stack:
                self.assign(dst, self.stack.pop())
            else:
                raise Unsupported
            return
        if op in ("mov", "movzx"):
            if op == "mov" and mem.register(src) and mem.width(dst) != mem.width(src):
                raise Unsupported
            self.assign(dst, self.read(src))
            return
        if op == "bswap" and self.bits == 32 and _reg(dst)[1] == 32:
            self.assign(dst, self.node("bswap", self.read(dst)))
            return
        if op == "lea":
            pair = re.fullmatch(r"\[(\w+) \+ (\w+)\]", src)
            if pair and mem.register(pair[2]):
                left, right = self.read(pair[1]), self.read(pair[2])
                value = self.node("add", left, right)
                if _reg(dst)[1] == self.address_bits:
                    self.addresses[value] = left, right, 1, 0
            else:
                address = self.address(src)
                base, index, _, disp = address
                if base is not None and index is None and not disp:
                    value = base
                else:
                    value = self.node("address", address)
                    self.addresses[value] = address
            self.assign(dst, value)
            return
        elif op in ("inc", "dec"):
            x, src = self.read(dst), "1"
            op = "add" if op == "inc" else "sub"
        elif op in _FLOW:
            x = self.read(dst)
        else:
            raise Unsupported
        if op in ("shl", "sal", "shr", "sar"):
            width = self.slot(dst)[1]
            if op in ("shr", "sar") and width != self.bits:
                raise Unsupported
            value = self.shift(op, x, src, width)
        else:
            y = self.read(src)
            if op in ("add", "sub") and self.nodes[y][0] == "imm":
                delta = self.nodes[y][1] * (1 if op == "add" else -1) & self.mask
                value = self.node("offset", x, delta)
                self.offsets.append((x, value, delta))
            else:
                value = self.node(op, x, y)
            self.arithmetic_address(value, op, x, y, src, self.slot(dst)[1])
        self.assign(dst, value)
