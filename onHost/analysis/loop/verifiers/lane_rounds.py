"""Lift packed 32-bit arithmetic into the same definitions as scalar ARX rounds."""
import re

from ..instructions import affine, memory_model as mem
from ..instructions.disasm import BLOCK_END
from ..instructions.scalar_flow import ScalarFlow


_VECTOR = re.compile(r"[xyz]mm(?:[12]?\d|3[01])")
_LANES = {"x": 4, "y": 8, "z": 16}
_MOVES = {"movdqa", "movdqu", "movups", "movaps", "movupd", "movapd",
          "movdqa32", "movdqa64", "movdqu32", "movdqu64", "movdqu8", "movdqu16"}
_XOR = {"pxor", "xorps", "xorpd", "pxord", "pxorq"}
_OR = {"por", "orps", "orpd", "pord", "porq"}
_SHIFTS = {"pslld", "psrld", "prold", "prord"}
_WORD_SHUFFLES = {"pshuflw", "pshufhw"}
_BINARY = _XOR | _OR | {"paddd"}
_CALCULATIONS = _BINARY | _SHIFTS
_OPS = _MOVES | _CALCULATIONS | _WORD_SHUFFLES | {"pshufd"}
PACKED_OPS = frozenset(prefix + op for op in _OPS for prefix in ("", "v"))
_ZERO, _UNKNOWN = 0, 1
_FLAGS = {"ptest", "testps", "testpd", "comiss", "comisd", "ucomiss", "ucomisd"}
_STRING_COMPARE = {"pcmpistrm", "pcmpestrm", "pcmpistri", "pcmpestri"}
_SCALAR_WRITES = {
    "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "inc", "dec", "add", "sub",
    "adc", "sbb", "and", "or", "xor", "neg", "not", "shl", "sal", "shr", "sar",
    "rol", "ror", "bswap", "movd", "movq", "pmovmskb", "movmskpd", "movmskps",
}


def _vector(name):
    if _VECTOR.fullmatch(name):
        return _LANES[name[0]]
    return 0


class _Lanes:
    def __init__(self, bits):
        self.bits = bits
        self.nodes = [("imm", 0), ("unknown",)]
        self.expressions = {}
        self.parts = {}
        self.regs = {}
        self.gpr = ScalarFlow(bits)
        self.cells = {}
        self.results = []

    def fresh(self, *args):
        self.nodes.append(args)
        return len(self.nodes) - 1

    def node(self, op, *args):
        """Share equal pure expressions, never independent input observations."""
        if op in ("add", "xor"):
            args = tuple(sorted(args))
        key = (op, *args)
        if key not in self.expressions:
            self.expressions[key] = self.fresh(*key)
        return self.expressions[key]

    def register(self, name):
        number = int(name[3:])
        if number not in self.regs:
            self.regs[number] = [self.fresh("input") for _ in range(16)]
        return self.regs[number]

    def address(self, operand):
        try:
            cell = self.gpr.address(operand.partition(" ptr ")[2])
        except ValueError:
            return None
        return affine.terms(cell, self.bits), cell[3]

    def read(self, operand, width):
        if _vector(operand) == width:
            return self.register(operand)[:width]
        address = self.address(operand) if mem.width(operand) == 4 * width else None
        if address is None:
            return [_UNKNOWN] * width
        base, disp = address
        return [self.word(base, disp + 4 * i) for i in range(width)]

    def word(self, base, disp):
        keys = [(base, mem.offset(disp + i, self.bits)) for i in range(4)]
        pieces = [self.cells.get(key) for key in keys]
        if not any(pieces):
            value = self.fresh("input")
            for i, key in enumerate(keys):
                self.cells[key] = value, i
            return value
        if all(p and p[0] == _ZERO for p in pieces):
            return _ZERO
        if pieces[0] and all(p == (pieces[0][0], i) for i, p in enumerate(pieces)):
            return pieces[0][0]
        return _UNKNOWN

    def store(self, operand, values=None, literal=None):
        address, size = self.address(operand), mem.width(operand)
        if address is None or not size:
            self.cells = dict.fromkeys(self.cells, (_UNKNOWN, 0))
            return
        base, disp = address
        # A possible alias or a scalar write cannot create a fresh vector input.
        for key in self.cells:
            if key[0] != base:
                self.cells[key] = _UNKNOWN, 0
        for i in range(size):
            value = _UNKNOWN
            if values and 4 * len(values) == size:
                value = values[i // 4]
            elif literal is not None and not ((literal >> (8 * i)) & 0xff):
                value = _ZERO
            self.cells[base, mem.offset(disp + i, self.bits)] = value, i % 4

    def rotate(self, x, amount):
        if x in (_ZERO, _UNKNOWN):
            return x
        if x in self.parts:
            return _UNKNOWN
        tag = self.nodes[x][0]
        if isinstance(tag, int):
            amount += tag
            x = self.nodes[x][1]
        return self.node(amount % 32, x) if amount % 32 else x

    def shuffle(self, words, mask, high):
        """Select 16-bit pieces separately within each 128-bit group."""
        result = words.copy()
        for start in range(2 if high else 0, len(words), 4):
            pieces = []
            for x in words[start:start + 2]:
                pieces.extend(self.parts.get(x, ((x, 0), (x, 1))))
            selected = [pieces[(mask >> (2 * i)) & 3] for i in range(4)]
            for i in (0, 2):
                (x, lo), (y, hi) = pair = tuple(selected[i:i + 2])
                if x == y and lo != hi:
                    value = self.rotate(x, 16) if lo else x
                elif x == y == _ZERO:
                    value = _ZERO
                else:
                    # A later permutation can reconstruct an original word.
                    value = self.fresh("unknown")
                    self.parts[value] = pair
                result[start + i // 2] = value
        return result

    def shift(self, op, x, n):
        if x in (_ZERO, _UNKNOWN):
            return x
        if x in self.parts:
            return _UNKNOWN
        if op in ("prold", "prord"):
            return self.rotate(x, n if op == "prold" else -n)
        # Packed logical shifts, unlike rotates, do not wrap their counts.
        if n >= 32:
            return _ZERO
        return self.node(op, x, n) if n else x

    def combine(self, op, a, b):
        if _UNKNOWN in (a, b) or a in self.parts or b in self.parts:
            return _UNKNOWN
        if _ZERO in (a, b):
            return b if a == _ZERO else a
        if a == b:
            if op in _XOR:
                return _ZERO
            if op in _OR:
                return a
        # Disjoint complementary shifts can be combined by OR, XOR or ADD.
        x, y = self.nodes[a], self.nodes[b]
        if x[0] == "psrld":
            x, y = y, x
        if (x[0] == "pslld" and y[0] == "psrld" and x[1] == y[1]
                and x[2] + y[2] == 32):
            return self.rotate(x[1], x[2])
        if op in _OR:
            return _UNKNOWN
        return self.node("xor" if op in _XOR else "add", a, b)

    def evaluate(self, op, args, width, vex):
        if op in _MOVES and len(args) == 2:
            return self.read(args[1], width)
        if (op == "pshufd" or op in _WORD_SHUFFLES) and len(args) == 3:
            words = self.read(args[1], width)
            mask = int(args[2], 0)
            if not 0 <= mask < 256:
                raise ValueError("invalid shuffle immediate")
            if op in _WORD_SHUFFLES:
                return self.shuffle(words, mask, op == "pshufhw")
            return [words[(i & ~3) + ((mask >> (2 * (i % 4))) & 3)] for i in range(width)]
        if op in _CALCULATIONS and len(args) == 2 + vex:
            left = self.read(args[-2], width)
            if op in _SHIFTS:
                n = int(args[-1], 0)
                if 0 <= n < 256:
                    return [self.shift(op, x, n) for x in left]
            else:
                right = self.read(args[-1], width)
                return [self.combine(op, a, b) for a, b in zip(left, right)]
        return [_UNKNOWN] * width

    def scalar(self, op, text, dst):
        # Share register arithmetic and address normalization with integer paths.
        # The vector byte map below is the only source for memory definitions.
        if " ptr " not in text:
            try:
                self.gpr.step(op, text)
                return
            except ValueError:
                pass
        self.gpr.clobber(dst)

    def write_vector(self, dst, result, vex):
        lanes = self.register(dst)
        width = len(result)
        lanes[:width] = result
        if vex:
            lanes[width:] = [_ZERO] * (16 - width)

    def step(self, mnemonic, text):
        op = mnemonic.removeprefix("v")
        vex = mnemonic.startswith("v")
        if mnemonic in mem.FLAGS_ONLY or op in _FLAGS or mnemonic in ("endbr32", "endbr64"):
            return
        if BLOCK_END.match(mnemonic) or mnemonic.startswith(("xrstor", "fxrstor", "xbegin")):
            self.regs.clear()
            self.cells.clear()
            self.gpr = ScalarFlow(self.bits)
            return
        if mnemonic in ("vzeroall", "vzeroupper"):
            first = 0 if mnemonic == "vzeroall" else 4
            for i in range(8 if self.bits == 32 else 16):
                self.register(f"xmm{i}")[first:] = [_ZERO] * (16 - first)
            return
        # String comparisons write an implicit mask or index. Gather also
        # changes its vector mask when the mask is an explicit operand.
        if op in _STRING_COMPARE:
            if op.endswith("m"):
                self.write_vector("xmm0", [_UNKNOWN] * 4, vex)
            else:
                self.gpr.clobber("ecx")
            return
        if op in ("maskmovdqu", "maskmovq"):
            # The implicit destination is memory, both vector operands are read.
            self.cells = dict.fromkeys(self.cells, (_UNKNOWN, 0))
            return
        args = text.split(", ")
        dst = args[0].split(" ")[0]
        width = _vector(dst)
        if width:
            if op.startswith(("gather", "pgather")) and len(args) == 3:
                mask = args[-1]
                if mask_width := _vector(mask):
                    self.write_vector(mask, [_UNKNOWN] * mask_width, vex)
            try:
                if "{" in text:
                    raise ValueError("masked or broadcast operand")
                result = self.evaluate(op, args, width, vex)
            except ValueError:
                result = [_UNKNOWN] * width
            self.write_vector(dst, result, vex)
            if op in _CALCULATIONS or op in _WORD_SHUFFLES:
                self.results.append(result)
        elif mnemonic.removeprefix("lock ") in ("cmpxchg", "cmpxchg8b", "cmpxchg16b"):
            # Either the destination or the accumulator pair can be overwritten.
            if " ptr " in args[0]:
                self.store(args[0])
            elif mem.register(dst):
                self.gpr.clobber(dst)
            self.gpr.clobber("rax" if self.bits == 64 else "eax")
            if mnemonic.endswith(("8b", "16b")):
                self.gpr.clobber("rdx" if self.bits == 64 else "edx")
        elif mnemonic.removeprefix("lock ") in ("xchg", "xadd"):
            for operand in args:
                if " ptr " in operand:
                    self.store(operand)
            for operand in args:
                if mem.register(operand):
                    self.gpr.clobber(operand)
        elif " ptr " in args[0]:
            values = literal = None
            if op in _MOVES and len(args) == 2 and _vector(args[1]) and "{" not in text:
                values = self.read(args[1], _vector(args[1]))
            elif op == "mov" and len(args) == 2:
                if mem.register(args[1]):
                    literal = self.gpr.reg(args[1]).facts.integer
                elif re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", args[1]):
                    literal = int(args[1], 0)
            self.store(args[0], values, literal)
        elif (mem.register(dst) and (op in _SCALAR_WRITES or op.startswith(("cmov", "set"))
                                     or (op == "imul" and len(args) > 1))):
            self.scalar(mnemonic, text, dst)
        else:
            # Losing a spill's provenance cannot supply another independent input.
            self.cells = dict.fromkeys(self.cells, (_UNKNOWN, 0))
            self.gpr = ScalarFlow(self.bits)


def _independent(nodes, updates, roots):
    """Reject a supposed fourth input that is itself a temporary of this quarter."""
    def sources(i):
        row = nodes[i]
        if row[0] in ("add", "xor"):
            return row[1:]
        return row[1:2] if i > _UNKNOWN else ()

    inner = set()
    pending = list(updates)
    while pending:
        i = pending.pop()
        if i not in inner and i not in roots:
            inner.add(i)
            pending.extend(sources(i))
    # Each normalized update has its own addition, XOR and rotation.
    if len(inner) != 3 * len(updates):
        return False
    first = min(inner)
    pending, seen = list(roots), set()
    while pending:
        i = pending.pop()
        if i in inner:
            return False
        if i >= first and i not in seen:
            seen.add(i)
            pending.extend(sources(i))
    return True


def detect(ops, bits):
    """Require a complete quarter with connected definitions in every result lane."""
    if bits not in (32, 64) or len(ops) < 12:
        return []
    names = [op.removeprefix("v") for _, op, _ in ops]
    if names.count("paddd") < 4 or sum(op in _XOR for op in names) < 4:
        return []
    from ..family_shapes import ARX, witnesses

    flow = _Lanes(bits)
    for _, op, arg in ops:
        flow.step(op, arg)
    matches = []
    for rule, (family, expected) in ARX.items():
        ends = {updates[-1] for turns, updates, _, roots in witnesses(flow.nodes, rule)
                if turns == expected and _independent(flow.nodes, updates, roots)}
        if ends and any(ends.issuperset(result) for result in flow.results):
            matches.append((family, "Connected packed 32-bit quarter-round in all SIMD lanes"))
    return matches
