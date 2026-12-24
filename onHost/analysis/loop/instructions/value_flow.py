"""Track byte origins across straight-line moves without inferring runtime values."""
import re

from . import memory_model as mem

_PASS = mem.FLAGS_ONLY | {"endbr32", "endbr64"}
_MOV = {"mov", "movabs", "movq", "movd", "movaps", "movups", "movdqa", "movdqu"}
_WRITES = {"xor", "or", "and", "add", "sub", "lea", "inc", "dec", "not", "neg",
           "shr", "shl", "sal", "sar", "rol", "ror", "movzx", "movsx"}
_INTEGER = re.compile(r"-?(?:0x[0-9a-f]+|\d+)")
_VECTOR = re.compile(r"([xyz])mm(\d+)")


class CopyFlow:
    """One fixed frame and register aliases. Unknown byte origins never prove a copy."""

    def __init__(self, frame):
        self.frame = frame
        self.root, self.bits = mem.register(frame)
        self.live = {}

    def memory(self, disp, size=4):
        return tuple((self.root, mem.offset(disp+i, self.bits)) for i in range(size))

    def _locations(self, name):
        if reg := mem.register(name):
            root, bits = reg
            if root == self.root:
                return ()
            start = 1 if name.endswith("h") else 0
            return tuple((root, start+i) for i in range(bits//8))
        if vec := _VECTOR.fullmatch(name):
            return tuple(("v"+vec[2], i) for i in range({"x":16, "y":32, "z":64}[vec[1]]))
        if (slot := mem.frame_slot(name)) and slot[0] == self.frame:
            return self.memory(slot[1], slot[2])
        return ()

    def tag(self, disp, token):
        for i, loc in enumerate(self.memory(disp)):
            self.live[loc] = (token, i)

    def copied(self, disp, token):
        return all(self.live.get(loc) == (token, i) for i, loc in enumerate(self.memory(disp)))

    def constants(self, words):
        """Compare all known bits of a word layout and retain explicit contradictions."""
        matched = 0
        for disp, value in words:
            for i, loc in enumerate(self.memory(disp)):
                got = self.live.get(loc)
                if isinstance(got, int):
                    if got != (value >> (8*i)) & 255:
                        return "conflict"
                    matched += 1
        return "verified" if matched == 4 * len(words) else "unobserved"

    def step(self, op, args):
        if op in _PASS:
            return True
        dst, _, src = args.partition(", ")
        if op not in _MOV and op not in _WRITES:
            return False
        target = self._locations(dst)
        if not target:
            return False
        size = len(target)
        values = [None] * size
        if op in _MOV:
            if _INTEGER.fullmatch(src):
                value = int(src, 0)
                values = [(value >> (8*i)) & 255 for i in range(size)]
            else:
                source = self._locations(src)
                if source:
                    count = min(size, {"movq": 8, "movd": 4}.get(op, size))
                    values = [self.live.get(k) for k in source[:count]]
                    values.extend([0 if op in ("movd", "movq") else None] * (size-len(values)))
        elif (op in ("xor", "sub") and dst == src) or (op == "and" and src == "0"):
            values = [0] * size
        elif mem.identity(op, dst, src):
            values = [self.live.get(k) for k in target]
        if (reg := mem.register(dst)) and self.bits == 64 and reg[1] == 32:
            for i in range(4, 8):
                self.live[reg[0], i] = 0
        for key, value in zip(target, values):
            if value is None:
                self.live.pop(key, None)
            else:
                self.live[key] = value
        return True

    def apply(self, ops):
        for _, op, args in ops:
            if not self.step(op, args):
                # Neither unknown memory effects nor unknown control flow can
                # preserve a previous proof. A later independent copy can.
                self.live.clear()
