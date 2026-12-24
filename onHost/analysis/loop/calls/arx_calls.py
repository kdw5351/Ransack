"""Identify word updates across direct 32-bit calls in captured code.

Only a caller's constant stack offsets and literal indices establish disjoint
state words. The proof is local to that call site, not a dynamic call trace.
"""
import re

from .. import family_shapes as shapes
from .call_paths import caller

_REG = r"e(?:[abcd]x|[sd]i|bp)"
_REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")
_NUM = r"(?:0x[0-9a-f]+|[0-9]+)"
_ADDR = re.compile(rf"\[(esp|{_REG})(?: \+ ({_REG})(?:\*([1248]))?)?(?: ([+-]) ({_NUM}))?\]")


class _Unproven(Exception):
    pass


class _Frame:
    def __init__(self, image):
        self.image = image
        self.g = []
        self.regs = {name: self.node("input", name) for name in _REGS}
        self.sp = 0
        self.mem = {}
        self.writes = []
        self.cost = 0
        self.calls = []

    def node(self, *row):
        self.g.append(row)
        return len(self.g) - 1

    def address(self, text, *, lea=False):
        m = _ADDR.fullmatch(text)
        if not m:
            raise _Unproven
        base, index, scale, sign, displacement = m.groups()
        off = int(displacement or "0", 0) * (-1 if sign == "-" else 1)
        if base == "esp":
            off += self.sp
        else:
            value = self.regs[base]
            tag, origin, *_ = self.g[value]
            if tag == "ptr":
                off += origin
            elif lea and index and not scale and not off:
                return self.combine("add", value, self.regs[index])
            else:
                raise _Unproven
        if index:
            operand = self.g[self.regs[index]]
            if operand[0] != "imm":
                raise _Unproven
            off += operand[1] * int(scale or 1)
        if (off % 4 or off < self.sp or off > 0x7fffffff
                or (not lea and base != "esp" and off < 0)
                or (self.calls and base == "esp" and off >= 0)):
            raise _Unproven
        return self.node("ptr", off) if lea else off

    def read(self, arg):
        if arg in self.regs:
            return self.regs[arg]
        if re.fullmatch(_NUM, arg):
            return self.node("imm", int(arg, 0) & 0xffffffff)
        if not arg.startswith("dword ptr "):
            raise _Unproven
        slot = self.address(arg[10:])
        if slot not in self.mem:
            if slot < 0:
                raise _Unproven
            self.mem[slot] = self.node("input", slot)
        return self.mem[slot]

    def write(self, dst, value):
        if dst in self.regs:
            self.regs[dst] = value
        elif dst.startswith("dword ptr "):
            slot = self.address(dst[10:])
            self.mem[slot] = value
            if slot >= 0:
                self.writes.append((slot, value))
        else:
            raise _Unproven

    def combine(self, op, a, b):
        x, y = self.g[a], self.g[b]
        if x[0] in ("ptr", "ret") or y[0] in ("ptr", "ret"):
            raise _Unproven
        if op in ("add", "sub", "xor"):
            return self.node(op, a, b)
        if op == "or":
            l, r = (x, y) if x[0] == "shl" else (y, x)
            if (l[0] == "shl" and r[0] == "shr" and l[1] == r[1]
                    and l[2] + r[2] == 32):
                return self.node(l[2], l[1])
        elif y[0] == "imm":
            n = y[1] % 32
            if not n and op in ("rol", "ror", "shl", "sal", "shr"):
                return a
            if op in ("rol", "ror"):
                return self.node(n if op == "rol" else 32 - n, a)
            if op in ("shl", "sal", "shr"):
                return self.node("shr" if op == "shr" else "shl", a, n)
        raise _Unproven

    def push(self, value):
        self.sp -= 4
        self.mem[self.sp] = value

    def apply(self, op, arg):
        if op == "nop":
            return
        if op == "push":
            self.push(self.read(arg))
            return
        if op == "pop" and arg in self.regs and self.sp < 0:
            self.regs[arg] = self.mem.pop(self.sp)
            self.sp += 4
            return
        dst, _, src = arg.partition(", ")
        if op == "add" and dst == "esp":
            n = int(src, 0)
            if n % 4 or not 0 <= n <= -self.sp:
                raise _Unproven
            while n:
                self.mem.pop(self.sp)
                self.sp += 4
                n -= 4
            return
        if op == "lea" and dst in self.regs:
            result = self.address(src, lea=True)
        elif op == "mov":
            result = self.read(src)
        else:
            result = self.combine(op, self.read(dst), self.read(src))
        self.write(dst, result)

    def invoke(self, target, chain=()):
        if target in chain or len(chain) >= 8:
            raise _Unproven
        ops = self.image.body(target, limit=512 - self.cost)
        if not ops or ops[-1][1:] != ("ret", ""):
            raise _Unproven
        self.cost += len(ops)
        self.calls.append(target)
        marker = self.node("ret", target)
        self.push(marker)
        entry = self.sp
        for _, op, arg in ops[:-1]:
            if op == "call":
                self.invoke(int(arg, 0), chain + (target,))
            else:
                self.apply(op, arg)
            if self.sp > entry or self.mem[entry] != marker:
                raise _Unproven
        if self.sp != entry:
            raise _Unproven
        self.mem.pop(self.sp)
        self.sp += 4

    def committed(self, steps):
        """Track the latest definition of each caller word through all updates."""
        slots = {i: row[1] for i, row in enumerate(self.g)
                 if row[0] == "input" and type(row[1]) is int}
        latest = {slot: i for i, slot in slots.items()}
        allowed = {}
        for updates in steps:
            cells = [slots.get(i) for i, _ in updates]
            if None in cells or len(set(cells)) != len(cells):
                continue
            if any(latest[cell] != i for cell, (i, _) in zip(cells, updates)):
                continue
            for cell, (_, values) in zip(cells, updates):
                allowed.setdefault(cell, set()).update(values)
                slots[values[-1]] = cell
                latest[cell] = values[-1]
        return (bool(allowed) and all(self.mem[k] == latest[k] for k in allowed)
                and all(v in allowed[k] for k, v in self.writes if k in allowed))

    def proofs(self):
        g = self.g
        for rule, (family, expected) in shapes.ARX.items():
            steps = {}
            for schedule, turns, outputs, inputs in shapes.witnesses(g, rule):
                if family == "ChaCha":
                    a, b, c, d = inputs
                    d1, b1, d2, b2 = turns
                    a1 = _other(g[d1][1], d, g)
                    c1 = _other(g[b1][1], b, g)
                    updates = ((a, (a1, outputs[0])), (b, (g[b1][1], b1, g[b2][1], b2)),
                               (c, (c1, outputs[2])), (d, (g[d1][1], d1, g[d2][1], d2)))
                else:
                    updates = [(i, (o,)) for i, o in zip(inputs, outputs)]
                steps.setdefault(schedule, []).append(updates)
            for schedule, updates in steps.items():
                if self.committed(updates):
                    yield _finding(family, rule, schedule == expected,
                                   "Four linked updates committed to disjoint caller words",
                                   rotation_amounts=list(schedule))
        for witness in shapes.tea_witnesses(g):
            delta, left, right, step, u, v, a, b, terms = witness
            previous = g[step][1]
            if (step != self.regs["eax"] or g[previous][0] not in ("input", "imm")
                    or any(g[k][0] not in ("input", "imm") for k in terms)
                    or not self.committed([((a, (u,)), (b, (v,)))])):
                continue
            exact = shapes.standard_tea(g, witness)
            yield _finding("TEA", shapes.TEA, exact,
                           "Both word updates share a returned, explicitly advanced sum",
                           shift_amounts=[left, right], sum_step=delta)


def _other(node, known, g):
    _, a, b = g[node]
    if known not in (a, b):
        raise _Unproven
    return a if b == known else b


def _finding(family, rule, exact, evidence, **details):
    if not exact:
        details["variant"] = "possible"
        evidence += " with nonstandard parameters"
    return dict(family=family, rule=rule, status="inferred" if exact else "candidate",
                evidence=evidence + " across direct calls", **details)


def _setup(ops):
    if not ops:
        return ()
    start = len(ops) - 1
    while start:
        _, op, arg = ops[start - 1]
        if op == "mov":
            dst, _, src = arg.partition(", ")
            if dst not in _REGS or not (src in _REGS or re.fullmatch(_NUM, src)
                                        or src.startswith("dword ptr [esp")):
                break
        elif op not in ("push", "lea", "nop"):
            break
        start -= 1
    return ops[start:-1]


def find(image):
    """Group equivalent observations only after proving each call's arguments."""
    sites = {}
    for ops in image.blocks.values():
        pc, op, arg = ops[-1]
        if op != "call":
            continue
        try:
            target = int(arg, 0)
            if target not in image.targets:
                continue
            setup = _setup(caller(image, pc))
            if len(setup) > 64 or not any(o == "lea" and "[esp" in a for _, o, a in setup):
                continue
            frame = _Frame(image)
            for _, o, a in setup:
                frame.apply(o, a)
            frame.invoke(target)
            for row in frame.proofs():
                key = (target, row["rule"], tuple(row.get("rotation_amounts", ())),
                       tuple(row.get("shift_amounts", ())), row.get("sum_step"))
                site = sites.setdefault(key, dict(row, pc=target, call_pcs=set(),
                                                  call_targets=sorted(set(frame.calls))))
                site["call_pcs"].add(pc)
        except (_Unproven, ValueError):
            continue
    for key in sorted(sites):
        site = sites[key]
        site["call_pcs"] = sorted(site["call_pcs"])
        site["call_pc"] = site["call_pcs"][0]
        yield site
