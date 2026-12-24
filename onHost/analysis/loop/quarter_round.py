"""Prove a complete ChaCha quarter-round in one decoded 32-bit block.

Indexed words are symbolic formal parameters. The block does not establish
that one particular invocation used distinct addresses or encrypted a file.
"""
from __future__ import annotations

import re

from .round_evidence import _chacha

_REG = r"e(?:[abcd]x|[sd]i|bp)"
_REGISTER = re.compile(_REG)
_INDEX = re.compile(rf"\[({_REG}) \+ ({_REG})\*4\]")
_NUMBER = r"(?:0x[0-9a-f]+|[0-9]+)"
_SLOT = re.compile(rf"\[esp \+ ({_NUMBER})\]")
_FIELD = re.compile(rf"\[({_REG})(?: ([+-]) ({_NUMBER}))?\]")


class _Unsupported(Exception):
    pass


class _Frame:
    def __init__(self):
        self.nodes = []
        self.env = {}
        self.saved = []
        self.base = None
        self.mode = None
        self.stores = []

    def node(self, *definition):
        self.nodes.append(definition)
        return len(self.nodes) - 1

    def read(self, location):
        if location not in self.env:
            self.env[location] = self.node("input", location)
        return self.env[location]

    def cell(self, address):
        if match := _FIELD.fullmatch(address):
            base = self.read(match[1])
            pointer = self.nodes[base]
            if pointer[0] == "pointer" and match[2] is None:
                return pointer[1]
            mode = "offset"
            index = (int(match[3] or "0", 0) * (-1 if match[2] == "-" else 1)) & 0xffffffff
            if index % 4:
                raise _Unsupported
        elif match := _INDEX.fullmatch(address):
            mode = "indexed"
            base, index = map(self.read, match.groups())
            if base == index or not self.parameter(index):
                raise _Unsupported
        else:
            raise _Unsupported
        if not self.parameter(base) or self.base not in (None, base) or self.mode not in (None, mode):
            raise _Unsupported
        self.base, self.mode = base, mode
        return (mode, index)

    def parameter(self, value):
        row = self.nodes[value]
        return row[0] == "input" and not isinstance(row[1], tuple)

    def location(self, operand, *, writable=False):
        if _REGISTER.fullmatch(operand):
            return operand
        if not operand.startswith("dword ptr "):
            raise _Unsupported
        address = operand.removeprefix("dword ptr ")
        if match := _SLOT.fullmatch(address):
            offset = int(match[1], 0) - 4 * len(self.saved)
            if writable or offset <= 0 or offset % 4:
                raise _Unsupported
            return offset
        return self.cell(address)

    def apply(self, op, args):
        if op in ("push", "pop"):
            if not _REGISTER.fullmatch(args):
                raise _Unsupported
            if op == "push":
                self.saved.append((args, self.read(args)))
            elif self.saved and self.saved[-1][0] == args:
                self.env[args] = self.saved.pop()[1]
            else:
                raise _Unsupported
            return
        left, _, right = args.partition(", ")
        dest = self.location(left, writable=True)
        if op == "lea" and isinstance(dest, str):
            result = self.node("pointer", self.cell(right))
        elif op in ("rol", "ror") and re.fullmatch(_NUMBER, right):
            count = int(right, 0)
            result = self.node((count if op == "rol" else -count) % 32,
                               self.read(dest))
        elif op in ("mov", "xor", "add"):
            source = self.location(right)
            if not isinstance(dest, str) and not isinstance(source, str):
                raise _Unsupported
            value = self.read(source)
            result = value if op == "mov" else self.node(op, self.read(dest), value)
        else:
            raise _Unsupported
        if isinstance(dest, tuple):
            self.stores.append((dest, result))
        self.env[dest] = result

    def proof(self):
        g = self.nodes
        if self.saved or not _chacha(g):
            return None
        # With exactly twelve operations the verified chain uses all of them.
        a1, c1, a2, c2 = (i for i, row in enumerate(g) if row[0] == "add")
        d1, b1, d2, b2 = (i for i, row in enumerate(g) if isinstance(row[0], int))

        def other(node, known):
            _, x, y = g[node]
            return y if x == known else x

        b = other(g[b1][1], c1)
        inputs = (other(a1, b), b, other(c1, d1), other(g[d1][1], a1))
        if any(g[i][0] != "input" for i in inputs):
            return None
        origins = [g[i][1] for i in inputs]
        finals = (a2, b2, c2, d2)
        if self.base is None:
            if not all(isinstance(k, str) for k in origins):
                return None
            if not set(finals).issubset(self.env.values()):
                return None
            return dict(state="register", index_aliasing="not_applicable",
                        reason="ChaCha quarter-round with four live register outputs")

        if not all(isinstance(k, tuple) for k in origins):
            return None
        updates = ((a1, a2), (g[b1][1], b1, g[b2][1], b2),
                   (c1, c2), (g[d1][1], d1, g[d2][1], d2))
        allowed = dict(zip(origins, updates))
        if any(value not in allowed.get(k, ()) for k, value in self.stores):
            return None
        if any(self.env[k] != value for k, value in zip(origins, finals)):
            return None
        if self.mode == "offset":
            return dict(state="offset", index_aliasing="distinct",
                        reason="ChaCha quarter-round with four disjoint state writes")
        slots = [g[index][1] for _, index in origins]
        return dict(state="indexed", index_aliasing="unresolved", index_slots=slots,
                    reason="ChaCha quarter-round with four symbolic indexed outputs, "
                           "runtime index distinctness unobserved")


def prove_chacha_quarter_round(ops):
    """Return code evidence for one validated basic block, or None."""
    if not ops:
        return None
    names = [op for _, op, _ in ops]
    if (names.count("add") != 4 or names.count("xor") != 4
            or names.count("rol") + names.count("ror") != 4):
        return None
    frame = _Frame()
    try:
        for i, (_, op, args) in enumerate(ops):
            if op == "ret" and i == len(ops) - 1:
                break
            frame.apply(op, args)
        return frame.proof()
    except (_Unsupported, ValueError):
        return None


def committed_quarter(ops):
    """A short block needs four state writes, beyond transient register values."""
    proof = prove_chacha_quarter_round(ops)
    return proof if proof and proof["state"] != "register" else None
