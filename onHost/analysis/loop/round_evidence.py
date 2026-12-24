"""Check round data flow on the reachable cycle, after label selection.

Each node is the value at one definition. Edges use definition IDs, never
register spellings. The graph is local to the decoded region and does not
establish which data was encrypted or how many rounds ran.
"""
from __future__ import annotations

import re
from itertools import permutations

from .instructions import memory_model as mem
from .loop_evidence import _RETURN, _WORD, _WORD_REG, _number

_WORD32 = _WORD[32].fullmatch
_OFFSET = re.compile(r"(?:0x[0-9a-f]+|\d+)$")
_DELTA = {0x9E3779B9, 0x61C88647}
_ADD_OFFSET = re.compile(r"\[(\w+) [+-] (0x[0-9a-f]+|\d+)\]")
_EXPLICIT_WRITES = {"mov", "lea", "add", "sub", "and", "or", "xor", "shl", "shr", "rol", "ror"}


def _pairs(nodes, i, op):
    row = nodes[i]
    if row[0] != op:
        return ()
    a, b = row[1:]
    return ((a, b), (b, a))


def _four_words(g, *words):
    distinct = {g.value_id(i) for i in words} if isinstance(g, _Definitions) else set(words)
    return len(distinct) == 4 and all(g[i][0] not in ("unknown", "imm") for i in words)


def _chacha(g):
    from .family_shapes import ARX, schedules
    rule = "crypto.chacha_quarter"
    return ARX[rule][1] in schedules(g, rule)


def _salsa(g):
    from .family_shapes import ARX, schedules
    rule = "crypto.salsa20_quarter"
    return ARX[rule][1] in schedules(g, rule)


def _tea(g, allow_helper=False, *, gap=None, updated_only=False):
    # TEA's three addends are XORed before an addition/subtraction into
    # the opposite word. The sum must participate in the delta update.
    sums = set()
    for i, row in enumerate(g):
        if row[0] in ("add", "sub") and g[row[2]][0] == "imm":
            if g[row[2]][1] in _DELTA:
                sums.add(i)
                if not updated_only:
                    sums.add(row[1])
    if not sums:
        return False

    def arm(node, word, op, count):
        expected = op, word, count
        if any(g[u] == expected and g[k][0] != "unknown" and g[k] != ("imm", 0)
               for u, k in _pairs(g, node, "add")):
            return "direct"
        if allow_helper and g[node][0] == "helper" and g[g[node][1]] == expected:
            return "opaque"
        return None

    for i, row in enumerate(g):
        if row[0] not in ("add", "sub"):
            continue
        ways = _pairs(g, i, row[0]) if row[0] == "add" else (row[1:],)
        for state, expr in ways:
            if state in sums or g[state][0] in ("imm", "unknown"):
                continue
            for part, pair in _pairs(g, expr, "xor"):
                for x, y in _pairs(g, pair, "xor"):
                    for left, mid, right in permutations((part, x, y)):
                        for word, total in _pairs(g, mid, "add"):
                            if (total not in sums or word in sums or word == state
                                    or g[word][0] in ("imm", "unknown")
                                    or g[total][0] in ("imm", "unknown")):
                                continue
                            a = arm(left, word, "shl", 4)
                            b = arm(right, word, "shr", 5)
                            if a == b == "direct" and gap is None:
                                return True
                            if ({a, b} == {"opaque", "direct"}
                                    and _reverse(g, i, word, total, gap=gap, state=state)):
                                return True
    return False


def _reverse(g, update, word, total, *, gap=None, state=None):
    """A split mixer needs a second half updating the original word.

    Check for an actual value edge from the first update through the
    opposite mix. Never replace the unknown helper with an assumed add.
    """
    dependent = {update}
    shifts = set()
    for i in range(update + 1, len(g)):
        op, *args = g[i]
        if op in ("add", "sub"):
            if args[0] in dependent and g[args[1]][0] == "imm":
                dependent.add(i)
            if op == g[update][0] and args[0] == word and g[args[1]][0] == "xor":
                for outer, pair in _pairs(g, args[1], "xor"):
                    for x, y in _pairs(g, pair, "xor"):
                        # Require the same sum and the opposite right-shift
                        # term even when a helper hides one addend.
                        if outer not in shifts:
                            continue
                        for v, s in _pairs(g, x, "add"):
                            if s != total:
                                continue
                            source = g[y][1] if g[y][0] == "helper" else y
                            if g[source] != ("shr", v, 5):
                                continue
                            if gap is None:
                                if v in dependent:
                                    return True
                            elif gap.matches(g, state, word, total, update, outer, v, x, y, i):
                                return True
        elif op == "shl" and args[0] in dependent and args[1] in (4, None):
            shifts.add(i)
        elif op == "helper" and args[0] in shifts:
            shifts.add(i)
    return False


def _word_offset(g, node):
    """Separate 32-bit constant offsets from a state definition."""
    offset = 0
    while g[node][0] in ("add", "sub") and g[g[node][2]][0] == "imm":
        op, node, imm = g[node]
        offset += g[imm][1] if op == "add" else -g[imm][1]
    return node, offset & 0xffffffff


class _TeaGap:
    """Separate pre/post-call definitions for a structural inference only."""

    def __init__(self):
        self.branches = set()
        self.cuts = set()
        self.origins = {}
        self.variable_shift = False

    def observe(self, g, env, call, reg, prior):
        # Invalidate volatile values across the helper call.
        shift = g[call][1]
        if (prior is None or g[shift][0] != "shl" or g[shift][1] != prior
                or g[shift][2] not in (4, None)):
            return
        fresh = len(g)
        g.append(("unknown",))
        env[reg] = fresh
        self.origins[fresh] = call

    def matches(self, g, state, word, total, update, outer, fresh, addition, right_term, finish):
        # Both consumers must use the same fresh definition.
        if self.origins.get(fresh) != outer:
            return False
        left = g[outer][1]
        right = g[right_term][1] if g[right_term][0] == "helper" else right_term
        if not update < left < outer < min(addition, right):
            return False
        # Extra immediate arithmetic around the state update must cancel.
        base, before = _word_offset(g, state)
        change, after = _word_offset(g, g[left][1])
        if (change != update or (before + after) & 0xffffffff
                or base in (word, total) or g[base][0] in ("unknown", "imm")):
            return False
        if any(update < cut <= finish for cut in self.cuts):
            return False
        # Allow only helpers that contribute to the paired XOR updates.
        if any(g[j][0] == "helper" and j not in (outer, right_term)
               for j in range(update + 1, finish)):
            return False
        self.variable_shift = g[left][2] is None
        return True


def infer_tea_structure(ops):
    """Describe a split TEA round after the ordinary round check failed."""
    if not ops or not any(op == "call" for _, op, _ in ops):
        return None
    gap = _TeaGap()
    block = _forward_frame(ops, gap=gap)
    g = _graph(block, gap=gap)
    if not gap.origins or not _tea(g, allow_helper=True, gap=gap):
        return None
    reason = ("TEA two-word update with shared sum and delta on cycle "
              "(structural inference, register continuity across one call unverified")
    if gap.variable_shift:
        reason += ", second left-shift count unresolved"
    return reason + ")"


def _forward_frame(ops, *, gap=None):
    """Follow a single in-range forward path, skipping optional branches.

    Only accept direct calls where a local slot address is supplied
    in a register before transfer. This is an inferred structure, not
    a reconstruction of the missing helper's arithmetic.
    """
    dest = None
    block = []
    for pc, op, arg in ops:
        if dest is not None and dest != pc:
            continue
        dest = None
        if op.startswith(("j", "loop")):
            if pc == ops[-1][0]:
                break
            if gap is not None:
                gap.branches.add(len(block))
            dest = _number(arg)
            if dest <= pc:
                return ()
            continue
        if op in _RETURN or op in ("push", "pop", "leave", "enter"):
            return ()
        dst, _, src = arg.partition(", ")
        if op == "call":
            if not _number(arg):
                return ()
            slot = ""
            for prior, target, source in reversed(block):
                if prior == "lea" and _WORD32(target):
                    slot = source
                    break
                # A store of an immediate to an absolute address does not
                # redefine the register holding the stack slot address.
                if (prior == "mov" and _OFFSET.fullmatch(source)
                        and re.fullmatch(r"dword ptr \[(?:0x[0-9a-f]+|\d+)\]", target)):
                    continue
                if prior != "mov" or not target.startswith("dword ptr [ebp "):
                    break
            if not re.fullmatch(r"\[ebp - (?:0x[0-9a-f]+|\d+)\]", slot):
                return ()
            dst = "dword ptr " + slot
        elif dst in ("esp", "ebp") and op not in ("cmp", "test"):
            return ()
        block.append((op, dst, src))
    return block if dest is None else ()


def _des(g):
    # DES has eight six-bit indexed substitutions. All eight results
    # must participate in a single update to the opposite half.
    boxes = {}
    for i, row in enumerate(g):
        op = row[0]
        if op == "lookup":
            # Re-evaluating the same lookup does not add another S-box.
            boxes[i] = {row[2]}
        elif op in ("xor", "or", "shl", "shr"):
            a = boxes.get(row[1], set())
            b = boxes.get(row[2], set()) if op in ("xor", "or") else set()
            if op == "xor":
                for lookups, other, other_id in ((a, b, row[2]), (b, a, row[1])):
                    if len(lookups) == 8 and not other and g[other_id][0] not in ("imm", "unknown"):
                        return True
            boxes[i] = a | b
    return False


class _Definitions(list):
    """Keep instruction provenance separate from local value equivalence."""

    def __init__(self):
        super().__init__()
        self.addresses = {}
        self._values = {}
        self._expressions = {}

    def value_id(self, index):
        return self._values.get(index, index)

    def equivalent(self, index, previous):
        if previous != index:
            first = self.value_id(previous)
            self._values[index] = first

    def address(self, index, bits):
        index = self.value_id(index)
        prior = self.addresses.get(index)
        if prior is not None and prior[1] == bits:
            return prior[0], prior[2]
        return ((index, 1),), 0

    def _bind(self, index, expression):
        self.equivalent(index, self._expressions.setdefault(expression, index))

    def affine(self, index, address, bits=32):
        try:
            terms, _, disp = mem.word_expression(address, bits, self.address)
        except ValueError:
            return
        if len(terms) == 1 and terms[0][1] == 1 and not disp:
            self.equivalent(index, terms[0][0])
            return
        self.addresses[index] = terms, bits, disp
        self._bind(index, ("affine", bits, terms, disp))

    def define(self, *row):
        index = len(self)
        self.append(row)
        op = row[0]
        if op == "imm":
            self.affine(index, (None, None, 1, row[1]))
        elif op in ("add", "sub", "and", "or", "xor"):
            a, b = map(self.value_id, row[1:])
            if op == "add" and self[a][0] == "imm":
                a, b = b, a
            if op in ("add", "sub") and self[b][0] == "imm":
                delta = self[b][1] * (1 if op == "add" else -1)
                self.affine(index, (a, None, 1, delta))
            elif op == "add":
                self.affine(index, (a, b, 1, 0))
                if index not in self.addresses:
                    self._bind(index, (op, min(a, b), max(a, b)))
            else:
                if op != "sub" and b < a:
                    a, b = b, a
                self._bind(index, (op, a, b))
        elif op == "shl" and row[2] is not None:
            self.affine(index, (None, row[1], 1 << row[2], 0))
        elif op == "shr" and row[2] is not None:
            self._bind(index, (op, self.value_id(row[1]), row[2]))
        elif type(op) is int:
            self._bind(index, ("rotate", op, self.value_id(row[1])))
        return index


def _graph(block, *, gap=None, live=None, initial=None, comparisons=None,
           entry_values=None, comparison_nodes=None):
    """Match exact symbolic addresses across register copies and spills.

    Equivalent definitions describe one cell. Distinct index definitions
    describe different expressions, not proof of different runtime addresses.
    """
    g, env = _Definitions(), {}
    node = g.define
    narrow = {1: {}, 2: {}}
    zero_extended = {}

    def forget_reads():
        for cache in narrow.values():
            cache.clear()

    def store(cell, size):
        for key in mem.overlapping_cells(cell, size, 4):
            env.pop(key, None)
        for width, cache in narrow.items():
            if cache:
                for key in mem.overlapping_cells(cell, size, width):
                    cache.pop(key, None)

    def location(name):
        if " ptr [" not in name:
            return name
        try:
            return mem.word_location(name.partition(" ptr ")[2], get, g.address)
        except ValueError:
            return None

    def get(name):
        key = location(name) if name.startswith("dword ptr [") else name
        if key is None:
            return node("unknown")
        if key not in env:
            if name in zero_extended:
                # The upper half is known only after a 32-bit register write.
                # Keep the extension outside the wrapped 32-bit expression.
                low = g.value_id(zero_extended[name])
                value = node("unknown")
                if g[low][0] == "imm":
                    g.affine(value, (None, None, 1, g[low][1]), 64)
                else:
                    g._bind(value, ("zext32", low))
                env[key] = value
            elif _OFFSET.fullmatch(name):
                env[key] = node("imm", _number(name) & 0xffffffff)
            else:
                env[key] = node("input") if _WORD32(name) else node("unknown")
                if initial is not None and isinstance(key, tuple):
                    initial.setdefault(key, env[key])
        return env[key]

    def clear_register(reg):
        root, _ = mem.register(reg)
        env.pop(root, None)
        zero_extended.pop(root, None)
        env.pop(_WORD_REG[root, 32], None)

    def narrow_load(src):
        cell = location(src)
        width = mem.width(src)
        if width == 1:
            for reg in re.findall(r"\b(?:e\w{2}|r\d+d)\b", src):
                index = get(reg)
                if any(g[m] == ("imm", 63) for _, m in _pairs(g, index, "and")):
                    table = re.sub(r"\b" + re.escape(reg) + r"\b", "index", src)
                    result = node("lookup", index, table)
                    break
            else:
                result = node("unknown")
        else:
            result = node("unknown")
        if cell is not None:
            g.equivalent(result, narrow[width].setdefault(cell, result))
        return result

    def pointer_write(dst, op, src):
        if op == "mov" and mem.register(src) and mem.width(src) == 8:
            return get(src)
        if op == "lea":
            try:
                address = mem.parse_address(src, get, 64, lambda _: None)
            except ValueError:
                return None
        elif op == "add" and mem.width(src) == 8 and mem.register(src):
            address = get(dst), get(src), 1, 0
        elif op in ("add", "sub") and _OFFSET.fullmatch(src):
            amount = int(src, 0)
            address = get(dst), None, 1, amount if op == "add" else -amount
        else:
            return None
        value = node("unknown")
        g.affine(value, address, 64)
        return value

    for name in entry_values or ():
        entry_values[name] = get(name)
    for index, (op, dst, src) in enumerate(block):
        if gap is not None and index in gap.branches:
            gap.cuts.add(len(g))
        if op in mem.FLAGS_ONLY:
            continue
        if op in ("inc", "dec") and not src:
            op, src = ("add" if op == "inc" else "sub"), "1"
        unchanged = mem.identity(op, dst, src) or (op == "mov" and dst == src)
        if unchanged and not (mem.register(dst) and mem.width(dst) == 4):
            continue
        if not _WORD32(dst):
            reg = mem.register(dst)
            if reg and op in _EXPLICIT_WRITES:
                # Keep full-width pointer copies separate from 32-bit arithmetic.
                pointer = pointer_write(dst, op, src) if reg[1] == 64 else None
                clear_register(dst)
                if pointer is not None:
                    env[dst] = pointer
                continue
            if op == "mov" and " ptr [" in dst and mem.width(dst):
                cell = location(dst)
                if cell is not None:
                    store(cell, mem.width(dst))
                    continue
            forget_reads()
            env.clear()
            zero_extended.clear()
            continue
        if unchanged:
            result = get(dst)
        elif op == "call":
            # A by-address helper can change the slot. Keep the boundary
            # explicit and discard volatile register values.
            forget_reads()
            result = node("helper", get(dst))
            for reg in ("eax", "ecx", "edx"):
                prior = env.get(reg)
                clear_register(reg)
                if gap is not None:
                    gap.observe(g, env, result, reg, prior)
        elif op == "mov":
            result = get(src)
        elif op in ("add", "sub", "xor", "or", "and"):
            a, b = get(dst), get(src)
            same = g.value_id(a) == g.value_id(b)
            if g[b][0] == "imm" and mem.identity(op, dst, g[b][1]):
                result = a
            elif op != "sub" and g[a][0] == "imm" and mem.identity(op, dst, g[a][1]):
                result = b
            elif same and op in ("and", "or"):
                result = a
            elif (same and op in ("xor", "sub")) or (op == "and" and ("imm", 0) in (g[a], g[b])):
                result = node("imm", 0)
            elif op in ("add", "sub") and g[a][0] == g[b][0] == "imm":
                value = g[a][1] + (g[b][1] if op == "add" else -g[b][1])
                result = node("imm", value & 0xffffffff)
            else:
                result = node(op, a, b)
        elif op == "lea" and src.startswith("[") and src.endswith("]"):
            try:
                address = mem.parse_address(src, get, 32, lambda _: None)
            except ValueError:
                address = None
            terms = re.split(r" ([+-]) ", src[1:-1])
            copy = address and address[0] is not None and address[1:] == (None, 1, 0)
            if copy:
                result = address[0]
            elif len(terms) == 3 and "*" not in src:
                a, sign, b = terms
                result = node("add" if sign == "+" else "sub", get(a), get(b))
            else:
                result = node("unknown")
            if address is not None and not copy:
                g.affine(result, address)
        elif op in ("rol", "ror") and _OFFSET.fullmatch(src):
            rot = _number(src)
            result = node((rot if op == "rol" else -rot) % 32, get(dst))
        elif op in ("shl", "shr", "sal"):
            count = g[get("ecx" if src == "cl" else src)]
            shift = count[1] % 32 if count[0] == "imm" else None
            result = get(dst) if shift == 0 else node("shr" if op == "shr" else "shl", get(dst), shift)
        elif op == "movzx" and src.startswith(("byte ptr [", "word ptr [")):
            result = narrow_load(src)
        else:
            forget_reads()
            env.clear()
            zero_extended.clear()
            continue
        key = location(dst)
        if isinstance(key, tuple):
            store(key, 4)
        elif key is None:
            # An unmodelled write can overlap any saved memory word.
            forget_reads()
            for alias in tuple(env):
                if isinstance(alias, tuple):
                    del env[alias]
            continue
        else:
            clear_register(dst)
            zero_extended[mem.register(dst)[0]] = result
        env[key] = result
    if live is not None:
        live.update(env)
    for left, right in comparisons or ():
        x, y = get(left), get(right)
        if comparison_nodes is not None:
            comparison_nodes[left, right] = x, y
        comparisons[left, right] = g.value_id(x) == g.value_id(y)
    return g


_CHECKS = {"crypto.chacha_quarter": _chacha, "crypto.salsa20_quarter": _salsa,
           "crypto.tea_round": _tea, "crypto.des_feistel_round": _des}


def arithmetic_offsets(ops):
    """Only expose register-plus-constant LEAs to the local round check."""
    for _, op, arg in ops:
        if op != "lea":
            continue
        dst, _, address = arg.partition(", ")
        match = _ADD_OFFSET.fullmatch(address)
        if match and _WORD32(dst) and _WORD32(match[1]):
            yield match[2]


def verified_round(code, ops, *, require_updated_sum=False):
    """Verify one distinctive round computation on a validated instruction path."""
    check = _CHECKS.get(code)
    if check is None or not ops:
        return False
    if require_updated_sum and check is _tea:
        # A dead address calculation must not qualify its input as the sum.
        def check(graph):
            return _tea(graph, updated_only=True)
    block = []
    for _, op, arg in ops:
        if op.startswith(("j", "loop", "call")) or op in _RETURN:
            if block and check(_graph(block)):
                return True
            block.clear()
        else:
            dst, _, src = arg.partition(", ")
            block.append((op, dst, src))
    if block and check(_graph(block)):
        return True
    if check is _tea and any(op == "call" for _, op, _ in ops):
        return _tea(_graph(_forward_frame(ops)), allow_helper=True)
    return False

