"""Reachable loop operations shared by classification and report validation."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from itertools import permutations
from operator import and_, or_, xor

NI = "crypto.aes_ni"
SBOX = "crypto.aes_software_sbox"
MIX = "crypto.aes_mixcolumns"
TABLE = "crypto.aes_ttable"
AES = frozenset((NI, SBOX, MIX, TABLE))
_ROUND = {"aesenc", "aesenclast", "aesdec", "aesdeclast",
          "vaesenc", "vaesenclast", "vaesdec", "vaesdeclast"}
_KEYGEN = {"aeskeygenassist", "vaeskeygenassist"}
_RETURN = {"ret", "retf", "retfq", "retn", "iret", "iretd", "iretq", "int3",
           "ud0", "ud1", "ud2", "hlt", "xabort", "sysret", "sysretq", "sysexit"}
_DISP = re.compile(r"0x[0-9a-f]+")
_BYTE = re.compile(r"byte ptr \[")

# Each bit position is one of the eight possible inputs (a,b,c).
_INPUTS = (0xf0, 0xcc, 0xaa)
_CHOICE = {(a & b) ^ (~a & c) for a, b, c in permutations(_INPUTS)}
_MAJORITY = (0xf0 & 0xcc) ^ (0xf0 & 0xaa) ^ (0xcc & 0xaa)
_BINARY = {"and": and_, "or": or_, "xor": xor}
_WORD = {
    32: re.compile(r"(?:e[abcd]x|e[bs]p|e[sd]i|r(?:[89]|1[0-5])d|dword ptr \[.+\])"),
    64: re.compile(r"(?:r[abcd]x|r[bs]p|r[sd]i|r(?:[89]|1[0-5])|qword ptr \[.+\])"),
}
_SIGMA_PAIRS = {32: ({2, 13, 22}, {6, 11, 25}), 64: ({28, 34, 39}, {14, 18, 41})}
_SIGMA = {bits: a | b for bits, (a, b) in _SIGMA_PAIRS.items()}


def control_op(mnemonic):
    """Canonicalize prefixed transfers only, leaving arithmetic prefixes intact."""
    if " " in mnemonic:
        tail = mnemonic.rsplit(" ", 1)[1]
        if tail.startswith(("j", "loop")) or tail in _RETURN or tail in ("ljmp", "call", "lcall"):
            return tail
    return mnemonic


def _number(value):
    try:
        return int(value, 0) if isinstance(value, str) else int(value or 0)
    except (ValueError, TypeError, OverflowError):
        return 0


def observed(loop):
    """The post-exit count is authoritative, including an explicit zero."""
    n = loop.get("final_iterations")
    return _number(loop.get("iteration_at_capture") if n is None else n) > 0


def valid_snapshot(loop):
    decoded = loop.get("_disasm") or {}
    return bool(decoded.get("instructions") and decoded.get("disasm_ok") is not False
                and not (loop.get("snapshot_issue") or decoded.get("snapshot_issue")))


def capture_scope(loop):
    """Identity for proofs joining complete snapshots inside the same process."""
    tid, pin = loop.get("thread_id"), loop.get("pin_thread_id")
    raw = loop.get("_snapshot_bytes")
    path = loop.get("image_path")
    start = loop.get("header_int")
    if (type(tid) is not int or tid <= 0 or type(pin) is not int or pin < 0
            or not isinstance(path, str) or not path or not isinstance(raw, bytes) or not raw
            or type(start) is not int or loop.get("capture_complete") is not True
            or loop.get("snapshot_complete") is not True or not observed(loop)
            or _number(loop.get("iteration_at_capture")) <= 0 or not valid_snapshot(loop)):
        return None
    decoded = loop["_disasm"]
    if (decoded.get("bitness") not in (32, 64) or decoded.get("bitness_source") == "default"
            or decoded["instructions"][0][0] != start
            or decoded["instructions"][-1][0] != loop.get("backedge_int")
            or not start + len(raw) == decoded.get("decoded_end") == loop.get("loop_end_int")):
        return None
    return path.casefold(), tid, pin, decoded["bitness"]


_MAX_PATHS = 32
_MAX_PATH_WORK = 65536


class _BranchedCycle(list):
    """Store actual successors when address order is not a traversal."""

    def __init__(self, ops, edges, end):
        super().__init__(ops)
        self.end = end
        self.next_pc = defaultdict(list)
        for pc, _, _ in ops:
            for prev in edges[pc]:
                self.next_pc[prev].append(pc)

    def paths(self):
        """Visit simple header-to-backedge paths within a fixed work budget."""
        by_pc = {op[0]: op for op in self}
        pending = [self[0][0]]
        path, seen = [], set()
        budget, remaining = _MAX_PATH_WORK, _MAX_PATHS
        while pending and budget > 0 and remaining:
            pc = pending.pop()
            budget -= 1
            if pc is None:
                seen.remove(path.pop()[0])
            elif pc not in seen:
                path.append(by_pc[pc])
                seen.add(pc)
                pending.append(None)
                if pc == self.end:
                    budget -= len(path)
                    if budget < 0:
                        return
                    remaining -= 1
                    yield path.copy()
                else:
                    pending.extend(reversed(self.next_pc[pc]))


def _cycle(loop):
    """Keep instructions reachable from the header that can reach its backedge.

    Follow direct branches and fallthrough. Do not assume that bytes behind
    a return or a transfer outside the saved range ran in the observed loop.
    """
    if not valid_snapshot(loop):
        return ()
    ops = loop["_disasm"]["instructions"]
    start = loop.get("header_int") or _number(loop.get("header"))
    end = loop.get("backedge_int") or _number(loop.get("backedge"))
    if not ops or start != ops[0][0]:
        return ()
    index = {op[0]: i for i, op in enumerate(ops)}
    if (end not in index or len(index) != len(ops)
            or any(a[0] >= b[0] for a, b in zip(ops, ops[1:]))):
        return ()
    edges = defaultdict(set)
    reached = set()
    todo = [start]
    while todo:
        addr = todo.pop()
        if addr in reached:
            continue
        reached.add(addr)
        i = index[addr]
        _, mnemonic, operands = ops[i]
        mnemonic = control_op(mnemonic)
        next_pc = []
        if mnemonic.startswith(("j", "loop")):
            next_pc.append(_number(operands))
        if (addr != end and i + 1 < len(ops) and mnemonic not in _RETURN
                and mnemonic not in ("jmp", "ljmp")):
            next_pc.append(ops[i+1][0])
        for target in next_pc:
            if target in index:
                edges[target].add(addr)
                todo.append(target)
    if end not in edges[start]:
        return ()
    visits = set()
    todo = [end]
    while todo:
        pc = todo.pop()
        if pc not in visits:
            visits.add(pc)
            todo.extend(edges[pc] - visits)
    cycle = [(pc, control_op(op), arg) for pc, op, arg in ops if pc in visits]
    if (cycle[-1][0] == end and
            all(cycle[i-1][0] in edges[cycle[i][0]] for i in range(1, len(cycle)))):
        return cycle
    result = _BranchedCycle(cycle, edges, end)
    latches = loop.get("_observed_latches")
    if isinstance(latches, frozenset):
        result.observed_latches = latches.intersection(edges[start])
    return result


def _truth(expr):
    """Evaluate a short postfix expression over exactly three distinct words."""
    keys = dict.fromkeys(t for t in expr if isinstance(t, int))
    if len(keys) != 3:
        return None
    masks = dict(zip(keys, _INPUTS))
    stack = []
    for token in expr:
        if isinstance(token, int):
            stack.append(masks[token])
        elif token == "not":
            stack[-1] ^= 0xff
        else:
            rhs = stack.pop()
            stack[-1] = _BINARY[token](stack[-1], rhs)
    return stack[0]


def _addends(expr, bits, sums, family):
    """Label an XOR of three rotations or the matching Boolean expression."""
    if len(expr) == 1 and isinstance(expr[0], int):
        return sums.get(expr[0], set())
    turns = [t for t in expr if isinstance(t, tuple)]
    if turns:
        if len(turns) == 3 and len(expr) == 5 and expr.count("xor") == 2:
            words, offsets = zip(*turns)
            offsets = frozenset(offsets)
            if len(set(words)) == 1 and len(offsets) == 3 and 0 not in offsets:
                return {("sigma", side, words[0], offsets)
                        for side, schedule in enumerate(_SIGMA_PAIRS[bits])
                        if family or offsets == schedule}
        return set()
    mask = _truth(expr)
    inputs = list(dict.fromkeys(t for t in expr if isinstance(t, int)))
    if mask == _MAJORITY:
        return {("boolean", 0, word, frozenset(inputs)) for word in inputs}
    if mask in _CHOICE:
        return {("boolean", 1, inputs[_INPUTS.index(a)], frozenset(inputs))
                for a, b, c in permutations(_INPUTS)
                if (a & b) ^ (~a & c) == mask}
    return set()


_MEM_SLOT = re.compile(r"(?:dword|qword) ptr \[(\w+)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")
_NUMERIC = re.compile(r"[+-]?(?:0x[0-9a-f]+|\d+)")
_REG_SUM = re.compile(r"\[(\w+) \+ (\w+)\]")


def _sha2_block(ops, bits, *, family=False):
    """Require independent state triples and both sigma-to-Boolean additions."""
    word = _WORD[bits].fullmatch
    turns = {(_number(src) if op == "ror" else -_number(src)) % bits
             for op, dst, src in ops if op in ("ror", "rol") and word(dst)}
    if (family and len(turns - {0}) < 4) or (not family and not _SIGMA[bits] <= turns):
        return False

    env, sums, bases, zeros = {}, {}, {}, set()
    results = (set(), set())
    serial = 0

    def reset():
        env.clear()
        sums.clear()
        bases.clear()
        zeros.clear()
        for side in results:
            side.clear()

    def slot(name):
        match = _MEM_SLOT.fullmatch(name)
        if match and match[1] in _INDEX_REGS:
            offset = _number(match[3]) * (-1 if match[2] == "-" else 1)
            if not offset % (bits // 8):
                return bases.setdefault(_GPR_FAMILY[match[1]], object()), offset
        return None

    def read(name):
        nonlocal serial
        if not word(name):
            return ()
        key = slot(name) if "[" in name else name
        if key is None:
            return ()
        if key not in env:
            serial += 1
            env[key] = (serial,)
        return env[key]

    def zero(name):
        if _NUMERIC.fullmatch(name):
            return _number(name) == 0
        return (slot(name) if "[" in name else name) in zeros

    def add(x, y):
        nonlocal serial
        # A zero-plus-copy preserves the original state word's identity.
        if zero(x) or zero(y):
            return read(y if zero(x) else x), False
        terms = _addends(read(x), bits, sums, family) | _addends(read(y), bits, sums, family)
        serial += 1
        if terms and len(terms) <= 16:
            sums[serial] = terms
        return (serial,), paired(terms)

    def paired(terms):
        for kind, side, state, offsets in terms:
            if kind != "sigma":
                continue
            for other, which, selector, words in terms:
                if other != "boolean" or which != side or selector != state:
                    continue
                if any(words.isdisjoint(prior) and offsets != schedule
                       for prior, schedule in results[1-side]):
                    return True
                results[side].add((words, offsets))
        return False

    for op, dst, src in ops:
        if op in ("test", "cmp", "nop"):
            continue
        dest = slot(dst) if "[" in dst else dst
        if (not word(dst) or dest is None
                or op not in ("mov", "and", "xor", "or", "not", "rol", "ror",
                              "shl", "shr", "sar", "sal", "add", "sub", "lea")):
            # A partial or implicit write may destroy any pending relationship.
            reset()
            continue
        if (op in ("add", "sub", "or", "xor") and _NUMERIC.fullmatch(src)
                and not _number(src)):
            continue
        is_zero, copy_of = False, None
        if op == "mov":
            result = read(src)
            is_zero = zero(src)
            copy_of = src
        elif op in _BINARY:
            a, b = read(dst), read(src)
            if zero(dst) or zero(src):
                is_zero = op == "and" or (zero(dst) and zero(src))
                copy_of = None if is_zero else (src if zero(dst) else dst)
                result = read(copy_of) if copy_of else ()
            elif a == b:
                is_zero = op == "xor" and (dst == src or bool(a))
                result = () if op == "xor" else a
                if op != "xor" and a:
                    copy_of = dst
            else:
                result = a + b + (op,) if a and b and len(a) + len(b) < 24 else ()
        elif op == "not":
            a = read(dst)
            result = a + (op,) if a and len(a) < 24 else ()
        elif op in ("rol", "ror"):
            value = read(dst)
            turn = (_number(src) if op == "ror" else -_number(src)) % bits
            result = ((value[0], turn),) if turn and len(value) == 1 and isinstance(value[0], int) else ()
        elif op in ("add", "lea"):
            x, y = dst, src
            if op == "lea":
                pair = _REG_SUM.fullmatch(src)
                if pair and all(reg in _INDEX_REGS and _INDEX_REGS[reg][1] >= bits
                                for reg in pair.groups()):
                    x, y = (_WORD_REG[_GPR_FAMILY[reg], bits] for reg in pair.groups())
                else:
                    x = y = ""
            result, complete = add(x, y) if x else ((), False)
            if complete:
                return True
            is_zero = bool(x and zero(x) and zero(y))
            if x and zero(x) != zero(y):
                copy_of = y if zero(x) else x
        else:
            result = ()
            is_zero = op == "sub" and dst == src
        # Register copies share an address definition. A changed base must
        # not reuse old slots, and a store can alias a different base.
        if isinstance(dest, tuple):
            for key in tuple(env):
                if isinstance(key, tuple) and key[0] != dest[0]:
                    del env[key]
                    zeros.discard(key)
        else:
            base = _GPR_FAMILY[dest]
            if copy_of in _INDEX_REGS:
                bases[base] = bases.setdefault(_GPR_FAMILY[copy_of], object())
            else:
                bases.pop(base, None)
        env[dest] = result
        if is_zero:
            zeros.add(dest)
        else:
            zeros.discard(dest)
    return False


_SHA1_K = {0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6}
_SHA1_ROTATIONS = {1, 5, 30}
_LEA_DISP = re.compile(r" ([+-]) (0x[0-9a-f]+|[0-9]+)\]$")


def _sha1_block(block):
    """Require all four additive constants and the schedule/state turns.

    Compare arithmetic operands only. An address, a test or a data literal
    alone does not establish a round. Handle signed LEA displacements.
    """
    constants, turns = set(), set()
    for op, dst, src in block:
        if not _WORD[32].fullmatch(dst):
            continue
        if op in ("add", "sub"):
            constants.add((_number(src) * (1 if op == "add" else -1)) & 0xffffffff)
        elif op == "lea" and (disp := _LEA_DISP.search(src)):
            constants.add(_number("".join(disp.groups())) & 0xffffffff)
        elif op in ("rol", "ror"):
            turns.add((_number(src) * (1 if op == "rol" else -1)) % 32)
    if not _SHA1_K <= constants:
        return False
    if _SHA1_ROTATIONS <= turns:
        return True
    # Split rotations need complementary shifts of the same word that recombine.
    from .round_evidence import _graph
    graph = _graph(block)
    for node in graph:
        if node[0] not in ("or", "xor"):
            continue
        left, right = graph[node[1]], graph[node[2]]
        if left[0] == "shr":
            left, right = right, left
        if (left[0] == "shl" and right[0] == "shr" and left[1] == right[1]
                and left[2] in _SHA1_ROTATIONS and right[2] == 32 - left[2]):
            turns.add(left[2])
    return _SHA1_ROTATIONS <= turns


def _straight_lines(ops):
    block = []
    for _, op, arg in ops:
        op = control_op(op)
        if op.startswith(("j", "loop", "call", "lcall")) or op in _RETURN or op in ("ljmp", "xbegin"):
            if block:
                yield block
                block = []
        else:
            dst, _, src = arg.partition(", ")
            block.append((op, dst, src))
    if block:
        yield block


def sha1_round(ops):
    return any(_sha1_block(block) for block in _straight_lines(ops))


def sha2_round(ops, *, linked=False):
    """All sources use the linked proof; retain the legacy keyword for callers."""
    return any(_sha2_block(block, bits)
               for block in _straight_lines(ops) for bits in _SIGMA)


def sha2_candidate(ops):
    """Connected SHA-2 structure with nonstandard rotation schedules only."""
    return not sha2_round(ops) and any(
        _sha2_block(block, bits, family=True)
        for block in _straight_lines(ops) for bits in _SIGMA)


_SCALED_INDEX = re.compile(r"\b(\w+)\*4\b")
_INDEX_REGS = {
    reg: (wide, width)
    for wide, low in ([(f"r{s}", f"e{s}") for s in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp")]
                      + [(f"r{i}", f"r{i}d") for i in range(8, 16)])
    for reg, width in ((wide, 64), (low, 32))
}
_WORD_REG = {identity: reg for reg, identity in _INDEX_REGS.items()}
# Partial reads can consume a word. Only full-width writes can kill it.
_GPR_FAMILY = {
    **{reg: wide for reg, (wide, _) in _INDEX_REGS.items()},
    **{stem + suffix: "r" + stem + "x" for stem in "abcd" for suffix in ("h", "l", "x")},
    **{stem + suffix: "r" + stem for stem in ("si", "di", "bp", "sp") for suffix in ("", "l")},
    **{f"r{i}{suffix}": f"r{i}" for i in range(8, 16) for suffix in ("b", "w")},
}
_ASSIGN = {"mov", "movzx", "movsx", "movsxd", "lea"}
_EXPLICIT_READS = {
    "xor", "sub", "add", "adc", "sbb", "and", "or", "cmp", "test", "not",
    "neg", "inc", "dec", "shl", "sal", "shr", "sar", "rol", "ror", "bswap", "nop",
}


def _overwritten_lookup(pending, op, dst, src):
    """Return the table whose unread load is certainly killed by this instruction."""
    if not pending:
        return None
    if op in ("xor", "sub") and dst == src and dst in _INDEX_REGS:
        return pending.pop(_GPR_FAMILY[dst], None)
    if op not in _ASSIGN and op not in _EXPLICIT_READS:
        # A transfer, an implicit operand or an unknown effect ends the proof.
        pending.clear()
        return None
    replace = op in _ASSIGN and dst in _INDEX_REGS and bool(src)
    # Source and address reads can use the previous destination value.
    for token in re.findall(r"\b\w+\b", src if replace else dst + " " + src):
        pending.pop(_GPR_FAMILY.get(token), None)
    if replace:
        return pending.pop(_GPR_FAMILY[dst], None)
    return None


def _table_key(src, index):
    # Keep the base and displacement while ignoring the varying index.
    return src[:index.start()], src[index.end():]


def _byte_indexed_tables(ops, *, reads=None):
    """Exclude narrow indices and loads overwritten before their first use.

    A table fingerprint can include other lookups. Keep a mask of possibly
    set bits per full register within each straight-line segment. A missing
    bound is inconclusive, so an unknown compiler idiom keeps its old vote.
    """
    joins = {_number(arg) for _, op, arg in ops if op.startswith(("j", "loop"))}
    masks, pending, tables = {}, {}, Counter()
    for pc, op, arg in ops:
        if pc in joins:
            masks.clear()
            pending.clear()
        dst, _, src = arg.partition(", ")
        killed = _overwritten_lookup(pending, op, dst, src)
        if killed is not None:
            tables[killed] -= 1
            if not tables[killed]:
                del tables[killed]
        if op in ("mov", "movzx", "xor") and "dword ptr [" in src and "*4" in src:
            index = _SCALED_INDEX.search(src)
            reg = _INDEX_REGS.get(index[1]) if index else None
            if index and (not reg or reg[0] not in masks or masks[reg[0]].bit_count() >= 8):
                key = _table_key(src, index)
                tables[key] += 1
                if reads is not None:
                    reads[pc] = key
                # XOR uses the word immediately. Count loads unless an overwrite proves them dead.
                if op != "xor" and dst in _INDEX_REGS:
                    pending[_GPR_FAMILY[dst]] = key

        # Process the index before updating its register.
        if op in ("nop", "cmp", "test") or (op == "mov" and "[" in dst):
            continue
        if dst not in _INDEX_REGS or op not in ("mov", "movzx", "xor", "and", "shr", "shl"):
            # Includes transfers, partial writes and implicit clobbers.
            masks.clear()
            continue
        name, bits = _INDEX_REGS[dst]
        full = (1 << bits) - 1
        if op == "mov" and src in _INDEX_REGS:
            masks[name] = masks.get(_INDEX_REGS[src][0], full) & full
        elif op in ("and", "shr", "shl"):
            try:
                imm = int(src, 0)
            except ValueError:
                masks.pop(name, None)
                continue
            old = masks.get(name, full) & full
            if op == "and":
                masks[name] = old & imm
            elif op == "shr":
                masks[name] = old >> (imm % bits)
            else:
                masks[name] = (old << (imm % bits)) & full
        else:
            masks.pop(name, None)
    return tables


_STACK_SLOT = re.compile(r"dword ptr \[(?:[er][sb]p)(?: [+-] (?:0x[\da-f]+|\d+))?\]")


def _mixes_word_tables(ops, reads, eligible):
    """Four consumed or live words must depend on disjoint sets of loads."""
    values, slots = {}, {}
    claimed = set()
    groups = 0

    def consume(term):
        nonlocal groups
        # A prefix, copy or spill of a previously counted XOR tree cannot
        # witness another output. Allow one unobserved lane per word.
        if (term and len(term) >= 3 and claimed.isdisjoint(term)
                and len({reads[key] for key in term}) >= 3):
            claimed.update(term)
            groups += 1

    def live():
        for value in values.values():
            consume(value)

    for pc, op, arg in ops:
        if groups >= 4:
            return True
        if op in _RETURN or op in ("call", "lcall") or op.startswith(("j", "loop")):
            live()
            values.clear()
            slots.clear()
            continue
        dst, _, src = arg.partition(", ")
        reg = _GPR_FAMILY.get(dst)
        term = ()
        if pc in reads and reads[pc] in eligible:
            term = frozenset((pc,))
            index = _SCALED_INDEX.search(src)
            if index:
                consume(values.get(_GPR_FAMILY.get(index[1]), ()))
        elif src in _INDEX_REGS:
            term = values.get(_GPR_FAMILY[src], ())
        elif src in slots:
            term = slots[src]

        if op in ("cmp", "test", "nop"):
            continue
        if op in ("push", "pop") or reg in ("rsp", "rbp"):
            slots.clear()
        if op in ("mul", "imul", "div", "idiv") and not src:
            values.pop("rax", None)
            values.pop("rdx", None)
        if not reg:
            if "[" in dst and op in ("mov", "xor"):
                consume(term)
            if op == "mov" and _STACK_SLOT.fullmatch(dst):
                slots[dst] = term
            elif "[" in dst:
                slots.clear()
            continue
        old = values.pop(reg, ())
        if op in ("shr", "shl", "and", "ror", "rol", "bswap"):
            consume(old)
        if op == "movzx" and src in _GPR_FAMILY:
            source = _GPR_FAMILY[src]
            consume(old if source == reg else values.get(source, ()))
        if dst not in _INDEX_REGS:
            continue
        if op in ("mov", "movzx"):
            values[reg] = term
        elif op == "xor" and dst != src:
            if old is None or term is None:
                values[reg] = None
                continue
            combined = frozenset(old).symmetric_difference(term)
            # A long reduction must not restart as another output.
            values[reg] = combined if len(combined) <= 16 else None
    live()
    return groups >= 4


_LANE_LOAD = re.compile(r"(byte|dword) ptr \[(\w+)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")


def _column_layout(ops, reads, eligible):
    """Recognize cyclic columns even when output liveness is unproven.

    One prefix sum cannot establish four columns. Require independent XOR
    roots, four data origins and a consistent lane-to-table mapping.
    """
    indices, roots, versions = {}, {}, Counter()
    columns = defaultdict(set)
    for pc, op, arg in ops:
        if op in ("nop", "cmp", "test"):
            continue
        dst, _, src = arg.partition(", ")
        if dst not in _INDEX_REGS or op not in ("mov", "movzx", "shr", "and", "xor"):
            indices.clear()
            roots.clear()
            columns.clear()
            continue
        reg = _GPR_FAMILY[dst]
        prev = indices.pop(reg, None)
        group = roots.pop(reg, ())
        versions[reg] += 1
        if op in ("mov", "movzx"):
            load = _LANE_LOAD.fullmatch(src)
            if load and load[2] in _INDEX_REGS:
                width, base, sign, off = load.groups()
                base = _GPR_FAMILY[base]
                offset = _number(off) * (-1 if sign == "-" else 1)
                if width == "byte" or not offset % 4:
                    indices[reg] = (base, versions[base], offset)
            elif src in _INDEX_REGS and _GPR_FAMILY[src] in indices:
                indices[reg] = indices[_GPR_FAMILY[src]]
        if op in ("shr", "and") and prev and _NUMERIC.fullmatch(src):
            amount = _number(src)
            if op == "and" and amount & 255 == 255:
                indices[reg] = prev
            elif op == "shr" and amount in (8, 16, 24) and prev[2] % 4 + amount // 8 < 4:
                indices[reg] = (*prev[:2], prev[2] + amount // 8)
        if pc not in reads or reads[pc] not in eligible or op not in ("mov", "xor"):
            continue
        index = _SCALED_INDEX.search(src)
        source = indices.get(_GPR_FAMILY.get(index[1])) if index else None
        if not source or (op == "xor" and not group):
            continue
        root = () if op == "mov" else group
        root += ((source, reads[pc]),)
        if len(root) < 4:
            roots[reg] = root
            continue
        if len({s[:2] for s, _ in root}) != 1 or len({t for _, t in root}) != 4:
            continue
        lanes = {s[2] % 4: (s[2] // 4, table) for s, table in root}
        if len(lanes) != 4:
            continue
        words, tables = zip(*(lanes[i] for i in range(4)))
        lo = min(words)
        if max(words) - lo != 3:
            continue
        for stride in (1, -1):
            if all((words[0] - lo + stride*i) % 4 == w-lo for i, w in enumerate(words)):
                seen = columns[source[:2], lo, stride, tables]
                seen.add(words[0])
                if len(seen) == 4:
                    return True
    return False


def aes_directions(ops):
    from .verifiers.vector_rounds import live_directions
    return live_directions(ops)


def _shape(ops):
    """Recognize round-shaped data operations, not opcode frequency alone."""
    shape = _path_shape(ops)
    if not isinstance(ops, _BranchedCycle) or shape not in (
            "word_table_round", "word_table_structure", "byte_substitution", "field_reduction"):
        return shape
    # Counts across mutually exclusive arms can only nominate a shape.
    if any(_path_shape(path) == shape for path in ops.paths()):
        return shape
    return "pattern_only"


def _path_shape(ops):
    if not ops:
        return "path_incomplete"
    data_xor = reductions = 0
    byte_tables, word_tables = Counter(), Counter()
    shifts = Counter()
    mnems = set()
    for _, op, arg in ops:
        mnems.add(op)
        dst, _, src = arg.partition(", ")
        if op == "xor" and src and dst != src:
            data_xor += 1
        if op in ("shr", "shrx"):
            shifts[_number(src)] += 1
        if op in ("and", "xor", "imul") and _number(src.split(", ")[-1]) in (0x1b, 0x11b):
            reductions += 1
        if op not in ("mov", "movzx", "xor") or "[" not in src:
            continue
        if "dword ptr" in src and (index := _SCALED_INDEX.search(src)):
            word_tables[_table_key(src, index)] += 1
        elif _BYTE.match(src):
            disp = _DISP.search(src)
            if disp:
                byte_tables[disp.group()] += 1
    if mnems & _ROUND and aes_directions(ops):
        return "aes_instruction"
    if not data_xor:
        return "no_data_xor"
    # Require four qualifying reads per table and multiple byte lanes.
    if (sum(n >= 4 for n in word_tables.values()) >= 4 and
            data_xor >= 12 and (shifts[8] >= 12 or all(shifts[n] >= 4 for n in (8, 16, 24)))):
        reads = {}
        tables = _byte_indexed_tables(ops, reads=reads)
        eligible = {table for table, n in tables.items() if n >= 4}
        if len(eligible) >= 4 and _mixes_word_tables(ops, reads, eligible):
            return "word_table_round"
        if len(eligible) >= 4 and _column_layout(ops, reads, eligible):
            return "word_table_structure"
    # Weaker evidence needs a separate, structurally different site.
    if data_xor >= 4 and reductions >= 4 and shifts[7] >= 4:
        return "field_reduction"
    if data_xor >= 4 and max(byte_tables.values(), default=0) >= 4:
        return "byte_substitution"
    return "pattern_only"


def _interval(loop, label):
    lo = loop.get("header_int") or _number(loop.get("header"))
    hi = loop.get("loop_end_int") or _number(loop.get("loop_end"))
    module = loop.get("image_path") or label.get("image_module")
    if not module or not 0 < lo < hi:
        return None
    # The caller excludes missing thread IDs before pairing.
    return ((module.casefold(), loop.get("thread_id")), lo, hi)


def paired_ids(sites):
    """Find complementary, disjoint sites within a single process and image.

    Each entry is ((image, start, end), cluster, loop_id, shape). Overlapping
    snapshots and clones from one cluster cannot corroborate one another.
    """
    by_image = defaultdict(lambda: defaultdict(list))
    for (image, lo, hi), group, lid, shape in sites:
        by_image[image][shape].append((lo, hi, group, lid))

    found = set()
    for shapes in by_image.values():
        left = shapes.get("byte_substitution", ())
        right = shapes.get("field_reduction", ())
        if not left or not right:
            continue
        for source, peers in ((left, right), (right, left)):
            # Keep an alternate cluster for each extreme in case one matches the candidate.
            low, high = {}, {}
            for start, end, group, _ in peers:
                low[group] = min(low.get(group, end), end)
                high[group] = max(high.get(group, start), start)
            ends = sorted(low.items(), key=lambda pair: pair[1])[:2]
            starts = sorted(high.items(), key=lambda pair: -pair[1])[:2]
            for start, end, group, lid in source:
                if (any(g != group and h <= start for g, h in ends)
                        or any(g != group and l >= end for g, l in starts)):
                    found.add(lid)
    return found
