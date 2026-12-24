"""Infer cipher families from related x86 loop snapshots in one process.

Instruction operands describe possible data dependencies. No register values,
table bytes, actual memory addresses or callee implementations are assumed
to have been recorded. Never combine separate executions or threads.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import re
from typing import NamedTuple

from .. import loaders
from ..cross_axis import corroboration as cross_axis
from . import loop_evidence as ev
from .calls import leaf_calls
from .loop_classifier import CRYPTO_CAPABLE_ROLES


AES = "AES"
CHACHA = "ChaCha"
_CHACHA_TURNS = (16, 12, 8, 7)
_CHACHA_STRUCTURE = ("16-word state with column and diagonal quarter-round dependencies "
                     "and feedback through four transformation roles")
REASONS = {
    AES: ("Key expansion and in-place byte substitution share an indexed table "
          "in separate loops (static offsets, table contents unobserved)"),
    CHACHA: _CHACHA_STRUCTURE + " (rotation amounts unobserved)",
}

_REG = r"e(?:[abcd]x|[sb]p|[sd]i)"
_WORD = re.compile(_REG)
_BYTE = re.compile("[abcd][hl]")
_MEM = re.compile(r"\[(" + _REG + r")(?: ([+-]) (0x[0-9a-f]+|[0-9]+))?\]")
_WIDTH = {"byte ptr ": 1, "dword ptr ": 4}


def _address(arg, size=None):
    """Return a normalized (base register, displacement) or None."""
    for prefix, width in _WIDTH.items():
        if arg.startswith(prefix):
            if size and width != size:
                return None
            arg = arg[len(prefix):]
            break
    else:
        if size:
            return None
    m = _MEM.fullmatch(arg)
    if m:
        base, sign, disp = m.groups()
        return base, (-1 if sign == "-" else 1) * int(disp or "0", 0)


def _parts(operand):
    dst, _, src = operand.partition(", ")
    return dst, src


def _parent(reg):
    return "e" + reg[0] + "x" if _BYTE.fullmatch(reg) else reg


def _tables(ops, low, high):
    counts = Counter()
    for _, op, arg in ops:
        if op not in ("mov", "movzx"):
            continue
        _, src = _parts(arg)
        address = _address(src, 1)
        if address and address[0] != "esp" and low <= address[1] <= high:
            counts[address[1]] += 1
    return counts


def _shift(op, src):
    """Byte delta for an affine pointer update, or None for an unknown step."""
    if op in ("inc", "dec"):
        return 1 if op == "inc" else -1
    if op in ("add", "sub"):
        try:
            return int(src, 0) * (1 if op == "add" else -1)
        except ValueError:
            pass
    return None


class _Pointer(NamedTuple):
    """An immutable origin and a byte offset in the current instruction path."""

    root: str | int
    offset: int


def _entry_pointers():
    return {reg: _Pointer(reg, 0) for reg in
            ("eax", "ebx", "ecx", "edx", "ebp", "esp", "esi", "edi")}


def _relative(env, address):
    if address:
        base, displacement = address
        pointer = env.get(base)
        if isinstance(pointer, _Pointer):
            return _Pointer(pointer.root, pointer.offset + displacement)
    return None


def _derived(env, op, dst, src):
    """Only explicit full-width copies and affine updates preserve a base."""
    if not _WORD.fullmatch(dst):
        return None
    if op == "mov" and _WORD.fullmatch(src):
        return _relative(env, (src, 0))
    if op == "lea":
        return _relative(env, _address(src))
    step = _shift(op, src)
    if step is not None:
        return _relative(env, (dst, step))
    return None


def _schedule(ops, tables):
    """Verify the rotated SubWord path of an expanded key.

    Track individual byte sources, including register aliases and spills.
    The four table indices must come from the preceding word in RotWord
    order. A live-in byte is usable only if the backedge reproduces it.
    """
    if len(ops) < 2 or ev._shape(ops) != "byte_substitution" or ops[-2][1] != "cmp":
        return None
    counter, bound = _parts(ops[-2][2])
    # AES expands Nk key words to 4 * (Nk + 7) words.
    width = ev._number(bound) - 28
    if (ops[-1][1] not in ("jne", "jnz", "jb", "jl", "jnae", "jc")
            or width not in (16, 24, 32) or not _WORD.fullmatch(counter)
            or ev._number(ops[-1][2]) != ops[0][0]):
        return None

    pointers, cells, indices = _entry_pointers(), {}, {}
    lanes = {k + part: frozenset({("entry", k + part)})
             for k in "abcd" for part in "hl"}
    writes = {}

    def read(src):
        addr = _address(src, 1)
        if not addr:
            return lanes.get(src, frozenset())
        base, disp = addr
        if tables.get(disp, 0) >= 4:
            source = indices.get(base, ())
            if len(source) != 1:
                return frozenset()
            return frozenset({("lookup", disp, next(iter(source)))})
        root, offset = _relative(pointers, addr)
        return cells.get((root, offset), frozenset({("load", root, offset)}))

    jump = None
    for pc, op, arg in ops:
        if jump is not None and pc != jump:
            continue
        jump = None
        dst, src = _parts(arg)
        if op == "jmp":
            jump = ev._number(dst)
            if not pc < jump <= ops[-2][0]:
                return None
            continue
        if op.startswith("j") or op in ("cmp", "test", "nop"):
            continue
        if op not in ("mov", "movzx", "lea", "xor", "inc", "dec", "add", "sub",
                      "and", "shr", "shl") or dst == "esp":
            return None
        if op == "mov" and _address(dst, 1):
            key = _relative(pointers, _address(dst, 1))
            cells[key] = read(src)
            writes[key] = cells[key]
            continue
        if not (_WORD.fullmatch(dst) or _BYTE.fullmatch(dst)):
            return None

        reg = _parent(dst)
        source = read(src)
        alias = _derived(pointers, op, dst, src) or _Pointer(pc, 0)
        index = None
        if _BYTE.fullmatch(dst):
            if op == "mov":
                lanes[dst] = source
            elif op == "xor" and source and lanes.get(dst):
                lanes[dst] ^= source
            else:
                lanes.pop(dst, None)
        else:
            if op == "movzx" and (_BYTE.fullmatch(src) or _address(src, 1)):
                index = source
            elif op == "mov" and _WORD.fullmatch(src):
                index = indices.get(src)
            if reg[1] in "abcd":
                lanes.pop(reg[1] + "h", None)
                lanes[reg[1] + "l"] = index or frozenset()
        pointers[reg] = alias
        if index:
            indices[reg] = index
        else:
            indices.pop(reg, None)

    if jump is not None or pointers[counter] != (counter, 1):
        return None
    for (base, start), first in writes.items():
        if (not isinstance(base, str) or base in ("esp", counter)
                or pointers[base] != (base, 4)
                or ("load", base, start - width) not in first):
            continue
        word = [writes.get((base, start + j), frozenset()) for j in range(4)]
        used = set()
        for lane, origins in enumerate(word):
            lookups = [o for o in origins if o[0] == "lookup"]
            if len(lookups) != 1 or ("load", base, start + lane - width) not in origins:
                break
            # Only the first byte may additionally consume a round constant.
            extra = origins - {lookups[0], ("load", base, start + lane - width)}
            if extra and (lane != 0 or len(extra) != 1 or next(iter(extra))[0] != "load"):
                break
            _, table, index = lookups[0]
            prior = (lane + 1) % 4
            if index[0] == "entry":
                # At the next header the written byte belongs to the previous word.
                if not word[prior] or lanes.get(index[1]) != word[prior]:
                    break
            elif index != ("load", base, start - 4 + prior):
                break
            used.add(table)
        else:
            if len(used) == 1:
                return used.pop()
    return None


def _substitutions(ops, tables):
    """Match an in-place byte substitution within a single basic block.

    A saved byte carries the address at load time. Only a store to that
    address proves a substitution. Copies of a pointer remain independent
    after a write to the original register.
    """
    pointers = _entry_pointers()
    loads, lookups = {}, {}
    targets = {ev._number(arg) for _, op, arg in ops if op.startswith(("j", "loop"))}
    for pc, op, arg in ops:
        if pc in targets:
            pointers = _entry_pointers()
            loads.clear()
            lookups.clear()
        if op in ("nop", "cmp", "test"):
            continue
        dst, src = _parts(arg)
        write = _address(dst, 1)
        if op == "mov" and write and src in lookups:
            table, origin = lookups[src]
            if _relative(pointers, write) == origin:
                yield table
        if (op not in ("mov", "movzx", "lea", "inc", "dec", "add", "sub",
                       "and", "or", "xor", "shr", "shl")
                or not (_WORD.fullmatch(dst) or _BYTE.fullmatch(dst))):
            # Stop at unknown effects, control transfers or writes that may alias.
            pointers = _entry_pointers()
            loads.clear()
            lookups.clear()
            continue

        reg = _parent(dst)
        read = _address(src, 1)
        origin = _relative(pointers, read)
        index = loads.get(read[0]) if read else None
        copied = loads.get(src) if op == "mov" and _WORD.fullmatch(dst) else None
        pointers[reg] = _derived(pointers, op, dst, src) or _Pointer(pc, 0)
        loads.pop(reg, None)
        for key in list(lookups):
            if _parent(key) == reg:
                del lookups[key]
        if copied:
            loads[reg] = copied
        elif (op == "movzx" and _WORD.fullmatch(dst) and origin
              and origin.root != "esp"):
            loads[reg] = origin
        elif op == "mov" and index and read[1] in tables and _BYTE.fullmatch(dst):
            lookups[dst] = (read[1], index)


class _Unknown(Exception):
    """Insufficient information to follow a word or control transfer."""


def _slot(operand, sp):
    if _WORD.fullmatch(operand) and operand != "esp":
        return operand
    address = _address(operand, 4)
    # Reject writes straddling two slots or below the current stack top.
    if address and address[0] == "esp" and address[1] >= 0 and address[1] % 4 == 0:
        return sp + address[1]
    raise _Unknown


def _entry(outer, inner):
    """Normalize state accesses against immutable entry-register identities.

    Distinguish an address expression from a word loaded through it. Never
    recreate an entry pointer merely because a register name is reused.
    """
    start = inner[0][0]
    env = _entry_pointers()
    del env["esp"]  # stack words have their own namespace

    for pc, op, arg in outer:
        if pc >= start:
            break
        if op == "jmp":
            start = ev._number(arg)
            break
        if op.startswith("j"):
            if pc < ev._number(arg) <= inner[-1][0]:
                raise _Unknown
            continue
        if op in ("cmp", "test", "nop"):
            continue
        dst, src = _parts(arg)
        key = _slot(dst, 0)
        if op in ("lea", "inc", "dec", "add", "sub", "shr", "shl"):
            env[key] = _derived(env, op, dst, src)
        elif op == "mov":
            address = _address(src, 4)
            if address and address[0] != "esp":
                ptr = _relative(env, address)
                if not ptr:
                    raise _Unknown
                env[key] = ("word", ptr.root, ptr.offset)
            elif src.startswith("0x") or src.isdigit():
                env[key] = None
            else:
                env[key] = env.get(_slot(src, 0))
        else:
            raise _Unknown
    if start not in {pc for pc, _, _ in inner}:
        raise _Unknown
    states = defaultdict(set)
    for value in env.values():
        if value and value[0] == "word":
            states[value[1]].add(value[2])
    spans = [(base, min(offsets)) for base, offsets in states.items()
             if len(offsets) == 16 and max(offsets) - min(offsets) == 60
             and all(d % 4 == 0 for d in offsets)]
    if len(spans) != 1:
        raise _Unknown
    base, first = spans[0]
    layout = {("word", base, first + 4 * i): i for i in range(16)}
    return start, {slot: layout[val] for slot, val in env.items() if val in layout}


def _double_round(initial, ops, prefix, low, high):
    """Build a value graph, assuming single-word cdecl helpers returning EAX.

    Treat each distinct callee as an opaque unary function. The same four
    transformations must occur in corresponding positions of every quarter.
    Reject lost inputs, indirect calls and unknown writes to modeled state.
    """
    env = initial.copy()
    graph = {}
    live = {}
    sp = 0
    pending = None

    def value(operand):
        key = _slot(operand, sp)
        if key not in env:
            raise _Unknown
        if key in initial and env[key] == initial[key]:
            live[key] = env[key]
        return env[key]

    def define(op, a, b):
        return graph.setdefault((op, min(a, b), max(a, b)), 16 + len(graph))

    for pc, op, arg in ops:
        dst, src = _parts(arg)
        if op == "nop":
            continue
        if op == "mov":
            env[_slot(dst, sp)] = value(src)
        elif op == "add" and dst == "esp":
            size = ev._number(src)
            if pending is not None or size <= 0 or size % 4 or sp + size > 0:
                return False
            for offset in range(sp, sp + size, 4):
                env.pop(offset, None)
            sp += size
        elif op in ("add", "xor"):
            env[_slot(dst, sp)] = define(op, value(dst), value(src))
        elif op in ("rol", "ror") and re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", src):
            turn = ev._number(src) * (1 if op == "rol" else -1) % 32
            if not turn:
                continue
            word = value(dst)
            # Negative IDs are immediate rotations, positive ones are call targets.
            env[_slot(dst, sp)] = define(-turn, word, word)
        elif op == "push" and pending is None:
            pushed = value(dst)
            sp -= 4
            env[sp] = pushed
            pending = (sp, pushed)
        elif op == "call" and pending is not None:
            # Confirm the argument is still live at the top of the stack.
            if (sp, env.get(sp)) != pending:
                return False
            target = ev._number(dst)
            if not low <= target <= high or ops[0][0] <= target <= ops[-1][0]:
                return False
            env.pop("ecx", None)
            env.pop("edx", None)
            argument = env.pop(sp)
            env["eax"] = define(target, argument, argument)
            pending = None
        elif op in ("dec", "sub") and (op == "dec" or src == "1"):
            env.pop(_slot(dst, sp), None)
        elif op not in ("cmp", "test"):
            return False
    if sp != 0 or pending is not None:
        return False

    transforms = defaultdict(list)
    for (op, a, b), out in graph.items():
        if isinstance(op, int):
            transforms[a].append((op, out))
    roles = defaultdict(set)

    def mix(k, first, second, third):
        added = graph.get(("add", min(first, second), max(first, second)))
        if added is None:
            raise _Unknown
        xored = graph.get(("xor", min(added, third), max(added, third)))
        options = transforms.get(xored, ())
        if len(options) != 1:
            raise _Unknown
        target, result = options[0]
        roles[k].add(target)
        return added, result

    words = list(range(16))
    for direction in (0, 1):
        for col in range(4):
            a, b, c, d = [4 * row + (col + direction * row) % 4 for row in range(4)]
            for i in (0, 2):
                words[a], words[d] = mix(i, words[a], words[b], words[d])
                words[c], words[b] = mix(i + 1, words[c], words[d], words[b])
    # Replay header reloads on the backedge before comparing live slots.
    for _, op, arg in prefix:
        if op == "nop":
            continue
        if op != "mov":
            return False
        dst, src = _parts(arg)
        env[_slot(dst, 0)] = value(src)
    if (len(set().union(*roles.values())) != sum(map(len, roles.values()))
            or len(set(live.values())) != 16
            or any(env.get(slot) != words[word] for slot, word in live.items())):
        return False
    return tuple(frozenset(roles[i]) for i in range(4))


def _chacha(outer, inner, low, high):
    if not inner or not outer or outer[0][0] >= inner[0][0]:
        return False
    # Deduplicate nested instructions and reject conflicting paths.
    embedded = [op for op in outer if inner[0][0] <= op[0] <= inner[-1][0]]
    if embedded != inner or ev._number(inner[-1][2]) != inner[0][0]:
        return False
    try:
        entry, initial = _entry(outer, inner)
        body = [op for op in inner[:-1] if op[0] >= entry]
        prefix = [op for op in inner if op[0] < entry]
        return bool(body) and _double_round(initial, body, prefix, low, high)
    except _Unknown:
        return False


def _helper_evidence(targets, inner, loops):
    """Compare captured helpers by data-flow role, not address or call order."""
    roles = {t: i for i, group in enumerate(targets) for t in group}
    turns = [{-t for t in group if t < 0} for group in targets]
    missing = {t for t in roles if t > 0}
    rejected = set()
    for pc, op, arg in inner:
        if op != "call":
            continue
        target = ev._number(arg)
        if target not in roles:
            continue
        i = roles[target]
        for loop in loops:
            if pc in loop.get("_helper_conflicts", ()):
                rejected.add(i)
            leaves = loop.get("_verified_leaf_calls", loop.get("_leaf_calls", {}))
            if pc not in leaves:
                continue
            leaf = leaf_calls._summary(leaves[pc], arg)
            if not leaf or leaf[0] not in ("rol", "ror"):
                rejected.add(i)
                continue
            n = ev._number(_parts(leaf[1])[1])
            turns[i].add(n if leaf[0] == "rol" else 32 - n)
            missing.discard(target)

    rejected.update(i for i, values in enumerate(turns) if len(values) > 1)
    amounts = [next(iter(values)) if values and i not in rejected and
               targets[i].isdisjoint(missing) else None
               for i, values in enumerate(turns)]
    observed = sum(n is not None for n in amounts)
    if rejected:
        status = "conflict"
        detail = "helper targets, operations or rotation amounts contradict the proposed roles"
    elif not observed:
        status = "unobserved"
        detail = "rotation amounts unobserved"
    elif observed < len(targets):
        status = "partial"
        detail = f"rotation evidence for {observed} of four helper roles"
        if any(n is not None and n != expected for n, expected in zip(amounts, _CHACHA_TURNS)):
            detail += ", observed subset differs from standard ChaCha"
    elif tuple(amounts) == _CHACHA_TURNS:
        status = "standard"
        detail = "standard ChaCha rotation schedule observed, round count unverified"
    else:
        status = "variant"
        detail = "consistent nonstandard rotation schedule, possible ChaCha variant"
    return dict(helper_status=status, rotation_amounts=amounts, supported=not rejected,
                reason=f"{_CHACHA_STRUCTURE} ({detail})")


def _bounds(image):
    if not isinstance(image, dict):
        return 0, 0
    return loaders._hex_int(image.get("low")), loaders._hex_int(image.get("high"))


def find(bundle, labels, constants_by_loop):
    """Add relationships without changing individual rule labels or clusters."""
    images = defaultdict(set)
    for image in bundle.get("images") or ():
        low, high = _bounds(image)
        if 0 < low < high:
            images[(image.get("path") or "").casefold()].add((low, high))

    groups = defaultdict(dict)
    for lid, loop in (bundle.get("loops") or {}).items():
        label = labels.get(lid) or {}
        thread = loop.get("thread_id")
        ins = loop.get("_disasm") or {}
        path = (loop.get("image_path") or "").casefold()
        lo, end = loop.get("header_int"), loop.get("loop_end_int")
        if (not path or thread is None or not lo or not end or end <= lo
                or loop.get("snapshot_issue") or ins.get("snapshot_issue")
                or not ins.get("disasm_ok") or ins.get("bitness") != 32
                or not ev.observed(loop)
                or label.get("image_role") not in CRYPTO_CAPABLE_ROLES):
            continue
        matches = [(a, b) for a, b in images.get(path, ()) if a <= lo < end <= b + 1]
        if len(matches) != 1:
            continue
        counts = Counter(ins.get("mnemonics") or ())
        # Only reconstruct a cycle for potential table readers or ARX loops.
        if not ((counts["movzx"] and counts["mov"] >= 2) or
                (counts["xor"] and (counts["call"] or counts["rol"] or counts["ror"]))):
            continue
        ops = ev._cycle(loop)
        if ops:
            groups[path, thread, matches[0]][lid] = (lo, end, ops)

    edges = []

    def eligible(family, lid):
        hits = (constants_by_loop or {}).get(lid)
        return (not cross_axis.rejects_family(labels[lid], family)
                and not cross_axis._s3_other_family(hits, [family.lower()]))

    for (_, _, (low, high)), sites in groups.items():
        schedules, consumers = defaultdict(list), defaultdict(list)
        rounds = {}
        for lid, (start, end, ops) in sites.items():
            tables = _tables(ops, low, high)
            if tables and eligible(AES, lid):
                if max(tables.values()) >= 4:
                    table = _schedule(ops, tables)
                    if table is not None:
                        schedules[table].append(lid)
                for table in set(_substitutions(ops, tables)):
                    consumers[table].append(lid)
            calls = [addr for addr, op, _ in ops if op in ("call", "rol", "ror")]
            if calls and eligible(CHACHA, lid):
                rounds[lid] = calls

        # Only the earliest end and latest start are needed to prove disjointness.
        for table in sorted(schedules.keys() & consumers.keys()):
            readers = consumers[table]
            earliest = min(readers, key=lambda i: sites[i][1])
            latest = max(readers, key=lambda i: sites[i][0])
            for left in schedules[table]:
                start, end, _ = sites[left]
                if sites[earliest][1] <= start:
                    right = earliest
                elif end <= sites[latest][0]:
                    right = latest
                else:
                    continue
                edges.append(dict(family=AES, loop_ids=[left, right], table_rva=table - low))
                break

        # Index outer views by shared call sites instead of trying all pairs.
        heads = {calls[0] for calls in rounds.values()}
        containers = defaultdict(list)
        for lid, calls in rounds.items():
            for pc in calls:
                if pc in heads:
                    containers[pc].append(lid)
        for left, calls in rounds.items():
            first, last, inner = sites[left]
            for right in containers[calls[0]]:
                start, end, outer = sites[right]
                if start >= first or last > end:
                    continue
                targets = _chacha(outer, inner, low, high)
                if not targets:
                    continue
                endpoints = (bundle["loops"][right], bundle["loops"][left])
                evidence = _helper_evidence(targets, inner, endpoints)
                edges.append(dict(family=CHACHA, loop_ids=[right, left],
                                  state_words=16, feedback_words=16, **evidence))
                break
    return edges
