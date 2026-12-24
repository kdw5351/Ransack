"""Identify a connected XXTEA MX expression in inert x86 instruction views.

The witness concerns a 32-bit word transformation. Neither a full schedule,
the key contents, nor an association with a file is inferred here.
"""
from collections import Counter

from ..calls.leaf_calls import regions
from ..instructions import iteration_context
from ..instructions.word_flow import IndexedFlow, pairs as _pairs


def _other(g, i, term):
    return next((y for x, y in _pairs(g, i, "xor") if x == term), None)


def _mixed(g, i):
    """The two shift pairs must exchange the exact same input definitions."""
    for a, b in _pairs(g, i, "add"):
        for u, v in _pairs(g, a, "xor"):
            if g[u][0] != "shr" or g[v][0] != "shl" or g[u][2] != 5 or g[v][2] != 2:
                continue
            z, y = g[u][1], g[v][1]
            if z == y or any(g[j][0] in ("imm", "address") for j in (z, y)):
                continue
            if any(g[x] == ("shr", y, 3) and g[t] == ("shl", z, 4)
                   for x, t in _pairs(g, b, "xor")):
                yield z, y


def _unmask(g, i, mask):
    return next((x for x, n in _pairs(g, i, "and") if g[n] == ("imm", mask)), None)


def _selector(g, cell, total):
    """Resolve either a scaled word index or an already-scaled byte offset."""
    base, index, scale, _ = cell
    if index is None:
        index = base
    if index is None or scale not in (1, 4):
        return None
    if scale == 1 and g[index][0] == "shl" and g[index][2] == 2:
        index, scale = g[index][1], 4
    mask = 3 if scale == 4 else 12
    joined = _unmask(g, index, mask)
    for u, v in _pairs(g, index if joined is None else joined, "xor"):
        x, y = _unmask(g, u, mask), _unmask(g, v, mask)
        if joined is None and (x is None or y is None):
            continue
        p = u if x is None else x
        e = v if y is None else y
        if scale == 4 and g[e] == ("shr", total, 2):
            return p
        if scale == 1 and e == total and g[p][0] == "shl" and g[p][2] == 2:
            return g[p][1]
    return None


def _cores(g):
    for mx, row in enumerate(g):
        if row[0] != "xor":
            continue
        for mix, paired in _pairs(g, mx, "xor"):
            for z, y in _mixed(g, mix):
                for sy, kz in _pairs(g, paired, "add"):
                    total, key = _other(g, sy, y), _other(g, kz, z)
                    if None in (total, key) or len({total, key, y, z}) != 4:
                        continue
                    if g[key][0] != "load" or g[total][0] in ("imm", "address"):
                        continue
                    source = g[key][1]
                    p = _selector(g, source, total)
                    if p is not None and (p in (y, z, total, key) or g[p][0] == "imm"):
                        continue
                    if p is None and (source[1] is None or source[2] != 4):
                        continue
                    yield mx, y, z, total, key, p


def _result(missing, pc=None):
    return dict(name="XXTEA", form="xxtea", scope="round core",
                status="candidate" if missing else "inferred",
                evidence=("Connected MX shifts and additions, unresolved " + ", ".join(missing)
                          if missing else "Connected MX, sum-dependent four-word selection "
                                          "and same-index state update"),
                missing=missing, **({"update_pc": pc} if pc is not None else {}))


def _depends(g, node, forbidden):
    """A base derived from a position or a selector cannot represent a fixed table."""
    seen, todo = set(), [node]
    while todo:
        i = todo.pop()
        if i is None or i in seen:
            continue
        if i in forbidden:
            return True
        seen.add(i)
        op, *args = g[i]
        if op in ("address", "load"):
            todo.extend(args[0][:2])
        elif op in ("shl", "shr", "low"):
            todo.append(args[0])
        elif op not in ("imm", "input"):
            todo.extend(args)
    return False


def _check(words):
    g = words.nodes
    hint = None
    updates = {}
    for cell, (value, previous, pc) in words.stores.items():
        op = g[value][0]
        if op not in ("add", "sub"):
            continue
        pairs = _pairs(g, value, "add") if op == "add" else (g[value][1:],)
        for old, mix in pairs:
            if old == previous and g[old] == ("load", cell):
                updates.setdefault(mix, []).append((cell, op, pc))
    for mix, y, z, total, key, p in _cores(g):
        if p is not None and hint is None:
            hint = _result(["state write"])
        for cell, op, pc in updates.get(mix, ()):
            if not words.linked_update(pc, cell, z if op == "add" else y, 1 if op == "add" else -1):
                continue
            base, index, scale, off = cell
            if g[key][1] == cell or any(g[q] == ("load", cell) for q in (total, y, z)):
                continue
            neighbor = y if op == "add" else z
            expected = (off + (4 if op == "add" else -4)) % (1 << words.address_bits)
            missing = []
            if p is None:
                missing.append("sum-dependent key index")
            elif (index != p and index != words.narrowed.get(p)) or scale != 4:
                missing.append("shared word position")
            elif _depends(g, p, {total, y, z}) or _depends(g, base, {p, total, y, z}):
                missing.append("independent word position")
            if g[neighbor] != ("load", (base, index, scale, expected)):
                missing.append("adjacent word")
            key_base, key_index, _, _ = g[key][1]
            if (not words.separate_table(cell, g[key][1], 16)
                    or (key_base != base and (_depends(g, key_base, {base}) or _depends(g, base, {key_base})))
                    or (key_index is not None and _depends(g, key_base, {p, total, key_index, y, z}))):
                missing.append("separate key table")
            if not missing:
                return _result([], pc)
            if len(missing) == 1:
                hint = _result(missing, pc)
    return hint


def observe(ops, bitness, loop=None, peers=()):
    """Use a local witness or a separately observed nested iteration."""
    if bitness not in (32, 64) or not ops:
        return None
    counts = Counter(op for _, op, _ in ops)
    if counts["shr"] < 2 or counts["xor"] < 5:
        return None
    candidate = None
    for part in regions(ops, {}):
        if len(part) < 12:
            continue
        frame = IndexedFlow(bitness)
        interrupted = False
        for pos, (pc, op, text) in enumerate(part):
            try:
                frame.apply(pc, op, text)
            except ValueError:
                row = _check(frame)
                if row and row["status"] == "inferred" and not interrupted:
                    if all(m in ("mov", "add", "sub", "xor", "or", "and", "inc", "dec",
                                 "shr", "shl", "sar", "sal", "lea", "nop", "test", "cmp")
                           and "[" not in arg.partition(", ")[0] for _, m, arg in part[pos:]):
                        return row
                    row = _result(["state preservation"], row.get("update_pc"))
                elif row and row["status"] == "inferred":
                    row = _result(["address provenance"], row.get("update_pc"))
                candidate = row or candidate
                # A new expression can be a lead, but fresh register names
                # cannot prove independence across an unsupported instruction.
                interrupted = True
                frame = IndexedFlow(bitness)
        row = _check(frame)
        if row and row["status"] == "inferred":
            if not interrupted:
                return row
            row = _result(["address provenance"], row.get("update_pc"))
        candidate = row or candidate
    for cycle in iteration_context.nested(loop, peers):
        try:
            frame = IndexedFlow.carried(bitness, cycle)
        except ValueError:
            continue
        row = _check(frame)
        if row and row["status"] == "inferred":
            row["context_loops"] = [cycle.inner_id]
            row["evidence"] += " across a captured nested loop and its preheader"
            return row
    return candidate
