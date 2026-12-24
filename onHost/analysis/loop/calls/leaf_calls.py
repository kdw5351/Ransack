"""Summarize observed direct x86 calls to captured, side-effect-free leaves."""
from bisect import bisect_right
import re

from ...loaders import _hex_int
from .. import loop_evidence as ev
from ..instructions import disasm


_REG = r"e(?:[abcd]x|[sd]i|bp)"
_INT = r"(?:0x[0-9a-f]+|\d+)"
_LOAD = re.compile(rf"eax, dword ptr \[{_REG}(?: [+-] {_INT})?\]")
_SLOT = re.compile(rf"dword ptr \[esp(?: \+ ({_INT}))?\]")
_REGISTER = re.compile(_REG)
_ROTATE = re.compile(rf"eax, ({_INT})")
_READ = re.compile(rf"dword ptr \[{_REG}(?:\*[1248])?(?: [+-] {_INT})?\]")
_PLAIN = frozenset(("mov", "lea", "add", "sub", "xor", "and", "or", "not",
                    "shl", "sal", "shr", "sar", "rol", "ror", "test", "cmp", "nop"))


def _leaf(body):
    if len(body) < 2 or body[0][1] != "mov":
        return None
    arg = body[0][2]
    if _LOAD.fullmatch(arg) and body[1][1:] == ("ret", ""):
        return "mov", arg
    if (len(body) < 3 or arg != "eax, dword ptr [esp + 4]"
            or body[2][1:] != ("ret", "")):
        return None
    _, op, args = body[1]
    dst, _, src = args.partition(", ")
    amount = ev._number(src) % 32
    if dst == "eax" and op in ("rol", "ror") and 0 < amount < 32:
        return op, f"eax, {amount}"
    return None


def _images(images):
    """Drop remapped or overlapping address ranges, including duplicate loads."""
    rows = sorted((_hex_int(i.get("low")), _hex_int(i.get("high")),
                   str(i.get("path") or "").casefold(), bool(i.get("main")))
                  for i in images if isinstance(i, dict))
    result = {}
    right = 0
    for n, (base, end, path, main) in enumerate(rows):
        if (right < base <= end <= 0xffffffff and path
                and (n + 1 == len(rows) or end < rows[n + 1][0])):
            result[base] = end, path, main
        right = max(right, end)
    return result


def regions(ops, leaves=None):
    """Split at transfers and incoming branches. Only known calls can be summarized."""
    leaders = {ev._number(arg) for _, op, arg in ops if ev.control_op(op).startswith(("j", "loop"))}
    edges = getattr(ops, "next_pc", None)
    region = []
    for ins in ops:
        pc, op, _ = ins
        if region and (pc in leaders or (edges is not None and pc not in edges.get(region[-1][0], ()))):
            yield region
            region = []
        known = op == "call" and (leaves is None or pc in leaves)
        if not known and (disasm.BLOCK_END.match(ev.control_op(op))
                          or op in ev._RETURN or op == "xbegin"):
            if region:
                yield region
                region = []
        else:
            region.append(ins)
    if region:
        yield region


def _observed_calls(loop, base, end):
    refs = {}
    for ref in loop.get("control_transfer_refs") or ():
        if not isinstance(ref, dict) or ref.get("kind") != "call":
            continue
        pc = _hex_int(ref.get("address"))
        if ref.get("multiple_targets") is True or pc in refs:
            refs[pc] = None
        elif ref.get("target_source") == "observed" and ref.get("multiple_targets") is False:
            target = _hex_int(ref.get("target_address"))
            if target:
                refs[pc] = target
    if not refs:
        return
    for pc, op, arg in ev._cycle(loop):
        if op != "call" or pc not in refs:
            continue
        target = ev._number(arg)
        if refs[pc] is None or (target and refs[pc] != target):
            loop.setdefault("_helper_conflicts", set()).add(pc)
        elif base <= target <= end:
            yield pc, target


def _conflicts(bodies, snapshots, spans, code, wanted):
    """Check partial overlaps as well as captures starting at the entry PC."""
    expected, bad = {}, set()
    for entry, (ops, raw) in bodies.items():
        for pc, op, arg in ops:
            expected.setdefault(pc, []).append((entry, op, arg))
    starts = sorted(bodies)

    def compare(start, raw, base):
        if not raw:
            return
        # The longest leaf is three x86 instructions of at most 15 bytes each.
        pos = bisect_right(starts, start - 45)
        end = start + len(raw)
        while pos < len(starts) and starts[pos] < end:
            entry = starts[pos]
            pos += 1
            known = bodies[entry][1]
            if not known or entry + len(known) <= start:
                continue
            lo, hi = max(start, entry), min(end, entry + len(known))
            if (wanted[entry] != base or
                    raw[lo-start:hi-start] != known[lo-entry:hi-entry]):
                bad.add(entry)

    for ops, raw, base in snapshots:
        compare(ops[0][0], raw, base)
        for pc, op, arg in ops:
            for entry, known_op, known_arg in expected.get(pc, ()):
                if (op, arg) != (known_op, known_arg):
                    bad.add(entry)
    view = memoryview(code)
    for span in spans:
        base = getattr(span, "image_base", 0)
        compare(base + span.rva, view[span.offset:span.offset+span.size], base)
    return bad


def attach(valid_loops, images, spans=(), code=b""):
    """Build loop-local evidence from a single process's validated snapshots."""
    layouts = _images(images)
    bases = sorted(layouts)
    callers, snapshots, wanted = [], [], {}
    headers = {}
    for loop in valid_loops.values():
        loop.pop("_observed_latches", None)
        loop.pop("_leaf_calls", None)
        loop.pop("_verified_leaf_calls", None)
        loop.pop("_helper_conflicts", None)
        d = loop.get("_disasm") or {}
        if not (ev.valid_snapshot(loop) and d.get("bitness") == 32
                and d.get("bitness_source") != "default"):
            continue
        start = d["instructions"][0][0]
        pos = bisect_right(bases, start)
        if not pos:
            continue
        base = bases[pos - 1]
        end, path, _ = layouts[base]
        if (not start < d.get("decoded_end", 0) <= end + 1
                or path != str(loop.get("image_path") or "").casefold()):
            continue
        snapshots.append((d["instructions"], loop.get("_snapshot_bytes"), base))
        # Distinct completed backedges at one header can attest to both
        # arms of a dispatch. Total iteration counts may combine threads.
        _, op, arg = d["instructions"][-1]
        if op == "jmp" and ev._number(arg) == start and (scope := ev.capture_scope(loop)):
            headers.setdefault((base, scope, start), []).append(loop)
        if ev.observed(loop) and d.get("activity", {}).get("calls"):
            for pc, target in _observed_calls(loop, base, end):
                callers.append((loop, pc, target))
                wanted[target] = base
    for peers in headers.values():
        latches = frozenset(item["backedge_int"] for item in peers)
        if len(latches) < 2:
            continue
        longest = max((item["_snapshot_bytes"] for item in peers), key=len)
        if all(longest.startswith(item["_snapshot_bytes"]) for item in peers):
            for item in peers:
                item["_observed_latches"] = latches
    if not callers:
        return

    leaves, bodies = {}, {}

    def record(addr, body, raw):
        summary = _leaf(body)
        if not summary and len(body) < 3 and not any(op == "ret" for _, op, _ in body):
            return
        if not summary or leaves.setdefault(addr, summary) != summary:
            leaves[addr] = None
            return
        body = body[:2 if summary[0] == "mov" else 3]
        length = body[-1][0] + 1 - addr
        if raw and (not 0 < length <= 45 or len(raw) < length or raw[length-1] != 0xc3):
            leaves[addr] = None
            return
        bodies[addr] = body, raw[:length] if raw else None

    for ops, raw, _ in snapshots:
        for i, (pc, _, _) in enumerate(ops):
            if pc in wanted:
                offset = pc - ops[0][0]
                record(pc, ops[i:i+3], raw[offset:offset+45] if raw else None)
    engine = disasm._md_for(32) if spans else None
    identities = {}
    for span in spans:
        base = getattr(span, "image_base", 0)
        if base in layouts and identities.setdefault(base, span.image_id) != span.image_id:
            identities[base] = None
    for span in spans:
        base = getattr(span, "image_base", 0)
        pc = base + span.rva
        if wanted.get(pc) != base:
            continue
        end, _, main = layouts[base]
        body = ()
        raw = code[span.offset:span.offset+span.size]
        if (engine and identities[base] and main == span.main and pc + span.size <= end + 1
                and span.instructions in (1, 2, 3)):
            body = [(a, op, arg) for a, _, op, arg in engine.disasm_lite(raw, pc)]
            if (len(body) != span.instructions or body[-1][1:] != ("ret", "")
                    or body[-1][0] + 1 != pc + span.size
                    or any(disasm.BLOCK_END.match(op) for _, op, _ in body[:-1])):
                body = ()
        record(pc, body, raw)
    bad = _conflicts(bodies, snapshots, spans, code, wanted) if bodies else set()
    for loop, pc, target in callers:
        if target in bad or not identities.get(wanted[target], True) or leaves.get(target, ()) is None:
            loop.setdefault("_helper_conflicts", set()).add(pc)
        elif target in leaves:
            loop.setdefault("_verified_leaf_calls", {})[pc] = (target, *leaves[target])
    # The complete-call map is for consumers of whole regions. Retain
    # independently verified calls for views on either side of a barrier.
    for loop in valid_loops.values():
        verified = loop.get("_verified_leaf_calls")
        if not verified:
            continue
        for part in regions(ev._cycle(loop)):
            calls = [pc for pc, op, _ in part if op == "call"]
            if calls and all(pc in verified for pc in calls):
                loop.setdefault("_leaf_calls", {}).update((pc, verified[pc]) for pc in calls)


def _slot(text, depth):
    """Canonicalize a caller word in terms of ESP at segment entry."""
    match = _SLOT.fullmatch(text)
    if not match:
        return None
    offset = ev._number(match[1]) - depth
    if 0 <= offset < 0x80000000 and offset % 4 == 0:
        return f"dword ptr [esp + {offset}]"
    return None


def _summary(leaf, arg):
    if not isinstance(leaf, tuple) or len(leaf) != 3:
        return None
    target, op, text = leaf
    if not (type(target) is int and 0 < target <= 0xffffffff
            and target == ev._number(arg) and isinstance(text, str)):
        return None
    if op == "mov" and _LOAD.fullmatch(text):
        return op, text
    match = _ROTATE.fullmatch(text)
    if op in ("rol", "ror") and match:
        amount = ev._number(match[1]) % 32
        if amount:
            return op, f"eax, {amount}"
    return None


def normalize(ops, index):
    """Summarize a straight-line segment with balanced caller cleanup.

    Delay the argument load until its call only if the source word survives.
    Extra entries in the loop-wide index may belong to other segments.
    """
    if not index or not isinstance(index, dict) or not ops or hasattr(ops, "paths"):
        return ops
    if any(not isinstance(ins, (tuple, list)) or len(ins) != 3
           or type(ins[0]) is not int or not 0 <= ins[0] <= 0xffffffff
           or not isinstance(ins[1], str) or not isinstance(ins[2], str)
           for ins in ops):
        return ops
    out, depth, used = [], 0, 0
    pending = None
    reads = set()
    stack_arguments = any(op == "push" for _, op, _ in ops)
    for i, (pc, op, arg) in enumerate(ops):
        if (i and pc <= ops[i - 1][0]) or (pc in index and op != "call"):
            return ops
        if i == len(ops) - 1 and op.startswith(("j", "loop")):
            out.append((pc, op, arg))
        elif op == "push":
            if pending is not None:
                return ops
            pending = arg if _REGISTER.fullmatch(arg) else _slot(arg, depth)
            if pending is None:
                return ops
            depth += 4
        elif op == "call":
            leaf = _summary(index.get(pc), arg)
            if not leaf:
                return ops
            if leaf[0] == "mov":
                if stack_arguments:
                    return ops
            else:
                if pending is None:
                    return ops
                if pending != "eax":
                    origin = ops[i - 1][0] if ops[i - 1][1] == "push" else pc
                    out.append((origin, "mov", "eax, " + pending))
                pending = None
            out.append((pc, *leaf))
            used += 1
        elif op == "add" and arg.startswith("esp, "):
            cleanup = ev._number(arg[5:])
            if pending is not None or cleanup % 4 or not 0 < cleanup <= depth:
                return ops
            depth -= cleanup
        elif op in _PLAIN:
            dst, sep, src = arg.partition(", ")
            if op == "nop":
                out.append((pc, op, arg))
                continue
            if (op == "not") != (not sep) or (sep and not src):
                return ops
            if not _REGISTER.fullmatch(dst):
                dst = _slot(dst, depth)
                if dst is None or "[" in src:
                    return ops
            if dst == pending and op not in ("test", "cmp"):
                return ops
            if re.search(r"\b(?:esp|sp)\b", src):
                src = _slot(src, depth)
                if src is None:
                    return ops
            elif stack_arguments and "[" in src and op != "lea":
                # An independent read is opaque. Never assume its value
                # survives a store, a push or a changed address register.
                if not _READ.fullmatch(src) or src in reads:
                    return ops
                reads.add(src)
            out.append((pc, op, dst + sep + src))
        else:
            return ops
    return out if used and not depth and pending is None else ops
