"""Bounded views of direct calls in observed, unambiguous image blocks."""
from bisect import bisect_right
from collections import defaultdict

from ..instructions import disasm
from ..loop_evidence import _number, control_op


def _short_stack_op(ins, code, span, base):
    # disasm_lite omits the operand width of an immediate push or a return.
    for addr, size, op, _ in ins:
        if control_op(op) not in ("call", "ret", "push", "pop", "jmp"):
            continue
        pos = span.offset + addr - (base + span.rva)
        for prefix in code[pos:pos + size]:
            if prefix == 0x66:
                return True
            if prefix not in (0xf0, 0xf2, 0xf3, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x67):
                break
    return False


class Image:
    def __init__(self, spans, blocks):
        self.spans = spans
        self.blocks = blocks
        self.targets = frozenset(_number(ops[-1][2]) for ops in blocks.values()
                                 if ops[-1][1] == "call" and _number(ops[-1][2]) in blocks)
        self.branches = frozenset(_number(ops[-1][2]) for ops in blocks.values()
                                  if ops[-1][1].startswith(("j", "loop", "call")))
        self.predecessor = {}
        destinations = sorted(self.branches)
        interiors = set()
        for pc in blocks:
            if pc not in spans:
                continue
            end = pc + spans[pc].size
            pos = bisect_right(destinations, pc)
            if pos < len(destinations) and destinations[pos] < end:
                interiors.add(pc)
        self.calls = {ops[-1][0]: pc for pc, ops in blocks.items()
                      if ops[-1][1] == "call" and pc not in interiors}
        for pc, ops in blocks.items():
            if pc not in spans or pc in interiors or disasm.BLOCK_END.match(ops[-1][1]):
                continue
            nxt = pc + spans[pc].size
            entries = getattr(spans[pc], "entries", None)
            if (nxt in blocks and nxt in spans and nxt not in self.branches
                    and nxt not in interiors and entries == getattr(spans[nxt], "entries", None)):
                self.predecessor[nxt] = pc

    def body(self, start, limit=1024):
        """Only follow complete straight-line bodies, including direct tail jumps."""
        seen = set()
        result = []
        pc = start
        while pc in self.blocks and pc not in seen:
            seen.add(pc)
            ops = self.blocks[pc]
            limit -= len(ops)
            if limit < 0:
                return ()
            _, op, src = ops[-1]
            if op == "jmp":
                result.extend(ops[:-1])
                pc = _number(src)
                continue
            result.extend(ops)
            if op == "ret":
                return tuple(result)
            if op == "call":
                if _number(src) not in self.blocks:
                    return ()
            elif disasm.BLOCK_END.match(op):
                return ()
            if pc not in self.spans:
                return ()
            pc += self.spans[pc].size
        return ()


def caller(image, pc, limit=128):
    """Return the call and its unambiguous straight-line setup, in PC order."""
    if not hasattr(image, "predecessor"):
        return next((tuple(ops) for ops in image.blocks.values()
                     if ops[-1][:2] == (pc, "call")), ())
    start = image.calls.get(pc)
    if start is None:
        return ()
    pieces = [image.blocks[start]]
    remaining = limit - len(pieces[0])
    while start in image.predecessor:
        start = image.predecessor[start]
        part = image.blocks[start]
        remaining -= len(part)
        if remaining < 0:
            break
        pieces.append(part)
    return tuple(ins for part in reversed(pieces) for ins in part)


def images(spans, code, *, bitness=32):
    """Build one index per image. Ambiguous mappings never contribute call edges."""
    if bitness != 32:
        return
    engine = disasm._md_for(bitness)
    groups = defaultdict(list)
    owners = defaultdict(set)
    for span in spans:
        if getattr(span, "image_id", None) and span.image_base:
            groups[span.image_id].append(span)
            owners[span.image_base].add(span.image_id)
    for rows in groups.values():
        base = rows[0].image_base
        if len(owners[base]) != 1 or any(s.image_base != base for s in rows):
            continue
        windows, decoded = {}, {}
        i = 0
        while i < len(rows):
            # Instrumentation may split a previously recorded straight line at
            # a new entry point. Admit only the common, identically decoded suffix.
            first = i
            end = rows[i].rva + rows[i].size
            i += 1
            while i < len(rows) and rows[i].rva < end:
                end = max(end, rows[i].rva + rows[i].size)
                i += 1
            # A common suffix may itself be stored as several adjoining blocks.
            # Accept it only if every older overlapping view agrees on every byte
            # and every instruction boundary through the same end.
            chain = i - 1
            while chain > first and rows[chain-1].rva + rows[chain-1].size == rows[chain].rva:
                chain -= 1
            parts = rows[chain:i]
            if saved := _common_suffix(engine, base, rows[first:chain], parts, code, end):
                windows.update((base + s.rva, s) for s in parts)
                decoded.update(saved)
        if decoded:
            yield Image(windows, decoded)


def _common_suffix(engine, base, earlier, parts, code, end):
    if (parts[-1].rva + parts[-1].size != end or
            sum(s.instructions for s in parts) > disasm.MAX_BLOCK_INSTRUCTIONS):
        return None
    saved = {}
    tail = []
    for s in parts:
        start = base + s.rva
        ins = list(engine.disasm_lite(code[s.offset:s.offset+s.size], start))
        if (not ins or len(ins) != s.instructions or ins[-1][0] + ins[-1][1] != start + s.size
                or _short_stack_op(ins, code, s, base)):
            return None
        tail.extend(ins)
        saved[start] = tuple((pc, control_op(op), arg) for pc, _, op, arg in ins)
    if (any(disasm.BLOCK_END.match(op) for _, _, op, _ in tail[:-1])
            or any(op == "xbegin" for _, _, op, _ in tail)):
        return None
    if not earlier:
        return saved
    # Block payloads need not be adjacent in the trace container.
    raw = b"".join(code[s.offset:s.offset+s.size] for s in parts)
    if any(not _same_tail(engine, base, row, end, code, tail, parts[0], raw)
           for row in earlier):
        return None
    return saved


def _same_tail(engine, base, prior, end, code, tail, s, raw):
    if (prior.rva + prior.size != end or prior.rva >= s.rva
            or not len(tail) < prior.instructions <= disasm.MAX_BLOCK_INSTRUCTIONS
            or code[prior.offset+prior.size-len(raw):prior.offset+prior.size] != raw):
        return False
    ops = list(engine.disasm_lite(code[prior.offset:prior.offset+prior.size], base+prior.rva))
    return (len(ops) == prior.instructions and ops[-len(tail):] == tail
            and not any(disasm.BLOCK_END.match(op) or op == "xbegin" for _, _, op, _ in ops[:-len(tail)]))


def extend(rules, spans, code, roles):
    """Keep direct-call evidence in the normal block inventory, scoped to its image."""
    from . import arx_calls, table_calls

    seen = set()
    indexed = {}
    for image in images(spans, code):
        if not image.targets:
            continue
        sample = next(iter(image.spans.values()))
        base, ident = sample.image_base, sample.image_id
        for site in rules["rule_sites"]:
            if site.get("image_id") != ident or not site.get("index_slots"):
                continue
            target = base + site["rva"]
            if target not in image.blocks or image.spans[target].size != site["size"]:
                continue
            # Index constants alone cannot rule out aliasing the argument stack.
            indexed[ident, target, site["family"]] = site
        for recognizer in (arx_calls, table_calls):
            for record in recognizer.find(image):
                site = dict(record)
                pc = site.pop("pc")
                span = image.spans.get(pc)
                if not span:
                    continue
                caller_pc = site.pop("call_pc", None) or site.pop("caller_pc", None)
                key = (ident, pc, caller_pc, site["family"], site["status"], site["evidence"],
                       tuple(site.get("rotation_amounts", ())), tuple(site.get("shift_amounts", ())),
                       site.get("sum_step"))
                if key in seen or site["rule"] not in rules["rules"]:
                    continue
                seen.add(key)
                if caller_pc is not None:
                    site["caller_rva"] = caller_pc - base
                if "call_pcs" in site:
                    site["caller_rvas"] = [p - base for p in site.pop("call_pcs")]
                if "call_targets" in site:
                    site["callee_rvas"] = [t-base for t in site.pop("call_targets")]
                site.update(image_id=ident, image_base=base, main=span.main, image_role=roles[ident],
                            rva=span.rva, size=span.size, entries=span.entries, direct_call=True)
                prior = indexed.get((ident, pc, site["family"]))
                if prior is not None and site["status"] == "inferred":
                    prior.update(site, structural_only=False)
                    continue
                bucket = "family_candidates" if site["status"] == "candidate" else "rule_sites"
                rules[bucket].append(site)
