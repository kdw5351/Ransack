"""Static straight-line views of separately witnessed instruction blocks.

Entry counts can contradict a possible fall-through but cannot prove dynamic
order. These views establish neither a thread sequence nor a loop count.
"""
from bisect import bisect_right

from .instructions import disasm
from .verifiers.lane_rounds import PACKED_OPS
from .loop_evidence import _GPR_FAMILY, _INDEX_REGS, _number


_MAX_PARTS = 32
_LINEAR = PACKED_OPS | disasm._MOVES | disasm._XOR | disasm._CALC | {
    "lea", "sal", "adc", "sbb", "shld", "shrd", "push", "pop", "nop",
    "aesenc", "aesenclast", "aesdec", "aesdeclast", "aeskeygenassist",
    "vaesenc", "vaesenclast", "vaesdec", "vaesdeclast", "vaeskeygenassist",
    "pshufd", "pshufb", "pslld", "psrld", "psllq", "psrlq", "pslldq", "psrldq",
    "vpshufd", "vpshufb", "vpslld", "vpsrld", "vpsllq", "vpsrlq",
}


def _flow(span, d, start, end, targets):
    """Return True for a unique next PC, False for a terminator, None on doubt."""
    if not d or not d.get("disasm_ok"):
        return None
    ops = d["instructions"]
    for _, op, arg in ops:
        if disasm.BLOCK_END.match(op) or op == "xbegin":
            target = _number(arg)
            if target:
                targets.add(target)
    if (not ops or span.entries < 2 or len(ops) != span.instructions or ops[0][0] != start
            or d.get("decoded_end") != end or d.get("bitness") not in (32, 64)
            or end > 1 << d["bitness"]):
        return None
    if any(op not in _LINEAR for _, op, _ in ops[:-1]):
        return None
    last = ops[-1][1]
    if last in _LINEAR:
        return True
    if disasm.BLOCK_END.match(last):
        return False
    return None


def _family(name):
    if name.startswith(("xmm", "ymm", "zmm")):
        return name[1:]
    return _GPR_FAMILY.get(name, name)


def linked_ranges(parts, code, engine):
    """Split fall-through paths unless each boundary carries a live data word."""
    from capstone import CS_OP_MEM, CS_OP_REG, CsError

    start = 0
    outgoing = {}
    for i, part in enumerate(parts):
        live = outgoing.copy()
        outgoing = {}
        uses_previous = False
        data = code[part.offset:part.offset + part.size]
        for ins in engine.disasm(data, part.image_base + part.rva):
            try:
                reads, writes = ins.regs_access()
            except CsError:
                live.clear()
                outgoing.clear()
                uses_previous = False
                break
            # Address registers, flags and stack movement alone are insufficient.
            direct = {o.reg for o in ins.operands if o.type == CS_OP_REG}
            copy = ins.mnemonic in disasm._MOVES
            if ins.mnemonic == "lea":
                direct.update(reads)
                if ins.operands[-1].type == CS_OP_MEM:
                    address = ins.operands[-1].mem
                    copy = not address.index and not address.disp
            zero = (ins.mnemonic in disasm._XOR | {"sub"} and len(ins.operands) >= 2
                    and ins.operands[-1].type == ins.operands[-2].type == CS_OP_REG
                    and ins.operands[-1].reg == ins.operands[-2].reg)
            if (disasm.BLOCK_END.match(ins.mnemonic)
                    or ins.mnemonic in ("cmp", "test", "nop", "push", "pop")):
                for reg in writes:
                    family = _family(ins.reg_name(reg))
                    live.pop(family, None)
                    outgoing.pop(family, None)
                continue
            if (ins.mnemonic == "mov" and len(ins.operands) == 2
                    and ins.operands[0].type == ins.operands[1].type == CS_OP_REG
                    and ins.operands[0].reg == ins.operands[1].reg):
                continue
            carried = False
            if not zero:
                for reg in reads:
                    name = ins.reg_name(reg)
                    if reg in direct and live.get(_family(name)) == name:
                        carried = True
            # A copy can relay a word, but a discarded copy proves no computation.
            if carried and not copy:
                uses_previous = True
            for reg in writes:
                name = ins.reg_name(reg)
                family = _family(name)
                live.pop(family, None)
                outgoing.pop(family, None)
                if (not zero and reg in direct and family != "rsp" and
                        (name in _INDEX_REGS or name.startswith(("xmm", "ymm", "zmm")))):
                    outgoing[family] = name
                    if carried and copy:
                        live[family] = name
        if i and not uses_previous:
            if i - start >= 2:
                yield slice(start, i)
            start = i
    if len(parts) - start >= 2:
        yield slice(start, len(parts))


def paths(decoded):
    """Yield bounded tuples of indices into (span, decoded block, role) rows."""
    addresses, targets = [], set()
    identities, bases, ambiguous = {}, {}, set()
    legacy = False
    for i, (span, d, role) in enumerate(decoded):
        if not hasattr(span, "image_id"):
            legacy = True
            continue
        base, image = span.image_base, span.image_id
        start, end = base + span.rva, base + span.rva + span.size
        flow = _flow(span, d, start, end, targets)
        # Failed or anonymous decodes still obstruct overlapping ranges.
        addresses.append((start, end, i, flow, span))
        if not base or not image:
            continue
        previous = bases.setdefault(base, image)
        if previous != image:
            ambiguous.update((previous, image))
        if not d:
            continue
        identity = base, span.main, role, d.get("bitness")
        if identities.setdefault(image, identity) != identity:
            ambiguous.add(image)

    # Consume every row so single-block checks run even on legacy captures.
    if legacy or len(addresses) < 2:
        return
    addresses.sort()
    targets = sorted(targets)
    run, instructions = [], 0
    right = 0
    for pos, (start, end, i, flow, span) in enumerate(addresses):
        following = addresses[pos + 1][0] if pos + 1 < len(addresses) else end
        n = bisect_right(targets, start)
        branch_into_body = n < len(targets) and targets[n] < end
        blocked = (flow is None or not span.image_id or not span.image_base
                   or span.image_id in ambiguous or branch_into_body
                   or start < right or following < end)
        if run:
            prev = addresses[pos - 1][-1]
            join = (not blocked and start == right and prev.image_id == span.image_id
                    and prev.offset + prev.size == span.offset and prev.entries == span.entries
                    and not (n and targets[n - 1] == start))
            if (not join or len(run) >= _MAX_PARTS
                    or instructions + span.instructions > disasm.MAX_BLOCK_INSTRUCTIONS):
                if len(run) > 1:
                    yield tuple(run)
                # Keep one shared member when a length cap cuts a long chain.
                if join and prev.instructions + span.instructions <= disasm.MAX_BLOCK_INSTRUCTIONS:
                    run, instructions = [run[-1]], prev.instructions
                else:
                    run, instructions = [], 0
        right = max(right, end)
        if not blocked:
            run.append(i)
            instructions += span.instructions
        if not flow:
            if len(run) > 1:
                yield tuple(run)
            run, instructions = [], 0
    if len(run) > 1:
        yield tuple(run)
