"""Identify extended stream constructions from two cores and a direct subkey handoff."""
import re

from .. import family_shapes as shapes, loop_evidence as ev, round_counts as rc, round_evidence as rr
from ..instructions import memory_model as mem
from ..instructions.value_flow import CopyFlow

_CHACHA = "crypto.chacha_quarter"
_SALSA = "crypto.salsa20_quarter"
_SIGMA = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)
_CONSTANTS = {_CHACHA: (0, 1, 2, 3), _SALSA: (0, 5, 10, 15)}
# H-core output positions and the next core's key positions, in word order.
_LAYOUT = {
    _CHACHA: ("XChaCha20", (0, 1, 2, 3, 12, 13, 14, 15), tuple(range(4, 12))),
    _SALSA: ("XSalsa20", (0, 5, 10, 15, 6, 7, 8, 9), (1, 2, 3, 4, 11, 12, 13, 14)),
}
_REG = re.compile(r"e(?:[abcd]x|[sd]i)|r(?:[89]|1[0-5])d")


def _layers(rule):
    if rule == _CHACHA:
        yield [(i, i+4, i+8, i+12) for i in range(4)]
        yield [tuple(4*j + (i+j) % 4 for j in range(4)) for i in range(4)]
    else:
        # Salsa quarter witnesses are in update order (b, c, d, a).
        yield [tuple((5*i + 4*j) % 16 for j in (1, 2, 3, 0)) for i in range(4)]
        yield [tuple(4*i + (i+j) % 4 for j in (1, 2, 3, 0)) for i in range(4)]


def _layout(graph, rule, state, outputs):
    words = list(state)
    quarters = {inputs: result for turns, _, result, inputs in shapes._quarters(graph, rule)
                if turns == shapes.ARX[rule][1]}
    if len(quarters) != 8:
        return False
    for layer in _layers(rule):
        for indices in layer:
            result = quarters.pop(tuple(words[i] for i in indices), None)
            if not result:
                return False
            for i, value in zip(indices, result):
                words[i] = value
    return words == outputs


def _location(operand):
    if _REG.fullmatch(operand):
        return operand
    slot = mem.frame_slot(operand)
    if slot and slot[2] == 4 and not slot[1] % 4:
        return slot[:2]
    return None


def _state(body, index, enabled, bits):
    block = []
    slots = set()
    for i, (_, op, args) in enumerate(body[:-1]):
        if i == index or op in mem.FLAGS_ONLY:
            continue
        if op not in ("mov", "rol", "ror", "add", "xor"):
            return None
        dst, _, src = args.partition(", ")
        for operand in (dst, src):
            if operand == src and rr._OFFSET.fullmatch(src):
                continue
            loc = _location(operand)
            if not loc:
                return None
            if isinstance(loc, tuple):
                slots.add(loc)
        block.append((op, dst, src))
    if len(slots) != 16 or sum(op in ("rol", "ror") for op, _, _ in block) != 32:
        return None
    base, start = min(slots)
    if (base[0] != ("e" if bits == 32 else "r") or
            slots != {(base, start + i*4) for i in range(16)}):
        return None
    initial, live = {}, {}
    graph = rr._graph(block, initial=initial, live=live)
    if len(initial) != 16 or not initial.keys() <= live.keys():
        return None
    origin, width, _ = next(iter(initial))
    order = [(origin, width, (start+4*i) % (1 << width)) for i in range(16)]
    if set(order) != initial.keys():
        return None
    for rule in _LAYOUT:
        if rule in enabled and _layout(graph, rule, [initial[k] for k in order], [live[k] for k in order]):
            return rule, base, start
    return None


def _constants(flow, rule, start):
    return flow.constants([(start + 4*j, word) for j, word in zip(_CONSTANTS[rule], _SIGMA)])


def _handoff(prefix, bridge, rule, base, src, dst):
    _, first, second = _LAYOUT[rule]
    flow = CopyFlow(base)
    if mem.overlaps(src, 64, dst, 64, flow.bits):
        return None
    flow.apply(prefix)
    initial = _constants(flow, rule, src)
    # The core clobbers its input state. Only proven outputs cross this boundary.
    flow = CopyFlow(base)
    for j in first:
        flow.tag(src + 4*j, j)
    flow.apply(bridge)
    if not all(flow.copied(dst + 4*j, i) for i, j in zip(first, second)):
        return None
    return initial, _constants(flow, rule, dst)


def _initialization(ops, begin, register, value):
    for i in range(begin-1, -1, -1):
        _, op, args = ops[i]
        if op in mem.FLAGS_ONLY:
            continue
        if op not in {"mov", "lea", "xor", "add", "sub", "and", "or", "inc", "dec"}:
            break
        dst, _, operand = args.partition(", ")
        if rc._overlaps(dst, register):
            if mem.identity(op, dst, operand):
                continue
            if dst == register and op == "mov" and ev._number(operand) == value:
                return i
            break
    return None


def observe(ops, bits, enabled):
    """Require two adjacent counted, scalar, frame-backed cores in one reachable cycle."""
    if bits not in (32, 64) or not ops or hasattr(ops, "paths"):
        return None
    positions = {pc: i for i, (pc, _, _) in enumerate(ops)}
    if len(positions) != len(ops) or any(x[0] >= y[0] for x, y in zip(ops, ops[1:])):
        return None
    # Indirect transfers and conditional entries could bypass the subkey writes.
    jumps = [(i, positions.get(ev._number(arg))) for i, (_, op, arg) in enumerate(ops)
             if op.startswith(("j", "loop"))]
    if len(jumps) > 64:
        return None
    previous = None
    for end, begin in jumps:
        if begin is None or not 64 <= end - begin <= 1024:
            continue
        body = ops[begin:end+1]
        counter = rc._counter(body)
        if not counter:
            continue
        index, register, step = counter
        if not _REG.fullmatch(register):
            continue
        init = _initialization(ops, begin, register, 10 * step)
        if init is None:
            continue
        state = _state(body, index, enabled, bits)
        if not state:
            continue
        rule, base, offset = state
        if previous:
            start, first_begin, last, prior = previous
            if (last < init and prior[:2] == (rule, base) and
                    not any(target is None or start < target <= end
                            for edge, target in jumps if edge not in (last, end)) and
                    (constants := _handoff(ops[:first_begin], ops[last+1:begin],
                                           rule, base, prior[2], offset))):
                name = _LAYOUT[rule][0]
                conflict = "conflict" in constants
                label = name + "-like (altered constants)" if conflict else name
                return dict(family=shapes.ARX[rule][0], form=name.lower(), name=label,
                            status="candidate" if conflict else "inferred",
                            state_constants=list(constants), scope="subkey handoff", rounds=20,
                            subkey_words=8, core_ends=[ops[last][0], ops[end][0]],
                            evidence=f"{label} structure. Eight ordered H-core output words reach "
                                     "the second core's key slots. Both cores have ten double "
                                     f"rounds. State constants {constants[0]} and {constants[1]}. "
                                     "Nonce origin and runtime key use are unverified.")
        previous = init, begin, end, state
    return None
