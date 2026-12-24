"""Prove a pair of complementary traversals of a direct conditional cycle."""
from dataclasses import dataclass

from .. import round_evidence
from ..loop_evidence import _number
from . import memory_model as mem
from .iteration_context import KnownBits

_DATA = {"mov", "lea", "xor", "add", "sub", "and", "or", "shr", "shl", "sal",
         "rol", "ror", "inc", "dec"}
_ZERO = {"je", "jz", "jne", "jnz"}


def _root(reg):
    return (mem.register(reg) or (None,))[0]


def _word_name(root):
    return root + "d" if root[1].isdigit() else "e" + root[1:]


def _guard(op, arg):
    reg, _, right = arg.partition(", ")
    root = _root(reg)
    if not root or root == "rsp" or reg.endswith("h") or mem.width(reg) > 4:
        return None
    if op == "test" and right in ("1", "0x1"):
        return root, "bit"
    if (op == "test" and right == reg) or (op == "cmp" and right in ("0", "0x0")):
        return root, "zero"
    return None


def _step(op, dst, src):
    if op == "inc" or (op == "add" and src in ("1", "0x1")):
        return "increment"
    if op == "xor" and src in ("1", "0x1") and not dst.endswith("h"):
        return "toggle"
    return None


def _precheck(prior, root):
    """Only a separate value compared against an external bound may exit early."""
    _, op, arg = prior
    reg, _, bound = arg.partition(", ")
    if (op != "cmp" or _root(reg) in (None, root) or mem.width(reg) != 4
            or not bound.startswith("dword ptr [")):
        return False
    try:
        base, sub, _, _ = mem.parse_address(bound[10:], _root, 32, lambda _: None)
    except ValueError:
        return False
    return sub is None and base not in (None, root)


def _transition(body, guard):
    """Require a single flip of a live selector, or a proved reload/update/spill."""
    root, mode = guard
    changes = []
    stores = []
    for i, (_, op, arg) in enumerate(body):
        dst, _, src = arg.partition(", ")
        if _root(dst) == root:
            changes.append((i, op, dst, src))
        if "[" in dst:
            slot = mem.frame_slot(dst)
            if not slot or slot[0] != "esp" or slot[2] != 4:
                return None
            stores.append((i, op, slot[1], src))
    if not changes:
        return None
    index, op, dst, src = changes[-1]
    step = _step(op, dst, src)
    if not step or (mode == "zero" and step != "toggle"):
        return None
    if len(changes) == 1:
        return step, None
    # A temporary can borrow the selector register. Confirm the same spill
    # carries the next iteration's input and no overlapping store replaces it.
    _, move, reg, operand = changes[-2]
    slot = mem.frame_slot(operand)
    if (move != "mov" or reg != dst or not slot or slot[0] != "esp" or slot[2] != 4
            or mode != "bit"):
        return None
    writes = [(i, op, off, value) for i, op, off, value in stores
              if mem.overlaps(off, 4, slot[1], 4)]
    if len(writes) != 1 or writes[0][0] <= index or writes[0][1:] != ("mov", slot[1], dst):
        return None
    return step, slot[1]


def _limit(condition, comparison, root, body):
    """A counted latch must allow either parity to return to the header."""
    _, op, arg = comparison
    left, _, right = arg.partition(", ")
    if op != "cmp" or _root(left) != root or mem.width(left) != 4:
        return False
    if condition not in ("jb", "jl", "jne", "jnz"):
        return False
    if _root(right):
        return (_root(right) != root and mem.width(right) == 4 and
                all(_root(text.partition(", ")[0]) != _root(right) for _, _, text in body))
    return 2 < _number(right) <= 0x7fffffff


def _propagate(graph, entry, constraint):
    """Evaluate only what the selected entry arm implies, in definition order."""
    values = []
    unknown = KnownBits.unknown(32)
    for index, (op, *args) in enumerate(graph):
        prev = graph.value_id(index)
        if index == entry:
            result = constraint
        elif prev < index:
            result = values[prev]
        elif op == "imm":
            result = KnownBits.literal(args[0], 32)
        elif type(op) is int:
            result = values[args[0]].rotate(op)
        elif op in ("shr", "shl") and args[1] is not None:
            result = values[args[0]].shift(args[1] if op == "shl" else -args[1])
        elif op in ("and", "or", "xor", "add", "sub"):
            a, b = (values[n] for n in args)
            result = {"and": a.intersect, "or": a.union, "xor": a.xor,
                      "add": a.add, "sub": a.sub}[op](b)
        else:
            result = unknown
        values.append(result)
    return values


@dataclass
class _Arm:
    body: list
    visited: set
    transition: tuple
    latch: int
    exits: set
    selector: str
    constraint: KnownBits

    def reaches(self, other):
        """A taken equality exit prevents the next arm from consuming this state."""
        if not other.exits:
            return True
        comparisons = dict.fromkeys(other.exits)
        effects = [(op, dst, src) for _, op, text in self.body
                   for dst, _, src in (text.partition(", "),)]
        entry, locations = {self.selector: None}, {}
        graph = round_evidence._graph(effects, comparisons=comparisons,
                                      entry_values=entry, comparison_nodes=locations)
        if any(comparisons.values()):
            return False
        values = _propagate(graph, entry[self.selector], self.constraint)
        for left, right in locations.values():
            value = values[left].integer
            if value is not None and value == values[right].integer:
                return False
        return True


def _arm(ops, index, guard, phase):
    root, mode = guard
    start = pc = ops[0][0]
    body, visited = [], set()
    exits = set()
    prior = None
    changed = False
    while pc not in visited:
        visited.add(pc)
        pos = index[pc]
        ins = ops[pos]
        _, op, arg = ins
        next_pc = ops[pos+1][0] if pos+1 < len(ops) else None
        edges = ops.next_pc.get(pc, ())
        if op.startswith("j"):
            target = _number(arg)
            if op == "jmp":
                next_pc = target
            elif not prior:
                return None
            elif op in _ZERO and _guard(*prior[1:]) == guard:
                if changed or len(edges) != 2:
                    return None
                if mode == "zero" and prior[2].partition(", ")[0] != ops[0][2].partition(", ")[0]:
                    return None
                if phase == int(op in ("jne", "jnz")):
                    next_pc = target
            elif (target == start and len(edges) == 1 and mode == "bit"
                  and _limit(op, prior, root, body)):
                next_pc = start
            elif (op in ("je", "jz") and target > ops[-1][0] and len(edges) == 1
                  and not body and _precheck(prior, root)):
                exits.add(tuple(prior[2].split(", ", 1)))
            else:
                return None
        elif op in _DATA:
            dst, _, src = arg.partition(", ")
            if _root(dst) == "rsp":
                return None
            if _root(dst) == root:
                changed = True
                if mem.width(dst) < 4 and _step(op, dst, src) == "toggle":
                    # XOR of bit zero leaves all higher bits of the word intact.
                    dst = _word_name(root)
                    ins = (pc, op, dst + ", 1")
            if mem.width(dst) != 4:
                return None
            if op in ("inc", "dec"):
                ins = (pc, "add" if op == "inc" else "sub", dst + ", 1")
            body.append(ins)
        elif op not in ("cmp", "test", "nop"):
            return None
        if next_pc not in index or next_pc not in edges:
            return None
        pc = next_pc
        prior = ins
    if pc != start or not body:
        return None
    transition = _transition(body, guard)
    if transition:
        # A parity test constrains just one bit. Returning from nonzero to
        # zero via XOR 1 requires exactly 1 within the tested register width.
        tested = ops[0][2].partition(", ")[0]
        mask = 1 if mode == "bit" else (1 << (8 * mem.width(tested))) - 1
        constraint = KnownBits(phase, mem.offset(~mask) | phase)
        return _Arm(body, visited, transition, prior[0], exits, _word_name(root), constraint)


def alternating(ops):
    """Yield only adjacent paths with an alternating discriminator on both arms.

    The resulting instruction sequences are for value-flow checks only. They
    do not describe an observed execution order or a numerical trip count.
    """
    if not getattr(ops, "next_pc", None) or not 4 <= len(ops) <= 512:
        return
    guard = _guard(*ops[0][1:])
    if not guard or ops[1][1] not in _ZERO:
        return
    index = {op[0]: i for i, op in enumerate(ops)}
    if len(index) != len(ops):
        return
    a, b = (_arm(ops, index, guard, phase) for phase in (0, 1))
    if not a or not b or a.transition != b.transition or a.visited | b.visited != index.keys():
        return
    if guard[1] == "zero":
        # XOR 1 flips parity unconditionally, but 2 and 3 both test nonzero.
        # Require direct evidence of both distinct returns to this header.
        returns = {a.latch, b.latch}
        if len(returns) != 2 or not returns.issubset(getattr(ops, "observed_latches", ())):
            return
    if not (a.visited - b.visited and b.visited - a.visited):
        return
    # Shared arithmetic is one site, not two distinct witnesses.
    for pc, op, arg in a.body:
        if pc in b.visited and op != "mov" and _root(arg.partition(", ")[0]) != guard[0]:
            return
    for first, second in ((a, b), (b, a)):
        if first.reaches(second):
            yield first.body + second.body
