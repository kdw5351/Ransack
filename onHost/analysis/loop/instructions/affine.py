"""Normalize address definitions without imposing an instruction's operand limit."""
from dataclasses import dataclass

from . import memory_model as mem


@dataclass(frozen=True)
class _Root:
    factors: frozenset
    kind = "affine"
    width = 0


def parts(root):
    if root is None:
        return frozenset()
    if isinstance(root, _Root):
        return root.factors
    return frozenset(((root, 1),))


def _expand(cell, bits, definitions=None):
    # Reverse postorder accumulates every use of a shared definition before
    # expanding it. Repeated doubling therefore takes linear work.
    graph, active = {}, set()

    def visit(node):
        if node is None or node in graph or isinstance(node, _Root):
            return
        if node in active or len(graph) + len(active) >= 256:
            raise ValueError("cyclic or oversized address definition")
        expr = definitions(node)
        if expr is not None:
            active.add(node)
            visit(expr[0])
            visit(expr[1])
            active.remove(node)
        graph[node] = expr

    if definitions is not None:
        visit(cell[0])
        visit(cell[1])
    factors = {}
    displacement = 0

    def accumulate(address, weight):
        nonlocal displacement
        base, index, scale, delta = address
        displacement += weight * delta
        for node, n in ((base, weight), (index, weight * scale)):
            for source, multiplier in parts(node):
                factors[source] = mem.offset(factors.get(source, 0) + n * multiplier, bits)

    accumulate(cell, 1)
    for node, expr in reversed(graph.items()):
        if expr is not None:
            accumulate(expr, factors.pop(node, 0))
    return {v: n for v, n in factors.items() if n}, mem.offset(displacement, bits)


def terms(cell, bits):
    """All non-constant terms, independent of the chosen base and index."""
    return frozenset(_expand(cell, bits)[0].items())


def parse(text, read_reg, bits, definitions, prefer=None, order=None):
    """Expose one index while retaining all other terms as a hashable base."""
    encoded = mem.parse_address(text, read_reg, bits, lambda _: None)
    factors, disp = _expand(encoded, bits, definitions)
    if not factors:
        return None, None, 1, disp
    if len(factors) == 1:
        node, scale = next(iter(factors.items()))
        if scale == 1 and not (prefer and prefer(node)):
            return node, None, 1, disp
        return None, node, scale, disp

    def rank(node):
        position = id(node) if order is None else order.setdefault(node, len(order))
        return bool(prefer and prefer(node)), factors[node] != 1, position

    index = max(factors, key=rank)
    scale = factors.pop(index)
    base, n = next(iter(factors.items()))
    if len(factors) > 1 or n != 1:
        base = _Root(frozenset(factors.items()))
    return base, index, scale, disp
