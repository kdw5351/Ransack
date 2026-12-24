"""Trace the contributing bits of a state input within one decoded computation."""
from itertools import combinations


def _parents(value, mask):
    args, op = value.args, value.kind
    if op == "merge":
        piece, prior, offset = args
        shift = offset * 8
        yield piece, mask >> shift
        yield prior, mask & ~(((1 << (piece.width * 8)) - 1) << shift)
    elif op == "pieces":
        for i, source in enumerate(args):
            yield source, mask >> (i * 8)
    elif op in ("low", "extend", "signed", "slice"):
        source = args[0]
        if op == "signed" and mask >> (source.width * 8):
            mask |= 1 << (source.width * 8 - 1)
        yield source, mask << (args[1] * 8 if op == "slice" else 0)
    elif op == "rotate":
        word, n = args
        yield word, (mask >> n) | (mask << (8 * word.width - n))
    elif op in ("shl", "shr", "sar") and isinstance(args[1], int):
        word, n = args
        shifted = mask >> n if op == "shl" else mask << n
        if op == "sar" and shifted >> (8 * word.width):
            shifted |= 1 << (8 * word.width - 1)
        yield word, shifted
    elif op == "bswap":
        yield args[0], int.from_bytes(mask.to_bytes(value.width, "little"), "big")
    elif op in ("and", "or", "xor", "not"):
        for source in args:
            yield source, mask
    elif op in ("add", "sub", "neg", "imul"):
        for source in args:
            yield source, (1 << mask.bit_length()) - 1
    else:
        # Variable shifts may read any data bit and the effective count bits.
        source, count = args
        bits = value.width * 8
        count_mask = (bits - 1 if op in ("rol", "ror") else 63 if bits == 64 else 31)
        yield source, (1 << bits) - 1
        yield count, count_mask


def _sources(value, mask, forbidden):
    """Bounded backwards slice. Memory content is a leaf, not its address."""
    pending, seen, leaves = [(value, mask)], {}, set()
    while pending:
        node, wanted = pending.pop()
        wanted &= (node.facts.may ^ node.facts.must) & ~seen.get(node, 0)
        if not wanted:
            continue
        if node in forbidden or node.kind == "opaque":
            return None
        seen[node] = seen.get(node, 0) | wanted
        if node.kind in ("input", "load"):
            leaves.add(node)
        elif node.kind in ("merge", "pieces", "low", "extend", "signed", "slice",
                           "rotate", "bswap", "and", "or", "xor", "not", "add",
                           "sub", "neg", "imul", "shl", "shr", "sar", "rol", "ror"):
            pending.extend(_parents(node, wanted))
        else:
            return None
    return {(leaf, seen[leaf]) for leaf in leaves}


def _read_bytes(inputs, origins):
    """A narrower read of the same version does not introduce a state word."""
    if len(inputs) != 1:
        return ()
    (node, bits), = inputs
    if node.kind != "load" or node not in origins:
        return ()
    return {token for i, token in enumerate(origins[node][0]) if (bits >> (8 * i)) & 0xff}


def state_inputs(origins, *values, forbidden=(), mask=-1):
    """Require distinct sources and no path back through this step's updates.

    This is a necessary condition on local definitions, not a claim about
    statistical independence or the contents of unobserved memory.
    """
    if len(set(values)) < len(values):
        return False
    inputs = [_sources(v, mask, forbidden) for v in values]
    if not all(inputs):
        return False
    reads = [_read_bytes(group, origins) for group in inputs]
    if any(a and b and (a <= b or b <= a) for a, b in combinations(reads, 2)):
        return False
    # Overlapping slices of a single definition are not separate sources.
    for n in range(2, len(inputs) + 1):
        for group in combinations(inputs, n):
            if len({v for sources in group for v, _ in sources}) >= n:
                continue
            if any(any(x is y and a & b for x, a in first for y, b in second)
                   for first, second in combinations(group, 2)):
                return False
    return True
