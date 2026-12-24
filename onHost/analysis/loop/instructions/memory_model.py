"""Machine-width locations shared by the instruction evidence passes."""
import re

_REGS = {}
for _stem in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp"):
    _root = "r" + _stem
    for _prefix, _size in (("r", 64), ("e", 32), ("", 16)):
        _REGS[_prefix + _stem] = (_root, _size)
    for _low in ((_stem[0]+"l", _stem[0]+"h") if _stem.endswith("x") else (_stem+"l",)):
        _REGS[_low] = (_root, 8)
for _n in range(8, 16):
    for _suffix, _size in (("", 64), ("d", 32), ("w", 16), ("b", 8)):
        _REGS[f"r{_n}{_suffix}"] = (f"r{_n}", _size)
_WIDTH = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16,
          "ymmword": 32, "zmmword": 64}
_FRAME = re.compile(r"(\w+) ptr \[([er](?:bp|sp))(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")


def register(name):
    return _REGS.get(name)


def width(operand):
    reg = register(operand)
    if reg:
        return reg[1] // 8
    kind, sep, _ = operand.partition(" ptr ")
    return _WIDTH.get(kind) if sep else None


def offset(value, bits=32):
    return value & ((1 << bits) - 1)


def frame_slot(operand):
    match = _FRAME.fullmatch(operand)
    if match and match[1] in _WIDTH:
        disp = int(match[4] or "0", 0) * (-1 if match[3] == "-" else 1)
        return match[2], disp, _WIDTH[match[1]]
    return None


def overlaps(left, left_size, right, right_size, bits=32):
    """Intersect two half-open byte ranges, including writes straddling zero."""
    return left_size > 0 and right_size > 0 and (
        offset(right-left, bits) < left_size or offset(left-right, bits) < right_size)


def overlapping_cells(cell, written, saved):
    """Starts of saved cells possibly clobbered by this store, including wrap."""
    base, bits, disp = cell
    for delta in range(1 - saved, written):
        yield base, bits, offset(disp + delta, bits)


def invalidate(mapping, base, disp, width, bits=32, *, size=4):
    if base is None or width is None or disp is None:
        mapping.clear()
        return
    for origin, start in tuple(mapping):
        if origin == base and overlaps(start, size, disp, width, bits):
            del mapping[origin, start]


def resolve(base, index, scale, disp, definitions, bits=32):
    """Expand address definitions into at most two independent terms."""
    terms = {}
    work = [(index, scale, ()), (base, 1, ())]
    budget = 64
    while work:
        node, factor, path = work.pop()
        if node is None or not factor:
            continue
        if node in path or not budget:
            raise ValueError("cyclic or oversized address definition")
        budget -= 1
        detail = definitions(node)
        if detail is None:
            terms[node] = offset(terms.get(node, 0) + factor, bits)
            continue
        root, sub, stride, delta = detail
        disp += factor * delta
        parent = path + (node,)
        work.extend(((sub, factor * stride, parent), (root, factor, parent)))
    terms = {k: v for k, v in terms.items() if v}
    roots = [k for k, v in terms.items() if v == 1]
    if len(terms) > 2 or (len(terms) == 2 and not roots):
        raise ValueError("unrepresentable address")
    root = roots[0] if roots else None
    terms.pop(root, None)
    sub, stride = next(iter(terms.items()), (None, 1))
    return root, sub, stride, offset(disp, bits)


_NUMBER = re.compile(r"-?(?:0x[0-9a-f]+|\d+)")
_TERM = re.compile(r"(\w+)(?:\*([1248]))?")
FLAGS_ONLY = frozenset({"cmp", "test", "nop", "pause", "clc", "stc", "cmc", "cld", "std"})
_CMOV = re.compile(r"cmov(?:n?[abgl][e]?|n?[ceopsz]|pe|po)")
_VECTOR_DEST = re.compile(r"[xyz]mm\d+(?: \{k\d+\}(?: \{z\})?)?, ")
_VECTOR_OP = re.compile(
    r"p(?:xor|andn?|or)(?:d|q)?|(?:xor|andn?|or)p[sd]"
    r"|p(?:add|sub)(?:[bwdq]|u?s[bw])|pmul(?:l[wdq]|hu?w|u?dq)"
    r"|p(?:s[rl][al]|ro[lr])v?[wdq]|ps[lr]ldq|pshuf(?:[bd]|[lh]w)"
    r"|punpck[lh](?:bw|wd|dq|qdq)|p(?:cmpeq|cmpgt)[bwdq]"
    r"|(?:add|sub|mul|div|min|max|sqrt)[ps][sd]|(?:shuf|unpck[hl])p[sd]"
    r"|mov(?:[dq]|[au]p[sd]|s[sd]|dq[au](?:8|16|32|64)?)"
)


def vector_only(op, operands):
    """A known SIMD operation with no general-register or memory output."""
    return bool(_VECTOR_DEST.match(operands) and _VECTOR_OP.fullmatch(op.removeprefix("v")))


def vector_to_gpr(op, dst, src):
    """Only the explicit integer destination is written by these transfers."""
    return (op.removeprefix("v") in ("movd", "movq", "pmovmskb", "movmskps", "movmskpd",
                                    "pextrb", "pextrw", "pextrd", "pextrq", "extractps")
            and register(dst) is not None
            and bool(re.fullmatch(r"[xyz]?mm\d+", src.partition(", ")[0])))


def byte_keys(cell, size, bits):
    """Little-endian byte locations within a normalized address, including wrap."""
    for i in range(size):
        yield (*cell[:3], offset(cell[3] + i, bits))


def forced_value(op, operand, bits):
    """Return a constant low word if this operand alone fixes the result."""
    if operand is None:
        return None
    word = offset(operand, bits)
    if (op in ("and", "mul", "imul") and word == 0
            or op == "or" and word == (1 << bits) - 1):
        return word
    return None


def identity(op, dst, src):
    """Does the encoded operand retain its value? A 32-bit write can still truncate a pointer."""
    size = width(dst)
    if size not in (1, 2, 4, 8):
        return False
    if dst == src:
        return register(dst) is not None and (
            op in ("and", "or", "mov", "xchg") or bool(_CMOV.fullmatch(op)))
    if type(src) is int:
        n = src
    elif _NUMBER.fullmatch(src):
        n = int(src, 0)
    else:
        return False
    return neutral(op, size, n)


def neutral(op, size, n):
    """Does an immediate operation preserve all data bits of this width?"""
    if op in ("rol", "ror", "rcl", "rcr", "shl", "sal", "shr", "sar"):
        n %= 64 if size == 8 else 32
        if op in ("rol", "ror"):
            n %= size * 8
        elif op in ("rcl", "rcr"):
            n %= size * 8 + 1
        return n == 0
    if op == "and":
        return offset(n + 1, size * 8) == 0
    return op in ("add", "sub", "xor", "or") and offset(n, size * 8) == 0


def same_terms(a, b):
    """Compare effective-address terms independently of the displacement."""
    return a[:3] == b[:3] or (a[2] == b[2] == 1 and a[0] == b[1] and a[1] == b[0])


def parse_address(text, read_reg, bits, definitions):
    """Parse a bracketed effective address in the decoded machine's width."""
    if bits not in (32, 64) or not text.startswith("[") or not text.endswith("]"):
        raise ValueError("unsupported address")
    base, index, scale, disp = None, None, 1, 0
    for part in text[1:-1].replace(" - ", " + -").split(" + "):
        if _NUMBER.fullmatch(part):
            disp += int(part, 0)
            continue
        term = _TERM.fullmatch(part)
        reg = term and register(term[1])
        if not reg or reg[1] != bits:
            raise ValueError("wrong address width")
        value = read_reg(term[1])
        if term[2] or base is not None:
            if index is not None:
                raise ValueError("extra address component")
            index, scale = value, int(term[2] or "1")
        else:
            base = value
    return resolve(base, index, scale, disp, definitions, bits)


def word_expression(address, bits, definitions):
    """Compose already-normalized values without imposing the two-register encoding limit."""
    base, index, scale, displacement = address
    terms = {}
    for node, factor in ((base, 1), (index, scale)):
        if node is None:
            continue
        parts, delta = definitions(node, bits)
        displacement += delta * factor
        for source, coefficient in parts:
            terms[source] = offset(terms.get(source, 0) + factor * coefficient, bits)
    key = tuple(sorted((source, n) for source, n in terms.items() if n))
    if len(key) > 64:
        raise ValueError("oversized symbolic expression")
    return key, bits, offset(displacement, bits)


def word_location(text, read_reg, definitions):
    """Canonical cell in a graph of integer definition IDs, not register names."""
    reg = re.search(r"\b[a-z]\w*\b", text)
    if reg:
        bits = (register(reg[0]) or (None, None))[1]
    else:
        raw = text[1:-1]
        if not _NUMBER.fullmatch(raw) or not 0 <= (value := int(raw, 0)) < 1 << 64:
            raise ValueError("invalid absolute address")
        bits = 64 if value > 0xffffffff else 32
    address = parse_address(text, read_reg, bits, lambda _: None)
    return word_expression(address, bits, definitions)
