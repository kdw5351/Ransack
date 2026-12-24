"""Classify AES instructions in a validated, single-process snapshot.

An observed backward transfer can span unrelated code. Inner loops and
standalone functions describe implementation presence only. They cannot
replace the captured edge or establish a key binding.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

from ..loop_evidence import _GPR_FAMILY, _KEYGEN, _RETURN, _ROUND, _number

_AES = _KEYGEN | _ROUND
_BARRIERS = _RETURN | {"call", "lcall", "jmp", "ljmp"}
_MOVES = {"movups", "movaps", "movupd", "movapd", "movdqu", "movdqa",
          "vmovups", "vmovaps", "vmovupd", "vmovapd", "vmovdqu", "vmovdqa",
          "vmovdqu64", "vmovdqu32", "vmovdqa64", "vmovdqa32"}
_XORS = {"pxor", "xorps", "xorpd", "vpxor", "vpxord", "vpxorq", "vxorps", "vxorpd"}
_LAST = {"aesenclast": "aesenc", "aesdeclast": "aesdec",
         "vaesenclast": "vaesenc", "vaesdeclast": "vaesdec"}
_CONDITIONS = {name: (index, taken)
               for index, pair in enumerate((
                   ("je jz", "jne jnz"), ("jb jc jnae", "jae jnc jnb"),
                   ("ja jnbe", "jbe jna"), ("jl jnge", "jge jnl"),
                   ("jg jnle", "jle jng"), ("jo", "jno"), ("js", "jns"),
                   ("jp jpe", "jnp jpo")))
               for taken, names in enumerate(pair) for name in names.split()}
_ADDRESS_WRITES = {"mov", "movzx", "movsx", "movsxd", "lea", "inc", "dec",
                   "add", "sub", "adc", "sbb", "imul", "shl", "shr", "and", "xor", "or"}
_SIMD_WRITES = _AES | _MOVES | _XORS
_STORES = _MOVES | {"mov"}
_VEC = re.compile(r"[xyz]mm(?:[12]?\d|3[01])")
_REPLACE = {"movd", "movq", "vmovd", "vmovq", "lddqu", "vlddqu",
            "pshufd", "pshuflw", "pshufhw", "vpshufd", "vpshuflw", "vpshufhw",
            "aesimc", "vaesimc"} | _KEYGEN
_SUBS = {prefix + "psub" + width for prefix in ("", "v") for width in "bwdq"}
_EQUAL = {prefix + "pcmpeq" + width for prefix in ("", "v") for width in "bwdq"}
_GREATER = {prefix + "pcmpgt" + width for prefix in ("", "v") for width in "bwdq"}
_COMBINE = _ROUND | _XORS | _SUBS | _EQUAL | _GREATER
_LANES = {"x": 1, "y": 2, "z": 4}


def _overlap(a, b):
    return a == b or bool(_VEC.fullmatch(a) and _VEC.fullmatch(b) and a[3:] == b[3:])


def _round_flow(ops):
    """Track values by physical register and 128-bit AES lane."""
    values, observed, aliased = {}, set(), set()
    zero = (object(), frozenset())
    ones = (object(), frozenset())
    loads = {}
    leaders = {_number(arg) for _, op, arg in ops if op.startswith(("j", "loop"))}

    def read(src, lane):
        if _VEC.fullmatch(src):
            if lane < _LANES[src[0]]:
                return values.setdefault((src[3:], lane), (object(), frozenset()))
        if "[" in src and src.endswith("]") and "ip" not in src:
            # Equal addresses in a straight line only. Any intervening store
            # or possible address-register update invalidates this equality.
            addr = src.partition(" ptr ")[2]
            if addr:
                return loads.setdefault((addr, lane), (object(), frozenset()))
        return object(), frozenset()

    def observe(operands):
        for src in operands:
            if _VEC.fullmatch(src):
                for lane in range(_LANES[src[0]]):
                    observed.update(read(src, lane)[1])

    def combine(a, b, op):
        same = a[0] is b[0]
        if same and op in _EQUAL:
            return ones
        if same and op not in _ROUND:
            return zero
        if op in _XORS and a is zero:
            return b
        if op in (_XORS | _SUBS) and b is zero:
            return a
        sources = a[1] | b[1]
        if op in _ROUND and not same:
            sources |= {"decryption" if "dec" in op else "encryption"}
        return object(), sources

    def boundary():
        for _, sources in values.values():
            observed.update(sources)
        values.clear()
        loads.clear()

    for pc, op, arg in ops:
        if pc in leaders:
            boundary()
        if op in _BARRIERS or op.startswith(("j", "loop")):
            boundary()
            continue
        if op in ("vzeroall", "vzeroupper"):
            for reg in range(16):
                for lane in range(int(op == "vzeroupper"), 4):
                    values[str(reg), lane] = zero
            continue
        if "mm" not in arg:
            if op not in ("nop", "test", "cmp"):
                loads.clear()
            continue
        args = arg.split(", ")
        dst = args[0]
        if not _VEC.fullmatch(dst):
            observe(args[1:])
            loads.clear()
            if op in _MOVES and len(args) == 2 and _VEC.fullmatch(args[1]) and "ip" not in dst:
                addr = dst.partition(" ptr ")[2]
                if addr:
                    for i in range(_LANES[args[1][0]]):
                        loads[addr, i] = read(args[1], i)
            continue
        lanes = range(_LANES[dst[0]])
        if op in _MOVES and len(args) == 2:
            result = [read(args[-1], i) for i in lanes]
        elif op in _REPLACE and len(args) >= 2:
            result = [(object(), read(args[1], i)[1]) for i in lanes]
        elif op in _COMBINE and len(args) == (3 if op.startswith("v") else 2):
            pairs = [(read(args[-2], i), read(args[-1], i)) for i in lanes]
            if all(a[0] is b[0] for a, b in pairs):
                aliased.add(pc)
            result = [combine(a, b, op) for a, b in pairs]
        else:
            # Other consumers may read the previous destination. Lose the
            # equality proof without treating an unknown use as a dead write.
            observe(args)
            result = [(object(), frozenset()) for _ in lanes]
        for i, value in enumerate(result):
            values[dst[3:], i] = value
        if op.startswith("v"):
            for i in range(len(result), 4):
                values[dst[3:], i] = zero
    boundary()
    return observed, aliased


def live_directions(ops):
    directions, _ = _round_flow(ops)
    return [name for name in ("encryption", "decryption") if name in directions]


def _args(op):
    return op[2].split(", ")


def _hash_sites(ops):
    """Recognize local Go-style runtime mixing by operations and operands.

    Require a scalar return after three rounds plus a word insertion
    with three memory operands, or a byte shuffle back to the XOR.
    """
    sites = set()
    names = [op[1] for op in ops]
    for i in range(1, len(ops)-4):
        if names[i] != "aesenc" or names[i:i+3] != ["aesenc"] * 3:
            continue
        if names[i+3] not in ("movd", "movq") or names[i+4] != "ret":
            continue
        args = [_args(op) for op in ops[i:i+3]]
        reg = args[0][0]
        if _args(ops[i+3])[-1] != reg or any(len(a) != 2 or a[0] != reg for a in args):
            continue
        if names[i-1] in ("pinsrd", "pinsrq") and _args(ops[i-1])[0] == reg:
            if all("[" in a[1] for a in args) and len({a[1] for a in args}) == 3:
                sites.update(op[0] for op in ops[i:i+3])
            continue
        if (names[i-1] != "pxor" or _args(ops[i-1])[0] != reg
                or not all(a[1] == reg for a in args)):
            continue
        window = ops[i+5:i+14]
        jump = next((k for k, (_, op, arg) in enumerate(window)
                     if op == "jmp" and _number(arg) == ops[i-1][0]), None)
        if jump is None or not any(x[1] == "pshufb" and _args(x)[0] == reg
                                   for x in window[:jump]):
            continue
        sites.update(x[0] for x in ops[i:i+3])
        start = i + 6 + jump
        if names[start:start+3] in (["aesenc", "movq", "ret"], ["aesenc", "movd", "ret"]):
            sites.add(ops[start][0])
    return sites


def _parallel_hash(cycle):
    """Recognize self-rounds followed by a one-to-one fold of input lanes."""
    aes = [op for op in cycle if op[1] in _AES]
    if not aes or any(op[1] != "aesenc" for op in aes):
        return False
    pairs = [_args(op) for op in aes]
    if any(len(p) != 2 for p in pairs):
        return False
    self_rounds = Counter(x for x, y in pairs if x == y)
    folded = Counter(x for x, y in pairs if x != y)
    inputs = {y for x, y in pairs if x != y}
    loads = {_args(op)[0] for op in cycle if op[1] in _MOVES and "[" in _args(op)[-1]}
    return (len(folded) >= 4 and folded == self_rounds and inputs <= loads
            and len(inputs) == len(folded) and not (inputs & set(folded)))


def _round_paths(ops, last, state, regular):
    """Walk bounded paths back to whitening, taking each inner loop at most once."""
    start = max(0, last - 128)
    index = {ops[i][0]: i for i in range(start, last + 1)}
    parents = {i: [] for i in index.values()}
    for i in range(start, last):
        _, m, arg = ops[i]
        if m not in _BARRIERS:
            parents[i + 1].append(i)
        if m.startswith(("j", "loop")):
            dest = index.get(_number(arg))
            if dest is not None and dest > i and (dest != i + 1 or m == "jmp"):
                parents[dest].append(i)

    pending = [(last, (), (), frozenset(), state)]
    budget = 4096
    while pending and budget:
        i, suffix, states, conditions, state = pending.pop()
        budget -= 1
        op = ops[i]
        _, m, arg = op
        args = _args(op)
        # Keep only the lane that supplies the final state on this path.
        source = state
        if i != last and _overlap(args[0], state):
            if args[0] != state:
                continue
            if m in _XORS and len(args) >= 2 and args[-2] != args[-1]:
                yield (op,) + suffix, (state,) + states
                continue
            if m == regular and len(args) >= 2 and args[-2] != args[-1]:
                source = args[-2]
            elif m in _MOVES and len(args) == 2 and "[" not in args[-1]:
                source = args[-1]
            else:
                continue
        # Opposite tests of unchanged flags cannot both fall through.
        if m in _CONDITIONS and index.get(_number(arg)) != i + 1:
            kind, sense = _CONDITIONS[m]
            choice = sense ^ (suffix[0][0] != _number(arg))
            if (kind, 1 - choice) in conditions:
                continue
            conditions = conditions | {(kind, choice)}
        elif m not in _SIMD_WRITES and not m.startswith(
                ("j", "loop", "mov", "lea", "nop", "prefetch", "pshuf", "vpshuf")):
            conditions = frozenset()
        pending.extend((p, (op,) + suffix, (state,) + states, conditions, source) for p in parents[i])


def _key_source(path, i):
    """Follow register copies to a load, a computed value or a live-in register."""
    key = _args(path[i])[-1]
    if "[" in key:
        return key, i
    for j in range(i - 1, -1, -1):
        op = path[j]
        args = _args(op)
        if args[0] != key:
            continue
        if op[1] in _MOVES:
            key = args[-1]
            if "[" in key:
                return key, j
        elif op[1] in _SIMD_WRITES:
            return key, j
    return key, -1


def _memory_updated(key, between, same_pc):
    address = key[key.index("["):]
    tokens = re.findall(r"\b\w+\b", address)
    if not same_pc and ("rip" in tokens or "eip" in tokens):
        return True
    registers = {_GPR_FAMILY[t] for t in tokens if t in _GPR_FAMILY}
    for op in between:
        m, args = op[1], _args(op)
        dst = args[0]
        if m in _STORES and dst.endswith(address):
            return True
        if m not in _ADDRESS_WRITES or _GPR_FAMILY.get(dst) not in registers:
            continue
        if (m == "mov" and args[-1] == dst or m == "lea" and args[-1] == f"[{dst}]"
                or m in ("add", "sub") and args[-1] in ("0", "0x0")):
            continue
        return True
    return False


def _rounds(path, states, regular):
    positions = [i for i, op in enumerate(path) if op[1] == regular and _args(op)[0] == states[i]]
    if not positions:
        return None
    inner = len(positions) not in (9, 11, 13)
    if inner:
        index = {op[0]: i for i, op in enumerate(path)}
        for j in range(positions[-1] + 1, len(path) - 1):
            _, m, target = path[j]
            start = index.get(_number(target), 0)
            if (m.startswith(("j", "loop")) and m != "jmp" and 0 < start <= positions[-1]
                    and states[start - 1] == states[j]):
                # Include the next iteration's first key in the update check.
                path = path[:j + 1] + path[start:]
                positions += [i + j + 1 - start for i in positions if i >= start]
                break
        else:
            return None
    _, aliased = _round_flow(path)
    if any(path[i][0] in aliased for i in [0, *positions, len(path)-1]):
        return None
    # Register preloads may be consumed out of order. Compare reads at their
    # defining instructions, including direct and separately loaded operands.
    origins = defaultdict(set)
    for i in positions + [len(path) - 1]:
        key, source = _key_source(path, i)
        if source in origins[key]:
            return None
        origins[key].add(source)
    for key, sources in origins.items():
        if "[" not in key or len(sources) < 2:
            continue
        reads = sorted(sources)
        for p, i in zip(reads, reads[1:]):
            if not _memory_updated(key, path[p + 1:i], path[p][0] == path[i][0]):
                return None
    return {"direction": "decrypt" if "dec" in regular else "encrypt",
            "form": "inner_loop" if inner else "unrolled",
            "whitening": path[0][0], "round": path[positions[0]][0], "final": path[-1][0]}


def _block(ops, last):
    """Trace a SIMD state from whitening through regular and final rounds.

    Require an AES round count or a local conditional loop through a
    round, then a store of the final state. Do not join across functions.
    """
    final = ops[last]
    regular = _LAST[final[1]]
    operands = _args(final)
    if len(operands) < 2 or operands[-2] == operands[-1]:
        return None
    output, state = operands[0], operands[-2]
    for op in ops[last+1:last+10]:
        args = _args(op)
        if op[1] in _MOVES and "[" in args[0] and args[-1] == output:
            break
        if (op[1] in _BARRIERS or op[1].startswith(("j", "loop"))
                or _overlap(args[0], output) or op[1] == "vzeroall"
                or (op[1] == "vzeroupper" and output.startswith(("ymm", "zmm")))):
            return None
    else:
        return None
    for path, states in _round_paths(ops, last, state, regular):
        block = _rounds(path, states, regular)
        if block:
            return block
    return None


def _expansion(ops):
    """Match a local expansion sequence independently of a block routine."""
    steps = []
    progression = [1, 2, 4, 8, 16, 32, 64]
    for i, (_, m, _) in enumerate(ops):
        if m in _RETURN or m in ("jmp", "ljmp"):
            steps.clear()
        elif m in _KEYGEN:
            steps.append((i, _number(_args(ops[i])[-1])))
            if len(steps) >= len(progression):
                tail = steps[-len(progression):]
                if (i - tail[0][0] <= 96 and [k for _, k in tail] == progression
                        and any(x[1] in _XORS or x[1] == "call"
                                for x in ops[tail[0][0]:i])):
                    return True
    return False


def inspect(ops, cycle):
    """Return classification and site metadata, without the saved bytes."""
    hash_sites = _hash_sites(ops)
    if _parallel_hash(cycle):
        hash_sites.update(a for a, m, _ in cycle if m in _AES)
    active = {a for a, m, _ in cycle if m in _ROUND}
    blocks = []
    for i, (address, mnemonic, _) in enumerate(ops):
        if mnemonic in _LAST and address not in active:
            block = _block(ops, i)
            if block:
                blocks.append(block)
    expansion = _expansion(ops) if any(m in _KEYGEN for _, m, _ in ops) else False
    return {"runtime_hash": bool(hash_sites), "cycle_is_hash": bool(active and active <= hash_sites),
            "blocks": blocks, "key_expansion": expansion}
