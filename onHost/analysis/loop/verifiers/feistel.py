"""Recognize DES round cores in observed x86 basic blocks.

Follow straight-line definitions or a statically resolved counted path.
Counts do not imply execution order or establish a file/key association.
A DES core can also be used inside a larger construction.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field, replace
from itertools import groupby
import re
from typing import NamedTuple

import capstone

from ..instructions import counted_paths
from ..instructions.disasm import BLOCK_END as _END, MAX_BLOCK_INSTRUCTIONS
from ..instructions.memory_model import FLAGS_ONLY, identity, invalidate, offset, overlaps, width


@dataclass(frozen=True)
class _Word:
    token: object = field(default_factory=object)
    inputs: tuple = ()
    rotate: int = 0
    shift: int = 0
    mask: int = 0
    terms: tuple = ()


class _Round(NamedTuple):
    source: object
    result: object
    tables: tuple
    first_lookup: int
    final_xor: int
    target: object
    operands: tuple


_REG = re.compile(r"e(?:[abcd]x|[sd]i|[bs]p)")
_TABLE = re.compile(r"dword ptr \[(e\w\w)(\*4)? \+ (0x[0-9a-f]+)\]")
_ADDRESS = re.compile(r"\[(e\w\w)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")
_IMMEDIATE = re.compile(r"0x[0-9a-f]+|\d+")


def transform(word, op, arg):
    """Follow the selected lane before a substitution table read."""
    if word.terms or word.mask or not _IMMEDIATE.fullmatch(arg):
        return None
    n = int(arg, 0)
    if op == "shr":
        return replace(word, shift=word.shift + (n % 32))
    if op == "and" and n in (63, 252):
        return replace(word, mask=n)
    if op in ("ror", "rol") and not word.shift and n % 32 in (4, 28):
        return replace(word, rotate=(word.rotate + (n if op == "ror" else -n)) % 32)
    return None


def _lookup(operand, regs, pc):
    match = _TABLE.fullmatch(operand)
    if not match:
        return None
    reg, scaled, disp = match.groups()
    word = regs[reg]
    if (word.mask != (63 if scaled else 252) or not word.inputs
            or word.shift not in (0, 8, 16, 24)):
        return None
    # Masking with 0xfc selects bits 2..7 before the byte offset is
    # interpreted as a word index. Compare the actual six-bit starting lane.
    start = 0 if scaled else 2
    sources = tuple((v, (r + word.rotate + start) % 32) for v, r in word.inputs)
    term = (int(disp, 16), word.token, word.shift, sources, pc)
    return _Word(token=None, terms=(term,))


def _round(terms, target):
    lanes = defaultdict(dict)
    inputs = {}
    for table, word, shift, sources, _ in terms:
        if word in inputs and inputs[word] != sources:
            return None
        lanes[word][shift] = table
        inputs[word] = sources
    if len(lanes) != 2 or any(set(v) != {0, 8, 16, 24} for v in lanes.values()):
        return None
    # Eight disjoint 64-word tables. The two four-lane mixes must originate
    # in the same opposite half, with a four-bit relative rotation.
    tables = sorted(t[0] for t in terms)
    if any(overlaps(a, 256, b, 256) for a, b in zip(tables, tables[1:] + tables[:1])):
        return None
    left, right = inputs.values()
    for i, (a, rot) in enumerate(left):
        for j, (b, other) in enumerate(right):
            if a != target and a == b and (rot - other) % 32 in (4, 28):
                # Independent sorting of the groups loses which input bits
                # each table actually used, especially across opposite arms.
                layout = counted_paths.lane_layout(zip((rot, other), lanes.values()), 32)
                return a, layout, (left[1 - i][0], right[1 - j][0])
    return None


def _xor(x, y, rounds, pc):
    if x.mask or y.mask or x.shift or y.shift:
        return _Word()
    # XOR cancels equal values, including register aliases copied by MOV.
    # The zero result cannot be evidence of dependence on a Feistel half.
    if x == y:
        return _Word()
    if not x.terms and not y.terms:
        return _Word(inputs=((x.token, x.rotate), (y.token, y.rotate)))
    if x.token is not None and y.token is not None:
        return _Word()
    terms = x.terms + y.terms
    if x.rotate or y.rotate:
        return _Word()
    target = x.token or y.token
    if len(terms) < 8 or (len(terms) == 8 and target is None):
        return _Word(token=target, terms=terms)
    result = _Word()
    evidence = _round(terms, target) if len(terms) == 8 else None
    if evidence:
        source, tables, operands = evidence
        if rounds and (source, target, tables) != (rounds[-1].result, rounds[-1].source, rounds[-1].tables):
            rounds.clear()
        rounds.append(_Round(source, result.token, tables, min(t[-1] for t in terms), pc,
                             target, operands))
    return result


def _rotation_helper(ops):
    if len(ops) != 3:
        return None
    (_, op, src), (_, rot, n), (_, ret, args) = ops
    if ((op, src, ret, args) == ("mov", "eax, dword ptr [esp + 4]", "ret", "")
            and rot in ("ror", "rol") and n in ("eax, 4", "eax, 0x1c")):
        return (int(n[5:], 0) * (1 if rot == "ror" else -1)) % 32
    return None


def _address(arg, pointers):
    match = _ADDRESS.fullmatch(arg)
    if not match or match[1] not in pointers:
        return None
    base, off = pointers[match[1]]
    return base, offset(off + (-1 if match[2] == "-" else 1) * int(match[3] or "0", 0))


def _advances_subkeys(chain, rounds, reads, entry, *, expanded=False):
    """Follow the extra words that reached the table mixes.

    An unrolled body supplies all the words directly. For a feedback pair,
    None means distinct pairs but no visible pointer step between iterations.
    """
    operands = [reads.get(token) for row in rounds for token in row.operands]
    pending = set(operands)
    if None in pending or len(pending) != len(operands):
        return False
    pointers = {reg: (reg, 0) for reg in (*entry, "esp")}
    loaded, seen = {}, set()
    slots, inputs = {}, []
    initial = {reads.get(rounds[0].source), reads.get(rounds[0].target)} - {None}
    dirty = defaultdict(set)

    def write(base, disp, size):
        invalidate(loaded, base, disp, size)
        if base is not None and size:
            dirty[base].update(offset(disp + i) for i in range(size))

    for _, ops in chain:
        for pc, op, text in ops:
            dst, _, arg = text.partition(", ")
            if neutral(op, dst, arg):
                continue
            if pc in pending or pc in initial:
                slot = _address(arg.removeprefix("dword ptr "), pointers)
                if pc in initial:
                    if slot:
                        inputs.append(slot)
                elif not slot or any(offset(slot[1] + i) in dirty[slot[0]] for i in range(4)):
                    return False
                else:
                    slots[pc] = slot
            if op == "call":
                pointers.pop("eax", None)
            if op in ("push", "pop") and "esp" in pointers:
                base, off = pointers["esp"]
                pointers["esp"] = base, offset(off + (4 if op == "pop" else -4))
                if op == "push":
                    write(base, pointers["esp"][1], 4)
            if "ptr [" in dst:
                dest = _address(dst.partition(" ptr ")[2], pointers)
                if expanded and dest is None:
                    return False
                base, disp = dest if dest else (None, 0)
                write(base, disp, width(dst))
                if dest and op == "mov" and arg in pointers and width(dst) == 4:
                    loaded[dest] = pointers[arg]
            if not _REG.fullmatch(dst) or op == "push":
                continue
            if op == "lea" and (address := _address(arg, pointers)):
                pointers[dst] = address
            elif op == "mov" and arg in pointers:
                pointers[dst] = pointers[arg]
            elif op == "mov" and arg.startswith("dword ptr ["):
                slot = _address(arg[10:], pointers)
                # Losing a load's identity cannot establish a different pointer.
                if slot and slot not in seen and slot not in loaded:
                    loaded[slot] = object(), 0
                if slot in loaded:
                    pointers[dst] = loaded[slot]
                    seen.add(slot)
                else:
                    pointers.pop(dst, None)
            elif op in ("add", "sub") and dst in pointers and _IMMEDIATE.fullmatch(arg):
                base, off = pointers[dst]
                pointers[dst] = base, offset(off + (-1 if op == "sub" else 1) * int(arg, 0))
            else:
                pointers.pop(dst, None)
    if slots.keys() != pending:
        return False
    # A reload of a half is not an independent half or a round-key input.
    occupied = set()
    for base, off in (*inputs, *slots.values()):
        word = {(base, offset(off + k)) for k in range(4)}
        if occupied & word:
            return False
        occupied.update(word)
    if len(rounds) == 16:
        if expanded:
            # Expanded visits must advance through adjacent pairs on one base.
            base, origin = slots[operands[0]]
            if any(b != base for b, _ in slots.values()):
                return False
            offsets = [offset(slots[pc][1] - origin + (1 << 31)) - (1 << 31) for pc in operands]
            pairs = [sorted(offsets[i:i+2]) for i in range(0, len(offsets), 2)]
            step = pairs[1][0] - pairs[0][0]
            return abs(step) == 8 and all(y == x + 4 and x == pairs[0][0] + i * step
                                          for i, (x, y) in enumerate(pairs))
        return True
    base, origin = slots[operands[0]]
    if (base not in pointers or pointers[base][0] != base
            or any(b != base for b, _ in slots.values())):
        return False
    offsets = [offset(slots[pc][1] - origin + (1 << 31)) - (1 << 31) for pc in operands]
    first, second = sorted(offsets[:2]), sorted(offsets[2:])
    if first[1] != first[0] + 4 or second[1] != second[0] + 4:
        return False
    step = offset(pointers[base][1] + (1 << 31)) - (1 << 31)
    if not step:
        return None if abs(second[0] - first[0]) == 8 else False
    return abs(step) == 16 and second[0] == first[0] + step // 2


def _feedback(entry, regs, rounds):
    """Both unmodified halves must feed their own next-iteration input."""
    def retained(initial, final):
        return any(old == initial and regs[r] == _Word(token=final)
                   for r, old in entry.items())

    first, second = rounds
    return retained(first.target, first.result) and retained(first.source, second.result)


def _write_range(address, regs, aliases):
    """Recover an absolute store or the byte range of a masked lane store."""
    match = _ADDRESS.fullmatch(address)
    if match and match[1] in aliases:
        origin, span = aliases[match[1]]
        delta = int(match[3] or "0", 0) * (-1 if match[2] == "-" else 1)
        return offset(origin + delta), span
    if address.startswith("[") and address.endswith("]") and _IMMEDIATE.fullmatch(address[1:-1]):
        return offset(int(address[1:-1], 0)), 0
    indexed = _TABLE.fullmatch("dword ptr " + address)
    if indexed:
        stride = 4 if indexed[2] else 1
        limit = regs[indexed[1]].mask * stride
        if limit == 252:
            return offset(int(indexed[3], 16)), limit
    return None


def _masks(start, size):
    """Compact byte sets indexed by aligned 256-byte ranges, including wrap."""
    while size:
        pos = start & 255
        part = min(size, 256 - pos)
        yield start >> 8, ((1 << part) - 1) << pos
        start, size = offset(start + part), size - part


def neutral(op, dst, src):
    return op in FLAGS_ONLY or (_REG.fullmatch(dst) and identity(op, dst, src))


def _match(chain, helpers, *, expanded=False):
    regs, rounds = defaultdict(_Word), []
    spills = counted_paths.SpillValues()
    entry = {r: regs[r].token for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")}
    reads = {}
    pushed = None
    used_helpers = set()
    modified, aliases = defaultdict(int), {}
    for _, ops in chain:
        for pc, op, text in ops:
            dest, _, arg = text.partition(", ")
            if neutral(op, dest, arg):
                continue
            source = dest if op == "push" else arg
            saved = None
            if (op == "push" or (op == "mov" and " ptr [" in dest)) and _REG.fullmatch(source):
                saved = regs[source], aliases.get(source)
            restored = spills.transfer(op, dest, arg, saved)
            if op == "pop" and restored is not None:
                op = "mov"
            if _REG.fullmatch(dest) and op != "push":
                loc = None
                if op == "lea":
                    loc = _write_range(arg, regs, aliases)
                elif op == "mov":
                    if restored is not None:
                        loc = restored[1]
                    elif arg in aliases:
                        loc = aliases[arg]
                    elif _IMMEDIATE.fullmatch(arg):
                        loc = offset(int(arg, 0)), 0
                if loc:
                    aliases[dest] = loc
                else:
                    aliases.pop(dest, None)
            if op == "call":
                fn = int(text, 16) if text.startswith("0x") else None
                if not pushed or fn not in helpers:
                    return None
                used_helpers.add(fn)
                aliases.pop("eax", None)
                regs["eax"] = replace(pushed, rotate=(pushed.rotate + helpers[fn]) % 32)
            elif op in ("mov", "xor") and _REG.fullmatch(dest):
                # Initializer loads seed identities and aliases. They cannot
                # contribute substitution terms to the repeated operation.
                src = regs[arg] if _REG.fullmatch(arg) else None
                if restored is not None:
                    src = restored[0]
                if src is None and (not expanded or pc >= 0):
                    src = _lookup(arg, regs, pc)
                if modified and src and src.terms and any(
                        modified.get(page, 0) & mask for term in src.terms
                        for page, mask in _masks(term[0], 256)):
                    src = None
                if src is None:
                    src = _Word()
                    if arg.startswith("dword ptr ["):
                        reads[src.token] = pc
                regs[dest] = src if op == "mov" else _xor(regs[dest], src, rounds, pc)
            elif (op in ("shr", "ror", "rol", "and") and _REG.fullmatch(dest)
                  and _IMMEDIATE.fullmatch(arg)):
                regs[dest] = transform(regs[dest], op, arg) or _Word()
            elif op == "mov" and "ptr [" in dest:
                # An indexed overwrite invalidates that table as a lookup source.
                loc = _write_range(dest.partition(" ptr ")[2], regs, aliases)
                if loc:
                    start, span = loc
                    for page, mask in _masks(start, span + (width(dest) or 4)):
                        modified[page] |= mask
            elif op not in ("push", "jne", "jnz"):
                if _REG.fullmatch(dest) and op in ("add", "sub", "dec", "lea", "movzx", "pop", "shl", "or"):
                    regs[dest] = _Word()
                elif op not in ("sub", "dec") or not dest.startswith("dword ptr [esp"):
                    regs.clear()
                    rounds.clear()
                    spills.reset()
            pushed = regs[text] if op == "push" and _REG.fullmatch(text) else None
            if len(rounds) == 16:
                if _advances_subkeys(chain, rounds, reads, entry, expanded=expanded):
                    return rounds, "unrolled", used_helpers
                rounds.clear()

    # Counts can corroborate a trip count. They do not prove the state update.
    if len(rounds) == 2:
        ops = chain[-1][1]
        head, body = chain[0][0], chain[-1][0]
        if (len(ops) >= 2 and ops[-1][1] in ("jne", "jnz")
                and ops[-1][2] == hex(head.rva)
                and (ops[-2][1] == "dec" or (ops[-2][1] == "sub" and ops[-2][2].endswith(", 1")))
                and _feedback(entry, regs, rounds)):
            progress = _advances_subkeys(chain, rounds, reads, entry)
            if progress:
                return rounds, "feedback_pair", used_helpers
            if (progress is None and head.entries * 8 == body.entries * 7
                    and all(b.entries == body.entries for b, _ in chain[1:])):
                return rounds, "counted_pair", used_helpers
    return None


def find_sites(base, spans, code, *, bitness=32):
    """Keep table dependencies and rotation helpers local to an image.

    This specific recognizer models 32-bit addressing and a stack-argument
    helper ABI. The general catalog scan handles both x86 and x64 blocks.
    """
    if bitness != 32:
        return [], 0
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    if not spans or not hasattr(spans[0], "image_id"):
        return _image_sites(base, spans, code, engine)
    sites, skipped = [], 0
    for ident, group in groupby(spans, key=lambda b: b.image_id):
        blocks = list(group)
        image = blocks[0]
        found, count = _image_sites(image.image_base, blocks, code, engine)
        for site in found:
            site.update(image_id=ident, image_base=image.image_base, main=image.main)
        sites.extend(found)
        skipped += count
    return sites, skipped


def _counted_site(prefix, body, window):
    # Submit the proven path to the same complete-round test as straight-line code.
    path = counted_paths.expand(prefix, body)
    coverage = path.coverage(window) if path else None
    if not coverage:
        return None
    blocks = window[1:]  # The initializer is outside the feedback cycle.
    found = _match(path.seeded(), {}, expanded=True)
    if not found or found[1] != "unrolled":
        return None
    rounds = found[0]
    uses = [(path.origins[row.first_lookup], path.origins[row.final_xor]) for row in rounds]
    if any(a[0] != b[0] for a, b in uses):
        return None
    per_turn, extra = divmod(len(rounds), path.trips)
    if extra or any(a[0] != i // per_turn for i, (a, _) in enumerate(uses)):
        return None
    details = (f"{coverage.entries} initializer entries for {coverage.batches} "
               f"batches implied by the backedge count")
    if coverage.missing:
        details += f", {coverage.missing} unattributed (code evidence only)"
    return dict(family="DES", form="counted_feedback", status="inferred",
                structural_only=bool(coverage.missing),
                initializer_entries=coverage.entries, implied_batches=coverage.batches,
                unattributed_batches=coverage.missing, execution_order="unobserved",
                table_basis="Feistel feedback", first_lookup_rva=uses[0][0][1],
                last_xor_rva=uses[-1][1][1], block_rvas=[block.rva for block in blocks],
                entries=min(block.entries for block in blocks), helper_rvas=[],
                rounds_in_code=len(set(a[1] for a, _ in uses)), iterations=path.trips,
                table_reads=8 * len(rounds), table_contents="unobserved",
                evidence=f"Eight six-bit tables, alternating halves and distinct input words "
                         f"across {len(rounds)} rounds in a {path.trips}-iteration loop. "
                         f"{details}. Traversal order is inferred")


def _image_sites(base, spans, code, engine):
    """Never join across a gap, a failed decode, an opaque call or a jump."""
    helpers, skipped = {}, 0

    def decode(b):
        if not 0 < b.instructions <= MAX_BLOCK_INSTRUCTIONS:
            return []
        decoded = list(engine.disasm_lite(code[b.offset:b.offset+b.size], base+b.rva))
        if (len(decoded) != b.instructions or
                decoded[-1][0] + decoded[-1][1] != base + b.rva + b.size):
            return []
        ops = []
        for addr, _, op, text in decoded:
            if (op == "call" or op.startswith("j")) and text.startswith("0x"):
                text = hex(int(text, 16) - base)
            ops.append((addr-base, op, text))
        if any(_END.match(op) for _, op, _ in ops[:-1]):
            return []
        return ops

    for b in spans:
        if b.instructions == 3:
            rotation = _rotation_helper(decode(b))
            if rotation is not None:
                helpers[b.rva] = rotation

    chain, sites, length, masks = [], [], 0, 0

    def finish():
        if masks < 16:
            return
        found = _match(chain, helpers)
        if not found:
            return
        rounds, form, calls = found
        start, end = rounds[0].first_lookup, rounds[-1].final_xor
        blocks = [b for b, _ in chain if b.rva <= end and b.rva+b.size > start]
        if not blocks or (form != "feedback_pair" and len({b.entries for b in blocks}) != 1):
            return
        description = {"unrolled": "16 unrolled rounds",
                       "feedback_pair": "two-round feedback with advancing subkey words",
                       "counted_pair": "two-round body with counts consistent with eight trips"}[form]
        sites.append(dict(family="DES", form=form, first_lookup_rva=start, last_xor_rva=end,
                          status="inferred", table_basis="Feistel feedback",
                          evidence=f"Eight six-bit tables and alternating halves, {description}",
                          block_rvas=[b.rva for b in blocks], entries=min(b.entries for b in blocks),
                          helper_rvas=sorted(calls), rounds_in_code=len(rounds),
                          table_reads=len(rounds)*8, table_contents="unobserved"))

    recent = deque(maxlen=64)
    for b in spans:
        if chain and (chain[-1][0].rva + chain[-1][0].size != b.rva
                      or length + b.instructions > 8192):
            finish()
            chain, length, masks = [], 0, 0
        ops = decode(b)
        recent.append((b, ops))
        for prefix, body, parts in counted_paths.from_blocks(recent):
            if site := _counted_site(prefix, body, parts):
                sites.append(site)
        if not ops:
            skipped += 1
            finish()
            chain, length, masks = [], 0, 0
            continue
        chain.append((b, ops))
        length += len(ops)
        masks += sum(op == "and" and arg.endswith((", 0x3f", ", 0xfc")) for _, op, arg in ops)
        _, op, text = ops[-1]
        if _END.match(op) and not (op == "call" and text.startswith("0x") and int(text, 16) in helpers):
            finish()
            chain, length, masks = [], 0, 0
    finish()
    return sites, skipped
