"""Build local word-operation views, leaving captured PCs and calls intact."""
from collections import Counter

from .. import loop_evidence as ev
from ..calls import leaf_calls
from ..calls.leaf_calls import regions as _regions
from . import disasm, rotate_forms


def _turns(ops):
    turns = set()
    for _, op, arg in ops:
        if op in ("ror", "rol", "shrd", "shld"):
            n = ev._number(arg.rsplit(",", 1)[-1].strip()) % 32
            if 0 < n < 32:
                turns.update((n, 32 - n))
    return turns


def _decoded(ops, bits):
    """Count operations on just this path. Never use these counts as execution counts."""
    counts = Counter()
    literals = []
    for _, op, arg in ops:
        if op in disasm._XOR:
            counts["xor"] += 1
        if op in disasm._CALC or op == "lea":
            counts["calc"] += 1
        if op == "call":
            counts["calls"] += 1
        if "[" in arg and op != "lea":
            dst, _, src = arg.partition(", ")
            counts["mem_r"] += int("[" in src or ("[" in dst and op not in disasm._MOVES))
            counts["mem_w"] += int("[" in dst and op not in disasm._READ_ONLY)
        literals.extend(disasm._operands(op, arg))
    return dict(instructions=ops, bitness=bits, mnemonics=[op for _, op, _ in ops],
                instruction_count_disasm=len(ops), activity=dict(counts),
                rot_amounts=sorted(_turns(ops)), imm_consts=literals, immediate_source="data_operands")


def normalized(decoded, loop=None):
    """Yield independently verifiable regions. Do not mix counts across transfers."""
    leaves = loop.get("_leaf_calls") if loop is not None else None
    if loop is not None and loop.get("_verified_leaf_calls"):
        verified = loop["_verified_leaf_calls"]
        # Only split incomplete regions. A complete region must have its
        # own validated group, regardless of unrelated calls elsewhere.
        for sequence in _regions(ev._cycle(loop)):
            calls = [pc for pc, op, _ in sequence if op == "call"]
            if any(pc not in verified for pc in calls):
                leaves = dict(leaves or {})
                leaves.update((pc, verified[pc]) for pc in calls if pc in verified)
    names = set(decoded.get("mnemonics") or ())
    shifts = {"shr", "or"} <= names and bool(names & {"shl", "sal"})
    local_turns = loop is not None and names.intersection(("rol", "ror")) and "xor" in names
    if not (leaves or shifts or local_turns):
        return
    raw = decoded.get("instructions") or ()
    # Validate the snapshot as a whole but score only rotations inside each region.
    if "rot_amounts" in decoded and set(decoded["rot_amounts"] or ()) != _turns(raw):
        return
    ops = ev._cycle(loop) if loop is not None else raw
    if local_turns:
        # Keep a direct path eligible when another branch or trailing bytes
        # contain unrelated rotates. Calls remain barriers in the raw view.
        for part in _regions(ops, {}):
            if len(part) >= len(raw) - 1:
                continue
            if sum(op in ("rol", "ror") for _, op, _ in part) < 4:
                continue
            view = _decoded(part, decoded.get("bitness"))
            view.update(basis="direct region", range=(part[0][0], part[-1][0]))
            yield view
    if not leaves and not shifts:
        return
    for region in _regions(ops, leaves or {}):
        calls = {pc: leaves[pc] for pc, op, _ in region
                 if leaves and op == "call" and pc in leaves}
        resolved = leaf_calls.normalize(region, calls) if calls else region
        # If the stack proof failed, treat every remaining call as a barrier.
        summarized = resolved is not region
        fragments = _regions(region, {}) if calls and not summarized else (resolved,)
        for fragment in fragments:
            sources = ["captured leaf calls"] if summarized else []
            folded = rotate_forms.normalize(fragment) if shifts else fragment
            if folded != fragment:
                sources.append("equivalent shifts and OR")
            if sources:
                view = _decoded(folded, decoded.get("bitness"))
                view["basis"] = " and ".join(sources)
                view["range"] = (fragment[0][0], fragment[-1][0])
                yield view


def selected(loop, label):
    """Rebuild the matching region from validated inputs for final verification."""
    region = label.get("word_region")
    if not region or region.get("rule") != label.get("label"):
        return ev._cycle(loop), None
    for view in normalized(loop["_disasm"], loop):
        if list(view["range"]) == region["pcs"] and view["basis"] == region["basis"]:
            return view["instructions"], None if view["basis"] == "direct region" else view["basis"]
    return (), None


def fallthrough(parts):
    """Combine original decoder metadata along a verified straight-line path."""
    counts = Counter()
    for part in parts:
        counts.update(part["activity"])
    ops = [ins for part in parts for ins in part["instructions"]]
    return dict(instructions=ops, bitness=parts[0]["bitness"],
                mnemonics=[ins[1] for ins in ops], instruction_count_disasm=len(ops),
                activity=dict(counts), imm_consts=[x for part in parts for x in part["imm_consts"]],
                rot_amounts=sorted({x for part in parts for x in part["rot_amounts"]}),
                immediate_source="data_operands", disasm_ok=True)
