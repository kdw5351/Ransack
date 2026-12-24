"""Expand bounded x86 loops with a witnessed initializer and a proven unit step.

The result describes arithmetic along a static path. Block counts alone
cannot identify an initializer or prove that a particular path ran.
"""
from collections import Counter
from dataclasses import dataclass

from .memory_model import FLAGS_ONLY, frame_slot, invalidate, offset, parse_address, register, width


class SpillValues:
    """Forward opaque register values through intact x86 stack words."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.pointers = {"esp": ("esp", 0), "ebp": ("ebp", 0)}
        self.saved = {}

    def _relative(self, reg, delta):
        if reg in self.pointers:
            root, disp = self.pointers[reg]
            return root, offset(disp + delta)

    def _slot(self, address):
        try:
            reg, index, _, delta = parse_address(address, str, 32, lambda _: None)
        except ValueError:
            return None
        if index is None:
            return self._relative(reg, delta)

    def _write(self, slot, size, saved=None):
        # Unrelated incoming frame bases are not proven disjoint.
        if not slot or not size:
            self.saved.clear()
            return
        if self.saved and next(iter(self.saved))[0] != slot[0]:
            self.saved.clear()
        invalidate(self.saved, *slot, size)
        if saved is not None and size == 4:
            self.saved[slot] = saved

    def transfer(self, op, dst, src, value=None):
        """Snapshot the source at a store, returning it only on an exact reload."""
        if op in FLAGS_ONLY:
            return None
        if op == "push" and _word(dst):
            slot = self._relative("esp", -4)
            saved = (value, self.pointers.get(dst)) if value is not None else None
            self._write(slot, 4, saved)
            if slot:
                self.pointers["esp"] = slot
            return None
        if " ptr [" in dst and op not in ("pop", "push"):
            saved = None
            if op == "mov" and _word(src) and value is not None:
                saved = value, self.pointers.get(src)
            self._write(self._slot(dst.partition(" ptr ")[2]), width(dst), saved)
            return None
        if op in ("call", "xchg", "push") or not (_word(dst) or dst == "esp"):
            self.reset()
            return None
        result = ptr = None
        if self.saved and op in ("mov", "xor") and src.startswith("dword ptr ["):
            result, origin = self.saved.get(self._slot(src[10:]), (None, None))
            if op == "mov":
                ptr = origin
        elif op == "mov":
            ptr = self.pointers.get(src)
        elif op == "lea":
            ptr = self._slot(src)
        elif op in ("add", "sub") and dst in self.pointers:
            try:
                ptr = self._relative(dst, int(src, 0) * (1 if op == "add" else -1))
            except ValueError:
                pass
        elif op == "pop" and "esp" in self.pointers:
            result, ptr = self.saved.get(self.pointers["esp"], (None, None))
            self.pointers["esp"] = self._relative("esp", 4)
        if ptr is None:
            self.pointers.pop(dst, None)
        else:
            self.pointers[dst] = ptr
        return result


@dataclass(frozen=True)
class Coverage:
    entries: int
    batches: int

    @property
    def missing(self):
        return self.batches - self.entries


@dataclass
class Expansion:
    instructions: list
    origins: list
    trips: int
    visits: Counter
    targets: set
    initializer: tuple = ()

    def seeded(self):
        """Keep the incoming definitions apart from zero-based body indices."""
        return [(None, self.initializer), (None, self.instructions)]

    def consistent(self, blocks):
        return self.coverage(blocks) is not None

    def coverage(self, blocks):
        """Account for overlapping block entries at a shared tail."""
        if len(blocks) < 2:
            return None
        prefix, *spans = blocks
        head = spans[0]
        batches, extra = divmod(head.entries, self.trips - 1)
        # Every visit via this initializer occupies a first turn. Other
        # predecessors can account for missing first turns, never extra ones.
        if extra or not 0 < prefix.entries <= batches:
            return None
        if self.targets.difference(b.rva for b in spans):
            return None
        for span in spans[1:]:
            expected = self.visits[span.rva] * batches
            count = sum(b.entries for b in spans if b.rva <= span.rva < b.rva + b.size)
            if not expected or count != expected:
                return None
        return Coverage(prefix.entries, batches)


def lane_layout(groups, bits):
    """Bind each lookup location to its effective source bit across visits."""
    return tuple(sorted((address, (origin + shift) % bits)
                        for origin, lanes in groups for shift, address in lanes.items()))


def _seed(prefix):
    """Reject implicit writes, partial registers and unknown control transfers."""
    rows = []
    for pc, (_, op, arg) in enumerate(prefix, -len(prefix)):
        dst, _, src = arg.partition(", ")
        if op in FLAGS_ONLY:
            continue
        if op == "push":
            if not _word(dst):
                return None
        elif op == "mov" and " ptr [" in dst:
            if not width(dst):
                return None
        elif (op not in {"mov", "lea", "movzx", "add", "sub", "ror", "rol",
                         "and", "or", "xor", "shr", "shl", "dec"}
              or width(dst) != 4 or not register(dst)):
            return None
        if dst == "esp" and (op not in ("add", "sub") or not src or not src[0].isdigit()):
            return None
        rows.append((pc, op, arg))
    return tuple(rows)


def _word(name):
    reg = register(name)
    return reg and reg[1] == 32 and name != "esp"


def _initial(prefix, counter):
    spill = None
    for _, op, arg in reversed(prefix):
        dst, _, src = arg.partition(", ")
        if op == "nop":
            continue
        if dst == counter and ((op in ("xor", "sub") and src == dst)
                               or (op == "mov" and src == "0")):
            return spill or ""
        if op != "mov":
            break
        slot = frame_slot(dst)
        if slot and slot[0] == "esp" and slot[2] == 4 and src == counter and spill is None:
            spill = dst
        elif not _word(dst) or dst == counter:
            break
    return None


def _fold_index(src, counter, value):
    if not src.startswith("dword ptr [") or counter not in src:
        return src
    base, index, _, offset = parse_address(src[10:], lambda reg: reg, 32,
         lambda reg: (None, None, 1, value) if reg == counter else None)
    if not base or index is not None:
        raise ValueError("unresolved index")
    return f"dword ptr [{base} + {offset}]"


def expand(prefix, body):
    """Require a zero start, monotone induction and deterministic forward branches."""
    if not 4 <= len(body) <= 512 or body[-2][1] != "cmp" or body[-1][1] not in ("jb", "jl"):
        return None
    counter, _, limit = body[-2][2].partition(", ")
    if not _word(counter) or body[-1][2] != hex(body[0][0]):
        return None
    try:
        trips = int(limit, 0)
    except ValueError:
        return None
    slot = _initial(prefix, counter)
    if slot is None or not 2 <= trips <= 32 or trips * len(body) > 8192:
        return None
    initializer = _seed(prefix)
    if initializer is None:
        return None
    positions = {address: i for i, (address, _, _) in enumerate(body)}
    if len(positions) != len(body) or any(a[0] >= b[0] for a, b in zip(body, body[1:])):
        return None
    result = Expansion([], [], trips, Counter(), set(), initializer)
    for turn in range(trips):
        pos, value = 0, turn
        loaded = stored = stepped = False
        while pos < len(body) - 2:
            pc, op, args = body[pos]
            result.visits[pc] += 1
            dst, _, src = args.partition(", ")
            pos += 1
            if op == "test":
                # The low bit has the same value in the byte alias.
                if (value is None or src != "1" or not register(dst)
                        or register(dst)[0] != register(counter)[0]
                        or dst.endswith("h") or body[pos][1] not in ("je", "jne")):
                    return None
                pc, op, args = body[pos]
                result.visits[pc] += 1
                pos += 1
                if bool(value & 1) != (op == "jne"):
                    continue
            elif op in ("je", "jne"):
                # Direct entry bypassed the flag-producing test.
                return None
            if op in ("je", "jne", "jmp"):
                try:
                    target = positions[int(args, 0)]
                except (ValueError, KeyError):
                    return None
                if not pos <= target <= len(body)-2:
                    return None
                result.targets.add(body[target][0])
                pos = target
                continue
            if op == "nop":
                continue
            if op not in ("mov", "lea", "xor", "ror", "rol", "shr", "shl", "and",
                          "or", "add", "sub", "inc", "dec"):
                return None
            if slot and dst == slot and op == "mov" and src == counter:
                if not stepped or stored or value != turn+1:
                    return None
                stored = True
            elif not _word(dst):
                return None
            if value is not None:
                try:
                    resolved = _fold_index(src, counter, value)
                except ValueError:
                    return None
                if resolved != src:
                    args = dst + ", " + resolved
            if dst == counter:
                if op == "inc" or (op == "add" and src == "1"):
                    if stepped or value != turn:
                        return None
                    value += 1
                    stepped = True
                    op, args = "add", counter + ", 1"
                elif slot and op == "mov" and src == slot:
                    if loaded or stepped:
                        return None
                    loaded, value = True, turn
                else:
                    value = None
            result.instructions.append((len(result.instructions), op, args))
            result.origins.append((turn, pc))
        if value != turn + 1 or not stepped or (slot and not (stored and loaded)):
            return None
        result.visits[body[-2][0]] += 1
        result.visits[body[-1][0]] += 1
    if len(result.visits) != len(body):
        return None
    return result


def from_blocks(recent):
    """Use only contiguous, mutually consistent overlapping block views."""
    tail, ops = recent[-1]
    if not ops or ops[-1][1] not in ("jb", "jl") or not ops[-1][2].startswith("0x"):
        return
    head = int(ops[-1][2], 16)
    if not head <= tail.rva or tail.rva - head > 8192:
        return
    stop = tail.rva + tail.size
    origins = [i for i, (span, code) in enumerate(recent)
               if span.rva < head < span.rva + span.size and code]
    if len(origins) != 1:
        return
    items = list(recent)[origins[0]:]
    if len(items) < 2 or items[1][0].rva != head:
        return
    origin, initial = items[0]
    header, repeated = items[1]
    if (origin.rva + origin.size != header.rva + header.size
            or [row for row in initial if row[0] >= head] != repeated):
        return
    words = {}
    end = head
    for span, code in items:
        if not code or span.rva > end or span.rva + span.size > stop:
            return
        if span.rva < end and words and span.rva not in words:
            return
        for row in code:
            if row[0] < end and span.rva >= head and row[0] not in words:
                return
            if words.setdefault(row[0], row) != row:
                return
        end = max(end, span.rva + span.size)
    prefix = [row for row in initial if row[0] < head]
    body = [words[pc] for pc in sorted(words) if pc >= head]
    if body and body[0][0] == head:
        yield prefix, body, [span for span, _ in items]
