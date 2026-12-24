"""Compare local computation graphs to family shapes, independently of literal values.

Only the catalog verifier can promote a shape. An alternate schedule is
diagnostic evidence and cannot by itself establish a cipher or a key use.
"""
from collections import Counter
from itertools import chain, permutations

from . import loop_evidence as ev, round_evidence as rr
from .calls.leaf_calls import regions
from .instructions.cycle_paths import alternating

ARX = {
    "crypto.chacha_quarter": ("ChaCha", (16, 12, 8, 7)),
    "crypto.salsa20_quarter": ("Salsa20", (7, 9, 13, 18)),
}
TEA = "crypto.tea_round"
SHA2 = "crypto.sha2_round"


def _quarters(graph, rule):
    """Track the four update definitions and all resulting state words."""
    post = rule == "crypto.chacha_quarter"

    def rotated(node):
        tag = graph[node][0]
        return type(tag) is int and 0 < tag < 32

    def steps(node):
        if post:
            if not rotated(node):
                return
            for old, total in rr._pairs(graph, graph[node][1], "xor"):
                for x, y in rr._pairs(graph, total, "add"):
                    yield old, x, y, total, graph[node][0]
        else:
            for old, turn in rr._pairs(graph, node, "xor"):
                if rotated(turn):
                    for x, y in rr._pairs(graph, graph[turn][1], "add"):
                        yield old, x, y, None, graph[turn][0]

    for end in range(len(graph)):
        if post:
            for b1, c1, d2, c2, n4 in steps(end):
                for d1, a1, feedback, a2, n3 in steps(d2):
                    if feedback != b1:
                        continue
                    for b, c, link, total, n2 in steps(b1):
                        if total != c1 or link != d1:
                            continue
                        for d, a, src, first, n1 in steps(d1):
                            if first == a1 and src == b and rr._four_words(graph, a, b, c, d):
                                yield (n1, n2, n3, n4), (d1, b1, d2, end), (a2, end, c2, d2), (a, b, c, d)
        else:
            for a, d1, c1, _, n4 in steps(end):
                for d, link, b1, _, n3 in steps(d1):
                    if link != c1:
                        continue
                    for c, link, initial, _, n2 in steps(c1):
                        if link != b1 or initial != a:
                            continue
                        for b, x, y, _, n1 in steps(b1):
                            if x == a and y == d and rr._four_words(graph, a, b, c, d):
                                updates = (b1, c1, d1, end)
                                yield (n1, n2, n3, n4), updates, updates, (b, c, d, a)


def witnesses(graph, rule):
    """Resolve overlapping phases before excluding a competing window.

    Prefer longer chains with matching input/output definitions. On a tied
    phase, prefer the standard schedule over a shifted fragment.
    """
    rows = list(_quarters(graph, rule))
    if len(rows) < 2:
        yield from rows
        return
    weights = [0] * len(rows)
    for direction in (1, -1):
        lengths = {}
        indices = range(len(rows)) if direction == 1 else reversed(range(len(rows)))
        for i in indices:
            amounts, _, outputs, inputs = rows[i]
            if direction == -1:
                inputs, outputs = outputs, inputs
            count = lengths.get((amounts, inputs), 0)
            weights[i] += count
            lengths[amounts, outputs] = max(count + 1, lengths.get((amounts, outputs), 0))
    used = set()
    selected = []
    for i in sorted(range(len(rows)), key=lambda i: (-weights[i], rows[i][0] != ARX[rule][1])):
        nodes = rows[i][1]
        if used.isdisjoint(nodes):
            used.update(nodes)
            selected.append(i)
    for i in sorted(selected):
        yield rows[i]


def schedules(graph, rule):
    for amounts, _, _, _ in witnesses(graph, rule):
        yield amounts


def complete(rule, ops, *, register_outputs=False):
    """Establish one stored quarter, two separate quarters, or a full TEA cycle."""
    for part in chain(regions(ops, {}), alternating(ops)):
        if len(part) < 12:
            continue
        live = {}
        graph = rr._graph([(op, dst, src) for _, op, arg in part
                           for dst, _, src in (arg.partition(", "),)], live=live)
        retained = set(live.values())
        if rule == TEA:
            if any(standard_tea(graph, witness) and retained.issuperset(witness[4:6])
                   for witness in tea_witnesses(graph)):
                return True
            continue
        committed = {v for k, v in live.items()
                     if register_outputs or isinstance(k, tuple) or "[" in k}
        count = 0
        for amounts, _, outputs, _ in witnesses(graph, rule):
            if amounts == ARX[rule][1]:
                count += 1
                if committed.issuperset(outputs) or (count > 1 and retained.issuperset(outputs)):
                    return True
    return False


def tea_witnesses(graph, *, distinct_terms=True):
    """Require two opposite updates sharing an explicitly advanced sum."""
    def shifts(node, base, direction):
        for term, other in rr._pairs(graph, node, "add"):
            item = graph[term]
            if (item[0] == direction and item[1] == base and item[2] and term != other
                    and graph[other][0] not in ("shl", "shr")
                    and graph[other][0] != "unknown" and graph[other] != ("imm", 0)):
                yield item[2], other

    sums = {}
    previous = {}
    for i, node in enumerate(graph):
        if node[0] not in ("add", "sub"):
            continue
        if graph[node[2]][0] == "imm" and graph[node[1]][0] != "unknown":
            delta = graph[node[2]][1] * (1 if node[0] == "add" else -1)
            if delta:
                sums[i] = delta & 0xffffffff
        updates = rr._pairs(graph, i, "add") if node[0] == "add" else (node[1:],)
        for state, mix in updates:
            if state in sums or graph[state][0] in ("imm", "unknown"):
                continue
            for part, pair in rr._pairs(graph, mix, "xor"):
                if graph[pair][0] != "xor":
                    continue
                for left, middle, right in permutations((part, *graph[pair][1:])):
                    for word, total in rr._pairs(graph, middle, "add"):
                        if (total not in sums or word in sums or word == state
                                or graph[word][0] in ("imm", "unknown")):
                            continue
                        for a, k0 in shifts(left, word, "shl"):
                            for b, k1 in shifts(right, word, "shr"):
                                if {state, word, total}.intersection((k0, k1)):
                                    continue
                                shape = (total, node[0], a, b)
                                prior = previous.get((word, state, shape))
                                if prior is not None:
                                    first, keys = prior
                                    terms = keys + (k0, k1)
                                    # Compare definition IDs, not key bytes. Reusing a state
                                    # word or the incoming sum is not a separate key input.
                                    roles = {first, state, graph[total][1]}
                                    if (len(roles) == 3 and roles.isdisjoint(terms)
                                            and (not distinct_terms or len(set(terms)) == len(terms))):
                                        yield (sums[total], a, b, total, word, i,
                                               first, state, terms)
                                previous[i, word, shape] = state, (k0, k1)


def standard_tea(graph, witness):
    delta, left, right, _, first, *_ = witness
    expected = 0x9e3779b9 if graph[first][0] == "add" else 0x61c88647
    return delta == expected and (left, right) == (4, 5)


def hint(family, rule, reason, **facts):
    return dict(family=family, rule=rule, status="candidate", evidence=reason, **facts)


def candidates(ops, enabled):
    """Report at most one noncanonical example per family per input window."""
    remaining = set(enabled)
    for part in regions(ops, {}):
        if not remaining:
            break
        counts = Counter(op for _, op, _ in part)
        turns = counts["rol"] + counts["ror"]
        if counts["xor"] < 2:
            continue
        where = dict(pcs=[part[0][0], part[-1][0]], variant="possible")
        if (SHA2 in remaining and turns >= 6 and counts["and"] and (counts["add"] or counts["lea"])
                and ev.sha2_candidate(part)):
            remaining.remove(SHA2)
            yield hint("SHA-2", SHA2, "Connected sigma and Boolean sums with nonstandard turns", **where)
        if counts["xor"] < 4 or counts["add"] + counts["lea"] + counts["sub"] < 4:
            continue
        arx = turns >= 4 and remaining.intersection(ARX)
        tea = TEA in remaining and counts["shl"] + counts["sal"] >= 2 and counts["shr"] >= 2
        if not arx and not tea:
            continue
        live = {}
        graph = rr._graph([(op, dst, src) for _, op, arg in part
                           for dst, _, src in (arg.partition(", "),)], live=live)
        if arx:
            for code in sorted(arx):
                family, expected = ARX[code]
                observed = next((row for row in schedules(graph, code) if row != expected), None)
                if observed:
                    remaining.remove(code)
                    yield hint(family, code, "Connected four-word update with nonstandard turns",
                               rotation_amounts=list(observed), **where)
        if tea:
            retained = set(live.values())
            for witness in tea_witnesses(graph, distinct_terms=False):
                if retained.issuperset(witness[4:6]) and not standard_tea(graph, witness):
                    delta, left, right = witness[:3]
                    remaining.remove(TEA)
                    yield hint("TEA", TEA, "Two linked word updates with nonstandard sum or shifts",
                               shift_amounts=[left, right], sum_step=delta, **where)
                    break
