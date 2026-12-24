"""One eligibility and evidence path for loop and block observations."""
from collections import Counter, defaultdict
from functools import cached_property

from . import loop_evidence
from .verifiers import catalog


class Window:
    def __init__(self, decoded, bits, enabled, *, loop=None, peers=(), image=False):
        self.decoded = decoded
        self.bits = bits
        self.enabled = enabled
        self.loop = loop
        self.peers = peers
        self.context = {"window"}
        if image:
            self.context.add("image")
        if loop is not None:
            self.context.add("cycle")
            if peers:
                self.context.add("thread")

    @cached_property
    def ops(self):
        if self.loop is not None:
            return loop_evidence._cycle(self.loop)
        return self.decoded["instructions"]

    def sites(self):
        counts = Counter(self.decoded.get("mnemonics") or
                         (op for _, op, _ in self.decoded["instructions"]))
        counts["rotations"] = counts["rol"] + counts["ror"]
        for rule in catalog.WINDOWS:
            if rule.context not in self.context or self.enabled.isdisjoint(rule.selectors):
                continue
            if any(counts[op] < n for op, n in rule.minimum):
                continue
            if site := rule.proof(self):
                if rule.family:
                    site["family"] = rule.family
                if self.loop is None:
                    site["rule"] = next(key for key in rule.selectors if key in self.enabled)
                yield site


def block_sites(decoded, bits, enabled, *, image):
    return list(Window(decoded, bits, enabled, image=image).sites())


def attach(loops, labels, patterns):
    enabled = {p.get("name") for p in patterns}
    grouped = defaultdict(list)
    for lid, loop in loops.items():
        labels[lid].pop("variant_sites", None)
        if (not loop_evidence.valid_snapshot(loop) or not loop_evidence.observed(loop)
                or labels[lid].get("image_role") == "instrumentation"):
            continue
        path = (loop.get("image_path") or "").casefold()
        bits = loop["_disasm"].get("bitness")
        grouped[loop.get("thread_id"), path, bits].append((lid, loop))

    for (thread, path, bits), group in grouped.items():
        peers = group if thread is not None and path else ()
        for lid, loop in group:
            view = Window(loop["_disasm"], bits, enabled, loop=loop, peers=peers, image=True)
            if sites := list(view.sites()):
                labels[lid]["variant_sites"] = sites


def chains(base, spans, code, bits, rules, roles):
    """Keep multi-block proofs local to one catalog and image."""
    sites, skipped = [], 0
    for selector, analyze in catalog.CHAINS:
        if selector not in rules:
            continue
        found, count = analyze(base, spans, code, bitness=bits)
        for site in found:
            if "image_id" in site:
                site["image_role"] = roles[site["image_id"]]
            sites.append(site)
        skipped += count
    return sites, skipped
