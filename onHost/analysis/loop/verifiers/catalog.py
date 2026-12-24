"""Structural proofs and the observations each requires."""
from dataclasses import dataclass
from typing import Callable

from .. import family_shapes, round_counts
from . import feedback, feistel, indexed_words, paired_words, subkey_transfer, whitening

CHACHA = "crypto.chacha_quarter"
SALSA = "crypto.salsa20_quarter"
DES = "crypto.des_feistel_round"
TEA = family_shapes.TEA


@dataclass(frozen=True)
class Rule:
    selectors: tuple[str, ...]
    proof: Callable
    minimum: tuple[tuple[str, int], ...]
    family: str = ""
    context: str = "window"


# Counts only avoid unnecessary decoding. They never establish a hit.
WINDOWS = (
    Rule((TEA,), lambda view: paired_words.observe(view.ops, view.bits),
         (("xor", 3),)),
    Rule((TEA,), lambda view: indexed_words.observe(view.ops, view.bits, view.loop, view.peers),
         (("shr", 2), ("xor", 5)), "XXTEA"),
    Rule((DES,), lambda view: whitening.observe(view.ops, view.bits),
         (("and", 128),), context="image"),
    Rule((CHACHA, SALSA), lambda view: subkey_transfer.observe(view.ops, view.bits, view.enabled),
         (("rotations", 64),), context="cycle"),
    Rule((CHACHA,), lambda view: round_counts.chacha(view.loop, view.peers),
         (("rotations", 32),), "ChaCha", "thread"),
    Rule((TEA, DES, "crypto.aes_ttable"), lambda view: feedback.observe(view.loop),
         (("call", 1), ("xor", 4)), "Block feedback", "cycle"),
)

CHAINS = ((DES, feistel.find_sites),)
