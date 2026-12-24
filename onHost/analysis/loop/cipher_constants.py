"""Cipher constant detector.

Scans the immediate operands of every disassembled loop body for known
cryptographic magic byte sequences declared in `crypto_constants.json`. A
hit is strong evidence that the loop implements the corresponding cipher
(TEA delta, AES S-box, ChaCha sigma, SHA IV, etc).

Each multi-word constant (e.g. an 8-word SHA-256 IV array) is broken into
32-bit word needles so partial matches still surface. For 4-byte words we
also add the 2's complement form because some implementations encode the
constant as a subtraction.

False-positive controls (added 2026-05-20 after HDLocker test exposed a
flood of ECC matches caused by the high-bit word `0xffffffff` appearing
inside secp256k1/p256 primes):

  * Generic words like ``0x00000000``, ``0xffffffff``, ``0x80000000``,
    small powers of two and obvious bit masks are stripped from the
    needle set — they are not unique fingerprints of any cipher.
  * For multi-word constants (``size > 4``), a loop must hit at least
    two distinct words of the same parent constant before any of those
    word-matches are reported. A single-word match of a 32-byte ECC
    prime is meaningless on its own; a 4-byte TEA delta still counts
    because its parent constant is exactly 4 bytes.
"""
from __future__ import annotations

from typing import Iterable

from ..common.catalogs import Catalogs
from .instructions.disasm import data_immediates


# Require two distinct words for a multiword constant.
_MIN_DISTINCT_WORDS_FOR_MULTIWORD = 2

# Ignore common masks, alignments and sentinels.
_GENERIC_IMMEDIATES = {
    "0", "1", "2", "4", "8", "10", "20", "40", "80",
    "100", "200", "400", "800",
    "1000", "2000", "4000", "8000",
    "10000", "10000000",
    "ff", "ffff", "ffffff",
    "ffffffff", "fffffffe", "fffffff0",
    "80000000", "7fffffff",
    "deadbeef", "cafebabe",
}


def _norm_imm(s: str) -> str:
    s = (s or "").strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s.lstrip("0") or "0"


def _split_hex_words(hex_str: str) -> list[str]:
    """Split a hex string into 8-char (4-byte) words; ignore non-aligned tail."""
    h = (hex_str or "").lower().replace(" ", "")
    return [h[i:i + 8] for i in range(0, len(h) - len(h) % 8, 8)]


def _twos_complement_32(hex_word: str) -> str:
    try:
        v = int(hex_word, 16) & 0xFFFFFFFF
    except ValueError:
        return ""
    neg = (0x100000000 - v) & 0xFFFFFFFF
    return f"{neg:08x}"


def build_needle_index(catalogs: Catalogs) -> dict[str, list[dict]]:
    """Returns {normalized_hex_word: [{constant_name, algo, form, spec, parent_size}, ...]}.

    The generic-immediate blacklist is applied here so any noisy 4-byte
    pattern that happens to live inside a multi-word constant (e.g.
    ``ffffffff`` inside ``secp256k1_p``) is never added to the needle set
    in the first place.
    """
    index: dict[str, list[dict]] = {}
    for c in catalogs.crypto_constants or []:
        name = c.get("name", "?")
        algo = c.get("algo", "?")
        size = int(c.get("size", 0) or 0)
        spec = c.get("spec_citation") or c.get("description", "")
        # Retain catalog ambiguity even for a single family.
        catalog_ambiguous = bool(c.get("ambiguous", False))
        catalog_ambig_reason = c.get("ambiguous_reason", "")
        # RC-06 uses the declared role to select recovery evidence.
        recovery_role = c.get("recovery_role", "")
        # Only the specified round in the same loop can resolve an ambiguous constant.
        disambiguating_round = c.get("disambiguating_round")
        for form_name, form_hex in (("be", c.get("bytes_hex_be") or ""),
                                    ("le", c.get("bytes_hex_le") or "")):
            for word in _split_hex_words(form_hex):
                key = _norm_imm(word)
                if not key or key == "0" or key in _GENERIC_IMMEDIATES:
                    continue
                entry = {"constant_name": name, "algo": algo, "form": form_name,
                         "hex_word": word, "spec_citation": spec,
                         "parent_size": size,
                         "catalog_ambiguous": catalog_ambiguous,
                         "catalog_ambiguous_reason": catalog_ambig_reason,
                         "recovery_role": recovery_role,
                         "disambiguating_round": disambiguating_round}
                index.setdefault(key, []).append(entry)
                if size == 4:
                    twos = _twos_complement_32(word)
                    twos_key = _norm_imm(twos)
                    if twos and twos_key not in _GENERIC_IMMEDIATES:
                        index.setdefault(twos_key, []).append({**entry,
                                                                "form": f"{form_name}_2s",
                                                                "hex_word": twos})
    return index


def _algo_family(algo: str) -> str:
    """Collapse an algo string to a coarse FAMILY token so that legitimate
    constant-sharing within one cryptographic lineage is not mistaken for an
    ambiguous cross-cipher collision. RSA is checked first because RSA-PKCS
    OID names embed a hash name (e.g. 'RSA-PKCS1-v1.5/SHA-256')."""
    a = (algo or "").lower()
    if "rsa" in a or "pkcs" in a:
        return "rsa"
    if "pem" in a:
        return "pem"
    if "chacha" in a or "salsa" in a:
        return "chacha_salsa"
    if "md5" in a or "ripemd" in a:
        return "md_ripemd"
    if "sha" in a or "blake" in a or "argon" in a or "keccak" in a:
        return "sha_blake"
    if "25519" in a or "curve" in a:
        return "curve25519"
    if "aes" in a:
        return "aes"
    # Keep other families distinct when testing for collisions.
    return a


def scan_immediates(imm_consts: Iterable[str], needles: dict[str, list[dict]]
                    ) -> list[dict]:
    hits: list[dict] = []
    for imm in imm_consts or ():
        key = _norm_imm(imm)
        entries = needles.get(key, [])
        if not entries:
            continue
        # Related algorithms may share a constant without a cross-family collision.
        families = {_algo_family(e.get("algo")) for e in entries}
        cross_family_ambiguous = len(families) >= 2
        for entry in entries:
            # A catalog entry may still be ambiguous within one family.
            catalog_ambiguous = bool(entry.get("catalog_ambiguous"))
            ambiguous = cross_family_ambiguous or catalog_ambiguous
            hits.append({**entry, "ambiguous": ambiguous})
    return hits


def scan_proc(disasm_by_loop: dict, catalogs: Catalogs, *, needles=None) -> dict:
    """Run scan over every loop's disasm output.

    Args:
      disasm_by_loop: {loop_id: disasm_dict} as produced by disasm.disasm_loop.
      catalogs: loaded asset catalogs.

    Returns dict with:
      status: 'detected' | 'not_detected' | 'skipped'
      hits: flat list of {loop_id, ...needle entry}
      by_loop: {loop_id: [hits]}
      by_constant: {(algo,name): count}
    """
    out = {"status": "skipped", "hits": [], "by_loop": {}, "by_constant": {}}
    if needles is None:
        needles = build_needle_index(catalogs)
    if not needles:
        out["reason"] = "crypto_constants.json absent or empty"
        return out
    if not disasm_by_loop:
        out["reason"] = "no disassembled loops"
        return out

    by_loop: dict = {}
    by_const: dict = {}
    for lid, d in disasm_by_loop.items():
        imm = data_immediates(d or {})
        loop_hits = scan_immediates(imm, needles)
        if not loop_hits:
            continue

        # Count distinct words per constant in this loop.
        distinct_words: dict[tuple[str, str], set[str]] = {}
        for h in loop_hits:
            k = (h["algo"], h["constant_name"])
            distinct_words.setdefault(k, set()).add(h["hex_word"])

        filtered_loop_hits = [
            h for h in loop_hits
            # Markers of five to seven bytes have only one aligned word.
            if int(h.get("parent_size", 0) or 0) < 8
            or len(distinct_words[(h["algo"], h["constant_name"])]) >= _MIN_DISTINCT_WORDS_FOR_MULTIWORD
        ]
        if not filtered_loop_hits:
            continue

        by_loop[lid] = []
        for h in filtered_loop_hits:
            row = {"loop_id": lid, **h}
            out["hits"].append(row)
            by_loop[lid].append(row)
            # Keep ambiguous hits for review but exclude them from the tally.
            if not h.get("ambiguous"):
                key = (h["algo"], h["constant_name"])
                by_const[key] = by_const.get(key, 0) + 1

    out["by_loop"] = by_loop
    out["by_constant"] = {f"{a}::{n}": c for (a, n), c in by_const.items()}
    out["status"] = "detected" if out["hits"] else "not_detected"
    if out["status"] == "not_detected":
        out["reason"] = ("No crypto_constants.json entry matched any immediate "
                         "in any loop disassembly (BE/LE + 4-byte 2's complement).")
    return out
