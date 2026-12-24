"""Check loop labels against local API operations and byte constants."""
from __future__ import annotations

import re

from ..common import algorithm_names
from ..key_flow import crypto_summary


LABEL_TO_FAMILY: dict[str, list[str]] = {
    # Symmetric block ciphers
    "aes_round":             ["aes"],
    "aes_tt":                ["aes"],
    "aes_ni":                ["aes"],
    "aes_software_sbox":     ["aes"],
    "aes_mixcolumns":        ["aes"],
    "aes_ttable":            ["aes"],
    "aes_keyschedule":       ["aes"],
    "des_round":             ["des"],
    "des_feistel_round":     ["des"],
    "desx":                  ["desx"],
    "desx_round":            ["desx"],
    "tea_round":             ["tea"],
    "xtea_round":            ["xtea"],
    "xxtea_round":           ["xxtea"],
    "xxtea":                 ["xxtea"],
    "aria_round":            ["aria"],
    "blowfish_round":        ["blowfish"],
    "rc5_round":             ["rc5"],
    "rc6_round":             ["rc6"],
    "twofish_round":         ["twofish"],
    "serpent_round":         ["serpent"],
    "camellia_round":        ["camellia"],
    # Stream ciphers
    "chacha_round":          ["chacha"],
    "chacha_simd":           ["chacha"],
    "salsa20_simd":          ["salsa"],
    "chacha_quarter":        ["chacha"],
    "chacha20":              ["chacha"],
    "xchacha":               ["xchacha"],
    "xchacha20_quarter":     ["xchacha"],
    "xsalsa":                ["xsalsa"],
    "xsalsa20_quarter":      ["xsalsa"],
    "salsa_round":           ["salsa"],
    "salsa20_quarter":       ["salsa"],
    "rc4_round":             ["rc4", "arc4"],
    "xor_stream":            [],   # generic; corroborate by any sym_enc
    "xor_rotate":            [],
    "xor_chain_double":      [],
    "xor_pointer_walk_double": [],
    # Hashes
    "sha_round":             ["sha"],
    "sha1_round":            ["sha1"],
    "sha2_round":            ["sha2"],
    "sha224_round":          ["sha2"],
    "sha256_round":          ["sha2"],
    "sha384_round":          ["sha2"],
    "sha512_round":          ["sha2"],
    "sha3_round":            ["sha3"],
    "md5_round":             ["md5"],
    "blake_round":           ["blake"],
    "hmac_ipad_opad":        ["hmac", "sha", "md5"],
    # CRC32 has no associated cipher family.
    "crc32_table":           [],
    # Public-key / EC
    "bignum_loop":           ["rsa", "ecc", "curve25519", "ed25519",
                              "secp", "p256", "p384", "p521"],
    "bignum_modexp":         ["rsa", "ecc", "curve25519", "ed25519",
                              "secp", "p256", "p384", "p521"],
    "bignum_montgomery":     ["rsa", "ecc", "curve25519", "ed25519",
                              "secp", "p256", "p384", "p521"],
    "rsa_modexp":            ["rsa"],
    "ec_doubleadd":          ["ecc", "secp", "p256", "ed", "curve25519"],
}


# Generic labels accept local operation evidence without a specific family.
GENERIC_CRYPTO_LABELS = {"crypto.xor_stream", "crypto.xor_rotate",
                          "crypto.xor_chain_double",
                          "crypto.xor_pointer_walk_double",
                          "crypto.crc32_table",
                          "crypto.generic"}


KIND_TO_FAMILY_AFFINITY: dict[str, set[str]] = {
    "sym_enc":    {"aes", "des", "tea", "xtea", "xxtea", "blowfish",
                    "rc4", "arc4", "rc5", "rc6", "twofish", "serpent",
                    "camellia", "chacha", "salsa"},
    "keygen":     {"aes", "des", "tea", "xtea", "xxtea", "blowfish",
                    "rc4", "arc4", "rc5", "rc6", "twofish", "serpent",
                    "camellia", "chacha", "salsa"},
    "kdf":        {"aes", "des", "blowfish", "chacha", "salsa", "hmac",
                    "sha", "sha1", "sha2", "sha3", "md5"},
    "key_import": {"aes", "des", "tea", "xtea", "xxtea", "blowfish",
                    "rc4", "arc4", "rc5", "rc6", "twofish", "serpent",
                    "camellia", "chacha", "salsa", "rsa", "ecc",
                    "curve25519", "ed25519", "secp", "p256", "p384",
                    "p521"},
    "key_export": {"rsa", "ecc", "curve25519", "ed25519", "secp",
                    "p256", "p384", "p521"},
    "asym_enc":   {"rsa", "ecc", "curve25519", "ed25519", "secp",
                    "p256", "p384", "p521"},
    "hash":       {"sha", "sha1", "sha2", "sha3", "md5", "blake", "hmac"},
    "rand":       set(),   # RNG output alone does not pin a cipher family.
}


def _process_context(summary: dict, families: list[str]) -> list[str]:
    counts = summary.get("evidence_by_kind", summary.get("by_kind")) or {}
    return sorted(kind for kind, count in counts.items()
                  if count and KIND_TO_FAMILY_AFFINITY.get(kind)
                  and (not families or KIND_TO_FAMILY_AFFINITY[kind].intersection(families)))


def _expected_families(label: str) -> list[str]:
    """Returns the cipher-family tokens we expect to see in S2/S3 for a
    label. An empty list means "any crypto evidence counts" (the loop is
    crypto-flagged generically; the matcher can't narrow it further)."""
    if not label or not label.startswith("crypto."):
        return []
    suffix = label.split(".", 1)[1]  # drop leading "crypto."
    # Strip numeric variants before falling back to the exact suffix.
    base = suffix.rstrip("_0123456789")
    return LABEL_TO_FAMILY.get(base, LABEL_TO_FAMILY.get(suffix, []))


# S2 — crypto-API evidence per loop

_S2_ALIASES = {
    "DES/3DES": "des", "3DES": "des", "Salsa20": "salsa",
    "BLAKE2": "blake", "BLAKE2b": "blake", "BLAKE2s": "blake",
    "ECDH": "ecc", "ECDSA": "ecc", "X25519": "curve25519",
    "Curve25519/scalarmult": "curve25519", "Curve25519 (NaCl box)": "curve25519",
}
_S2_EXTRA = re.compile(
    r"(?:^|_)(twofish|serpent|xxtea|xtea|tea|rc5|rc6|arc4|ecc|p256|p384|p521|"
    r"secp\d+[kr]\d+|blake)(?=_|$)", re.I)
_SHA = re.compile(r"(?<![a-z0-9])sha[-_]?(224|256|384|512|[123])?(?![a-z0-9])", re.I)


def _sha_tokens(name):
    """Keep the SHA generation distinct even for spellings like SHA384."""
    tokens = set()
    for variant in _SHA.findall(name):
        tokens.add("sha")
        if variant:
            tokens.add("sha" + variant if len(variant) == 1 else "sha2")
    return tokens


def _s2_family_tokens(per_loop_slot: dict | None) -> set[str]:
    """A provider name or an incidental substring cannot name an operation."""
    apis = crypto_summary.evidence_apis(per_loop_slot or {})
    out = set()
    for alg in crypto_summary.algorithms_detected(apis):
        family, detail = algorithm_names.split(alg)
        if family.startswith(("SHA-", "SHA3-")):
            out.update(_sha_tokens(family))
        else:
            out.add(_S2_ALIASES.get(family, family.lower()))
        if detail.startswith("XChaCha"):
            out.add("xchacha")
        elif detail.startswith("XSalsa"):
            out.add("xsalsa")
        elif detail.startswith("DESX"):
            out.add("desx")
    for api, count in apis.items():
        if not count or count < 0:
            continue
        name = crypto_summary._basename(api).lower()
        out.update(_sha_tokens(name))
        for token in _S2_EXTRA.findall(name):
            out.add("secp" if token.startswith("secp") else token)
    return out


def _s2_supports_family(per_loop_slot: dict | None,
                         families: list[str]) -> tuple[bool, list[str]]:
    """For an empty `families` list (generic crypto.*) return True if any
    sym_enc/keygen/kdf event was tagged to this loop."""
    if not per_loop_slot:
        return False, []
    if not families:
        crypto_calls = int(per_loop_slot.get("evidence_crypto_calls",
                                            per_loop_slot.get("crypto_calls")) or 0)
        if per_loop_slot.get("by_api") and not crypto_summary.evidence_apis(per_loop_slot):
            return False, []
        return crypto_calls > 0, []
    tokens = _s2_family_tokens(per_loop_slot)
    hits = [f for f in families if f in tokens]
    return bool(hits), hits


# S3 — byte-constant gate per loop

def _constant_supports(algo, family):
    if family in ("tea", "xtea", "xxtea"):
        return family in re.findall(r"(?<![a-z0-9])(?:xxtea|xtea|tea)(?![a-z0-9])", algo)
    if family in ("chacha", "salsa") and re.search(r"h[-_]?" + family, algo):
        return False
    if family.startswith("sha"):
        # A signature OID cannot identify a hash round.
        return ("rsa" not in algo and "pkcs" not in algo and family in _sha_tokens(algo))
    return family in algo

def _s3_supports_family(loop_hits: list[dict] | None,
                         families: list[str]) -> tuple[bool, list[str]]:
    """A cipher_constants hit corroborates when its `algo` string contains
    one of the expected family tokens. For generic labels (`families=[]`)
    *any* hit corroborates.

    Ambiguous hits — a byte-word shared by >=2 algorithms (e.g. the
    golden-ratio 0x9E3779B9 used by TEA/RC5/RC6/SEED/Serpent) — are NOT a
    reliable fingerprint of any single cipher, so they are excluded and can
    never byte-gate a specific label on their own."""
    if not loop_hits:
        return False, []
    concrete = [h for h in loop_hits if not h.get("ambiguous")]
    if not concrete:
        return False, []
    if not families:
        return True, list({h.get("algo", "") for h in concrete})
    matched = set()
    for h in concrete:
        algo = (h.get("algo") or "").lower()
        for f in families:
            if _constant_supports(algo, f):
                matched.add(h.get("algo"))
                break
    return bool(matched), sorted(matched)


def _s3_other_family(loop_hits: list[dict] | None,
                      families: list[str]) -> list[str]:
    """Byte-constant hits whose algo DISAGREES with the pattern label.
    Returns the offending algo strings — used by the downgrade rule."""
    if not loop_hits or not families:
        return []
    # Treat shared constants within a lineage as compatible.
    from ..loop.cipher_constants import _algo_family
    fam_collapsed = {_algo_family(f) for f in families}
    other: set[str] = set()
    for h in loop_hits:
        # Ambiguous words cannot disprove a family.
        if h.get("ambiguous"):
            continue
        algo = (h.get("algo") or "").lower()
        if any(_constant_supports(algo, f) for f in families):
            continue
        if (_sha_tokens(algo) - {"sha"} and any(f in {"sha1", "sha2", "sha3"}
                                                for f in families)):
            other.add(h.get("algo"))
            continue
        if _algo_family(algo) in fam_collapsed:
            continue
        other.add(h.get("algo"))
    return sorted(other)


# Corroboration driver

def _conflicting_constants(label, families, constants, *, api_support=False):
    matched, hits = _s3_supports_family(constants, families)
    other = _s3_other_family(constants, families) if families else []
    conflict = bool(other) and not matched and not api_support and label not in GENERIC_CRYPTO_LABELS
    return conflict, matched, hits, other


def downgrade_info(item: dict) -> dict:
    """Return a rejected label's provenance without enabling cross-axis in loop-only."""
    corr = item.get("corroboration") or {}
    if corr.get("verdict") == "downgraded":
        return corr
    return item.get("constant_conflict") or {}


def rejects_family(item, family):
    """Reject the disputed family, without vetoing an independently supported one."""
    wanted = family.lower()
    for hit in (item, *item.get("verified_rules", ())):
        rejected = downgrade_info(hit)
        if not rejected:
            continue
        original = _expected_families(rejected.get("original_label"))
        if not original or wanted in original:
            return True
        if not any(_constant_supports(algo.lower(), wanted)
                   for algo in rejected.get("s3_other", ())):
            return True
    return False


def apply_loop_constants(loop_labels, constants_by_loop):
    """Keep the loop-local contradiction test when API evidence is withheld."""
    downgraded = []
    for lid, constants in constants_by_loop.items():
        item = loop_labels.get(lid)
        if item:
            for rule in item.get("verified_rules", ()):
                apply_loop_constants({lid: rule}, {lid: constants})
        if not item or not (item.get("label") or "").startswith("crypto."):
            continue
        label = item["label"]
        conflict, _, _, other = _conflicting_constants(label, _expected_families(label), constants)
        if conflict:
            downgraded.append(dict(loop_id=lid, from_label=label, s3_other=other))
            # A rejected loop and an unclassified loop can share the fallback label.
            item["constant_conflict"] = {"original_label": label, "s3_other": other}
            item.update(label="unknown.utility", category="fallback", confidence=0.0)
    return downgraded


def corroborate(loop_labels: dict[int, dict],
                 crypto_per_loop: dict[int, dict] | None,
                 cipher_const_by_loop: dict[int, list[dict]] | None,
                 crypto_global: dict | None = None) -> dict:
    """Mutates loop_labels in place. Each label entry gains:
        corroboration: {
            verdict:     'corroborated' | 'byte_gated' | 'pattern_only'
                       | 'downgraded' | 'not_applicable',
            s2_hits:     [family tokens matched in crypto-API stream],
            s3_hits:     [algo strings matched in byte-constant stream],
            s2_other:    [crypto-API families seen but unexpected],
            s3_other:    [byte-constant algos seen but unexpected],
            note:        free-text reason,
            original_label:      <pre-corroboration label, only on downgrade>,
            original_confidence: <pre-corroboration confidence, idem>
        }

    `crypto_global` is the whole-process `crypto_summary.summarize()` result
    (the same dict whose `per_loop` slot is split into `crypto_per_loop`).
    Compatible process-level kinds are diagnostic context. Only a local
    operation may corroborate the loop or override a conflicting constant.

    Returns aggregate counters for the report.
    """
    crypto_per_loop = crypto_per_loop or {}
    cipher_const_by_loop = cipher_const_by_loop or {}
    crypto_global = crypto_global or {}

    verdict_counts = {
        "corroborated":   0,
        "byte_gated":     0,
        "pattern_only":   0,
        "downgraded":     0,
        "not_applicable": 0,
    }
    downgrades: list[dict] = []
    unlabelled_evidence: list[dict] = []

    for lid, cls in loop_labels.items():
        label = cls.get("label") or ""
        s2 = crypto_per_loop.get(lid) or {}
        s3_list = cipher_const_by_loop.get(lid) or []
        # A conflict belongs to one rule, not to all computations in a loop.
        # Only display labels contribute to the historical per-loop counters.
        for rule in cls.get("verified_rules", ()):
            corroborate({lid: rule}, {lid: s2}, {lid: s3_list}, crypto_global)

        # Keep independent observations for unlabelled sites.
        if not label.startswith("crypto."):
            cls["corroboration"] = {"verdict": "not_applicable",
                                     "s2_hits": [], "s3_hits": [],
                                     "s2_other": [], "s3_other": [],
                                     "note": "non-crypto pattern label"}
            verdict_counts["not_applicable"] += 1
            if s2.get("crypto_calls") or s3_list:
                unlabelled_evidence.append({
                    "loop_id": lid, "pattern_label": label,
                    "crypto_calls": int(s2.get("crypto_calls") or 0),
                    "byte_const_hits": [h.get("algo") for h in s3_list],
                })
            continue

        families = _expected_families(label)
        s2_ok, s2_hits = _s2_supports_family(s2, families)
        s2_source = "loop" if s2_ok else None
        context = _process_context(crypto_global, families)
        hard_downgrade, s3_ok, s3_hits, s3_other = _conflicting_constants(
            label, families, s3_list, api_support=s2_ok)

        # Downgrade a conflicting label only when local evidence provides no support.
        if hard_downgrade:
            downgrades.append({
                "loop_id": lid, "from_label": label,
                "from_confidence": cls.get("confidence"),
                "reason": (f"byte-constant gate matched {s3_other!r} but "
                            f"label expected {families!r}; "
                            f"no local API supported the label."),
                "s3_other": s3_other,
            })
            cls["corroboration"] = {
                "verdict": "downgraded",
                "process_context": context,
                "s2_hits": [], "s3_hits": [], "s2_other": [],
                "s3_other": s3_other,
                "note": "byte-constant gate disagreed with pattern label",
                "original_label": label,
                "original_confidence": cls.get("confidence"),
            }
            cls["label"]      = "unknown.utility"
            cls["category"]   = "fallback"
            cls["confidence"] = 0.0
            verdict_counts["downgraded"] += 1
            continue

        if s2_ok:
            verdict = "corroborated"
        elif s3_ok:
            verdict = "byte_gated"
        else:
            verdict = "pattern_only"

        cls["corroboration"] = {
            "verdict":   verdict,
            "s2_hits":   s2_hits,
            "s3_hits":   s3_hits,
            "s2_other":  [],
            "s3_other":  s3_other,
            "s2_source": s2_source,
            "process_context": context,
            "note":      (f"S2={'+' if s2_ok else '-'}"
                          f"{('(' + s2_source + ')') if s2_source else ''} "
                          f"S3={'+' if s3_ok else '-'} "
                          f"families={families!r}"),
        }
        verdict_counts[verdict] += 1

    return {
        "verdict_counts":      verdict_counts,
        "downgrades":          downgrades,
        "unlabelled_evidence": unlabelled_evidence,
    }
