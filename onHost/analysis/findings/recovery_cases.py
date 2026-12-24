"""Recovery-Case (RC) taxonomy mapped onto the new PinTool feed.

Each case is a **conjunction** of evidence primitives — all must return
True or the case does not fire.  Confidence values come from the source
literature, not from internal scoring.

Three primitive classes:

  * **OK**         — implementable with no extra PinTool work.
  * **DEGRADED**   — implementable with a weakened proxy; fires less
                     often than the legacy primitive would have.
  * **UNAVAILABLE**— requires a field the new PinTool does not emit
                     (e.g. raw key bytes).  Always returns False with a
                     descriptive note.  Any case that depends on at
                     least one UNAVAILABLE primitive cannot fire today.
"""
from __future__ import annotations

import os
import re
from collections import Counter
from typing import Callable

from ..cross_axis import corroboration as cross_axis
from ..key_flow.byte_signature_scanner import exported_private_blobs
from ..key_flow.chain import NONCRYPTO_RNG
from ..key_flow.crypto_summary import (
    _basename,
    _operation_name,
    evidence_apis,
    rng_activity,
    summarize,
)
from ..key_flow.handle_lifetime import SYMMETRIC_USES, has_effect
from ..key_flow.key_evidence import HOOKED_RNG, candidate_value, captured_values
from .stage_profile import _SYM_DECRYPT, _SYM_ENCRYPT


CSP_APIS = ("CryptGenKey", "CryptAcquireContextW", "CryptAcquireContextA")


def event_counts(ctx):
    """Count qualifying calls under the same names in predicates and report details."""
    result = Counter()
    for counters in (evidence_apis(ctx.get("crypto_summary") or {}) or {},
                     (ctx.get("io_summary") or {}).get("by_api") or {}):
        for api, n in counters.items():
            if n > 0:
                result[_basename(api)] += n
    return result


def has_event(api: str) -> Callable:
    def check(ctx: dict) -> tuple[bool, str, str]:
        n = event_counts(ctx)[api]
        return (bool(n), f"{api} calls: {n}", "OK")
    return check


def has_any_event(apis) -> Callable:
    names = set(apis)
    def check(ctx: dict) -> tuple[bool, str, str]:
        seen = event_counts(ctx).keys() & names
        return (bool(seen), f"hit: {sorted(seen) or 'none'}", "OK")
    return check


_LEGACY_SYMMETRIC = SYMMETRIC_USES | _SYM_ENCRYPT | _SYM_DECRYPT
_SETUP = re.compile(r"(?:init(?:ialize)?|set_?(?:encrypt_|decrypt_)?key|key_?setup|key_?schedule)(?:_|$)", re.I)


def _symmetric_operation(row: dict) -> str | None:
    """A typed sink takes precedence over the historical API-name list."""
    if row.get("ev") not in (None, "sink") or row.get("unpaired_phase") or not has_effect(row):
        return None
    name = _basename(row.get("api") or "")
    kind = row.get("kind")
    if kind and kind != "sym_enc":
        return None
    if not kind and name not in _LEGACY_SYMMETRIC:
        return None
    if not _operation_name(name) or _SETUP.search(name):
        return None
    # A detached stream generator produces keystream without transforming data.
    if name.startswith("crypto_stream_") and "_xor" not in name:
        return None
    return name


def has_symmetric_operation() -> Callable:
    def check(ctx: dict) -> tuple[bool, str, str]:
        events = (ctx.get("bundle") or {}).get("crypto_events")
        if events is None:
            # Old summaries have no per-call kinds. Respect filtered counts.
            apis = evidence_apis(ctx.get("crypto_summary") or {})
            events = ({"api": name} for name, count in apis.items() if count > 0)
        for row in events:
            name = _symmetric_operation(row)
            if name:
                return True, f"symmetric operation: {name}", "OK"
        return False, "no effective symmetric operation observed", "OK"
    return check


# Artifact presence and equivalent trace layouts.
def file_present(rel_path: str) -> Callable:
    """Equivalence mapping (paper §III-C verbatim: "key_residue_map.json present"
    means "key residue evidence exists for this trace"):
      - key_residue_map.json
          present if any `key_residue_snapshots_<N>.jsonl` chunk exists OR
          any crypto_<N>.bin snapshot file exists OR any byte-signature
          scanner returned a hit (paper §III).
      - decryption_essentials.json
          present if any `crypto_events_<N>.jsonl` chunk carries an event
          with kind ∈ {keygen, key_import, key_export, kdf}.
    """
    # Some collectors store chunks in nested directories.
    def _has_chunked(td: str, base: str) -> bool:
        try:
            for _r, _, files in os.walk(td):
                for name in files:
                    if name.startswith(base + "_") and name.endswith(".jsonl"):
                        return True
        except OSError:
            return False
        return False

    def _has_crypto_bin(td: str) -> bool:
        try:
            for _r, _, files in os.walk(td):
                for name in files:
                    if name.startswith("crypto_") and name.endswith(".bin"):
                        return True
        except OSError:
            return False
        return False

    def _has_byte_sig_hit(ctx: dict) -> tuple[bool, str]:
        bs = ctx.get("byte_sigs") or {}
        for k in ("aeskeyfind_count", "wanakiwi_prime_count",
                   "bcrypt_rsa_blob_count", "cryptoapi_rsa_blob_count",
                   "avaddon_session_count"):
            n = int(bs.get(k) or 0)
            if n > 0:
                return (True, f"{k}={n}")
        return (False, "")

    def _has_essentials_kind(ctx: dict) -> tuple[bool, str]:
        evs = (ctx.get("bundle") or {}).get("crypto_events") or []
        wanted = {"keygen", "key_import", "key_export", "kdf"}
        kinds_seen: set[str] = set()
        for ev in evs:
            k = ev.get("kind")
            if k in wanted and has_effect(ev):
                kinds_seen.add(k)
        if kinds_seen:
            return (True, "kinds=" + ",".join(sorted(kinds_seen)))
        return (False, "")

    def check(ctx: dict) -> tuple[bool, str, str]:
        td = ctx["trace_dir"]
        p = os.path.join(td, rel_path)
        if os.path.isfile(p):
            return (True, f"{rel_path}: present", "OK")
        if rel_path == "key_residue_map.json":
            if _has_chunked(td, "key_residue_snapshots"):
                return (True,
                        f"{rel_path}: present via chunked "
                        f"key_residue_snapshots_N.jsonl", "OK")
            if _has_crypto_bin(td):
                return (True,
                        f"{rel_path}: present via crypto_N.bin snapshot files",
                        "OK")
            ok, why = _has_byte_sig_hit(ctx)
            if ok:
                return (True,
                        f"{rel_path}: present via byte-signature hit ({why})",
                        "OK")
        elif rel_path == "decryption_essentials.json":
            if _has_chunked(td, "crypto_events"):
                ok, why = _has_essentials_kind(ctx)
                if ok:
                    return (True,
                            f"{rel_path}: present via crypto_events_N.jsonl ({why})",
                            "OK")
        return (False, f"{rel_path}: absent", "OK")
    return check


def sym_keys_unique_at_least(n: int) -> Callable:
    def check(ctx: dict) -> tuple[bool, str, str]:
        cs = ctx.get("crypto_summary") or {}
        cnt = len(captured_values(cs))
        return (cnt >= n, f"{cnt} unique sym keys; threshold {n}", "OK")
    return check


def captured_symmetric_keys_at_least(n: int) -> Callable:
    """RC-07 needs key bytes. Only admit import headers with a matching use."""
    def check(ctx: dict) -> tuple[bool, str, str]:
        keys = captured_values(ctx.get("crypto_summary") or {}, wrapped=True)
        headers = (ctx.get("byte_sigs") or {}).get("plaintext_key_blob_hits") or ()
        if headers:
            from .algorithm_findings import _import_uses
            for index in _import_uses(ctx.get("bundle") or {}, headers):
                value = candidate_value("plaintext_key_blob_hits", headers[index])
                if value is not None:
                    keys.add(value)
        count = len(keys)
        return (count >= n, f"{count} distinct captured key candidates with bytes, threshold {n}", "OK")
    return check


def sym_key_with_specific_algorithm(algorithm: str) -> Callable:
    """Algorithm tag is best-effort: inferred from the API the key came
    out of (e.g. AES_set_encrypt_key -> AES)."""
    def check(ctx: dict) -> tuple[bool, str, str]:
        cs = ctx.get("crypto_summary") or {}
        algo = algorithm.lower()
        for k in cs.get("sym_keys") or []:
            api = _basename(k.get("api") or "").lower()
            if algo in api:
                return (True, f"key from {k.get('api')} ({k.get('len')}B)",
                        "DEGRADED")
        return (False, f"no key tied to algorithm={algorithm}", "DEGRADED")
    return check


def residue_class_at_least(level: str,
                            allowed_byte_sigs: list | None = None) -> Callable:
    """Require case-specific evidence even if literal matches raised the overall tier."""
    from ..key_flow.residue_scanner import signature_counts

    order = {"NONE": 0, "LOW": 1, "MID": 2, "HIGH": 3}
    threshold = order[level.upper()]
    allow = tuple(allowed_byte_sigs or ())

    def check(ctx: dict) -> tuple[bool, str, str]:
        cls = ((ctx.get("residue") or {}).get("residue_class") or "NONE").upper()
        counts = signature_counts(ctx.get("byte_sigs") or {})
        qualifying = [name for name in allow if counts.get(name, 0)]
        ok = order.get(cls, 0) >= threshold and (not allow or bool(qualifying))
        return (ok, f"residue={cls}, threshold={level}, matching signatures={qualifying}", "OK")
    return check


def private_blob_exported() -> Callable:
    def check(ctx: dict) -> tuple[bool, str, str]:
        sigs = ctx.get("byte_sigs") or {}
        hits = sum(1 for _ in exported_private_blobs(sigs))
        return (hits > 0, f"private blobs bound to an export output={hits}", "OK")
    return check


def hardcoded_key_ratio_at_least(ratio: float) -> Callable:
    """Use distinct symmetric sink tags from the same graph as the ancestry test."""
    def check(ctx: dict) -> tuple[bool, str, str]:
        stats = (ctx.get("chain") or {}).get("stats") or {}
        total = int(stats.get("symmetric_sink_count") or 0)
        missing = int(stats.get("symmetric_sinks_without_rng_ancestor") or 0)
        if not 0 <= missing <= total or not total:
            return False, "no usable symmetric sink tags", "OK"
        return (missing / total >= ratio,
                f"{missing}/{total} symmetric sink tags without an RNG ancestor, threshold={ratio:.2f}", "OK")
    return check


def observed_rng_output() -> Callable:
    """An observed output warrants review even without a tag path to key generation."""
    def check(ctx: dict) -> tuple[bool, str, str]:
        summary = ctx.get("crypto_summary") or {}
        if "rng_activity" not in summary:
            events = (ctx.get("bundle") or {}).get("crypto_events")
            if events:
                summary = summarize(events)
        rng = rng_activity(summary)
        if not rng["output_calls"]:
            if rng.get("legacy_counts") and rng["attempts"]:
                return False, "only historical RNG call counts available", "UNAVAILABLE"
            return False, f'{rng["attempts"]} RNG attempt(s), no output observed', "OK"
        graph = ctx.get("chain") or {}
        stats = graph.get("stats") or {}
        paths = stats.get("rng_to_keygen_total", len(graph.get("rng_to_keygen_paths") or ()))
        link = f"{paths} source/generation or derivation pair(s)" if paths else "no key-generation link observed"
        apis = ", ".join(sorted(rng["output_by_api"]))
        return True, (f'{rng["output_calls"]} RNG output(s) via {apis}, '
                      f'{rng["direct_bytes"]} known direct bytes, {link}. '
                      'Recovery lead only. Predictability and file recovery unverified.'), "DEGRADED"
    return check


def cryptgenkey_exportable_flag_set() -> Callable:
    def check(ctx: dict) -> tuple[bool, str, str]:
        events = (ctx.get("bundle") or {}).get("crypto_events") or []
        hits = 0
        for ev in events:
            api = _basename(ev.get("api") or "").lower()
            if api not in ("cryptgenkey", "cryptderivekey"):
                continue
            # CRYPT_EXPORTABLE is bit zero of dwFlags.
            for argk in ("a3", "a4", "a5", "flags", "dwFlags"):
                v = ev.get(argk)
                if v is None:
                    continue
                try:
                    vi = int(str(v), 16) if isinstance(v, str) else int(v)
                    if vi & 0x00000001:
                        hits += 1
                        break
                except (ValueError, TypeError):
                    continue
        return (hits > 0,
                f"CryptGenKey calls with CRYPT_EXPORTABLE bit set: {hits}",
                "DEGRADED")
    return check


# Static-key indicators.


def no_runtime_keygen(max_rng_calls: int = 0) -> Callable:
    """Use effective operation kinds. API counts also cover older untyped calls."""
    def check(ctx: dict) -> tuple[bool, str, str]:
        summary = ctx.get("crypto_summary") or {}
        kinds = summary.get("evidence_by_kind", summary.get("by_kind")) or {}
        apis = evidence_apis(summary)
        rng = sum(n for api, n in apis.items() if _basename(api) in HOOKED_RNG or api.casefold() in NONCRYPTO_RNG)
        derivations = sum(n for api, n in apis.items() if _basename(api) in ("BCryptGenerateSymmetricKey",
                          "BCryptGenerateKeyPair", "BCryptFinalizeKeyPair", "BCryptDeriveKey",
                          "CryptGenKey", "CryptDeriveKey", "AES_set_encrypt_key", "AES_set_decrypt_key"))
        rng = max(rng, sum(kinds.get(k, 0) for k in ("rand", "rng")))
        derivations = max(derivations, sum(kinds.get(k, 0) for k in ("keygen", "kdf", "key_import")))
        return (rng <= max_rng_calls and not derivations,
                f"observed RNG calls={rng}, generation, derivation or import calls={derivations}", "OK")
    return check


def embedded_root_count_at_least(n: int = 1) -> Callable:
    """Chain-graph proxy for "key bytes present in process without an
    observable RNG ancestor". Drives RC-04 when sym_keys_unique is 0
    (PinTool did not dump buffer hex) -- the embedded_root count is the
    next-best published evidence (Bajpai 2020 Strategy C)."""
    def check(ctx: dict) -> tuple[bool, str, str]:
        chain = ctx.get("chain") or {}
        stats = chain.get("stats") or {}
        cnt = int(stats.get("embedded_root_count") or 0)
        return (cnt >= n,
                f"chain embedded_root_count={cnt}; threshold={n}",
                "OK")
    return check


def hardcoded_key_recoverable(min_sym: int = 1, min_embedded: int = 1) -> Callable:
    """A captured candidate or a root with no observed runtime producer."""
    _sym  = sym_keys_unique_at_least(min_sym)
    _emb  = embedded_root_count_at_least(min_embedded)
    _nokg = no_runtime_keygen(0)

    def check(ctx: dict) -> tuple[bool, str, str]:
        ok_sym, obs_sym, sup_sym = _sym(ctx)
        if ok_sym:
            return (True, f"direct captured key: {obs_sym}", sup_sym)
        ok_emb, obs_emb, _ = _emb(ctx)
        ok_kg,  obs_kg,  _ = _nokg(ctx)
        if ok_emb and ok_kg:
            return (True,
                    f"untraced root: {obs_emb}; "
                    f"{obs_kg}",
                    "OK")
        return (False,
                f"no captured sym key and no static-key fallback "
                f"({obs_sym}; {obs_emb}; {obs_kg})",
                sup_sym)
    return check


def decisive_cipher_artifact() -> Callable:
    """RC-06 trigger: a DECISIVE cryptographic artifact was captured in the
    trace -- a concrete, identifying *value*, not a vague pattern or API call.

    Fires when at least one of:
      A. a cipher magic constant hit in a loop immediate whose catalog
         `recovery_role` marks it recoverable -- sym_cipher (aes_sbox,
         chacha20, tea_delta, ...), asym_privkey (RSA/ECC private-key blob
         magics), or family_marker (wanacry, lockbit3, babuk, ...). Roles that
         carry no recoverable file key -- hash, mac, kdf, asym_padding,
         asym_pubkey, asym_curve_const, format, algo_id -- are excluded by
         RULE (the catalog field), not by any keyword heuristic. An
         `ambiguous` constant (e.g. tea_delta, shared by TEA/XTEA/Serpent/RC5)
         still qualifies but is tagged "~" / needs-disambiguation: it pins a
         cipher *family*, and the exact member is resolvable by further
         recovery-case analysis (round pattern, key length, neighbours).
      B. a heap-snapshot byte signature hit (aeskeyfind / bcrypt_rsa_blob /
         cryptoapi_rsa_blob / avaddon_session / wanakiwi_prime) -- an actual key
         residue value.

    A `pattern_only` loop label (a cipher-shaped round structure with NO
    backing constant or residue, e.g. inline-AES S-box without an immediate)
    does NOT qualify -- only a captured *value* counts.
    """
    # RC-06 includes a constant iff its catalog recovery_role is recoverable.
    RECOVERABLE_ROLES = {"sym_cipher", "asym_privkey", "family_marker"}
    # Include structured symmetric key and initial-state observations.
    BYTE_SIGS = ("aeskeyfind", "bcrypt_rsa_blob", "cryptoapi_rsa_blob",
                 "avaddon_session", "wanakiwi_prime", "plaintext_key_blob",
                 "chacha_state")

    def check(ctx: dict) -> tuple[bool, str, str]:
        artifacts: list[str] = []
        loop_labels = ctx.get("loop_labels") or {}
        # A shared constant needs the corresponding round pattern in this loop.
        cc = ctx.get("cipher_constants") or {}
        for h in cc.get("hits") or []:
            if h.get("recovery_role") not in RECOVERABLE_ROLES:
                continue
            ambiguous = h.get("ambiguous") or h.get("catalog_ambiguous")
            if ambiguous:
                # Check the original pattern without reversing a classification downgrade.
                target = h.get("disambiguating_round")
                if not target:
                    continue
                lid = h.get("loop_id")
                lab = (loop_labels.get(lid)
                       or loop_labels.get(str(lid)) or {})
                orig = cross_axis.downgrade_info(lab).get("original_label") or lab.get("label") or ""
                if orig != target:
                    continue
            tag = "~" if ambiguous else ""
            artifacts.append(
                f"const{tag}:{h.get('constant_name')}/{h.get('algo')}"
                f"@loop{h.get('loop_id')}")
        from ..key_flow.residue_scanner import signature_counts
        counts = signature_counts(ctx.get("byte_sigs") or {})
        for sig in BYTE_SIGS:
            n = counts.get(sig, 0)
            if n:
                artifacts.append(f"bytesig:{sig}({n})")
        uniq = list(dict.fromkeys(artifacts))
        amb = any(a.startswith("const~") for a in uniq)
        note = " (incl. ambiguous; needs disambiguation)" if amb else ""
        return (bool(uniq),
                f"decisive artifacts={len(uniq)}{note}: {uniq[:4] or 'none'}",
                "OK")
    return check


# Factories for case predicates and auxiliary checks.
PRIMITIVE_FACTORY: dict[str, Callable] = {
    "has_event":                        has_event,
    "has_any_event":                    has_any_event,
    "has_symmetric_operation":          has_symmetric_operation,
    "sym_keys_unique_at_least":         sym_keys_unique_at_least,
    "captured_symmetric_keys_at_least": captured_symmetric_keys_at_least,
    "sym_key_with_specific_algorithm":  sym_key_with_specific_algorithm,
    "residue_class_at_least":           residue_class_at_least,
    "private_blob_exported":            private_blob_exported,
    "hardcoded_key_ratio_at_least":     hardcoded_key_ratio_at_least,
    "hardcoded_key_recoverable":        hardcoded_key_recoverable,
    "observed_rng_output":              observed_rng_output,
    "file_present":                     file_present,
    "decisive_cipher_artifact":         decisive_cipher_artifact,
    "cryptgenkey_exportable_flag_set":  cryptgenkey_exportable_flag_set,
}


# Only evidence_required controls evaluation. Other fields describe the case.
CASES = [
    {
        "case_id": "RC-01",
        "name":    "rsa_private_blob_exported_full",
        "strategy": "asym_priv_universal",
        "confidence_when_met": 0.98,
        "real_samples": ["AKO/MedusaLocker (export-to-disk variant)"],
        "description":
            "A complete, consistent private RSA blob was observed at the output "
            "of an export call. File attribution requires separate validation.",
        "evidence_required": [
            {"primitive": "private_blob_exported", "kwargs": {}},
            {"primitive": "residue_class_at_least",
              "kwargs": {"level": "HIGH",
                          "allowed_byte_sigs": ["bcrypt_rsa_blob",
                                                  "cryptoapi_rsa_blob"]}},
        ],
    },
    {
        "case_id": "RC-02", "name": "per_run_rsa_keypair_in_heap",
        "strategy": "memory_residue_scan", "confidence_when_met": 0.85,
        "real_samples": ["early CryptoLocker (server-keygen variants)",
                          "TorrentLocker"],
        "description":
            "A validated private RSA structure or factor was observed. "
            "The origin and use of this material remain unverified.",
        "evidence_required": [
            # RC-02 accepts residue from imported or generated keys.
            {"primitive": "residue_class_at_least",
              "kwargs": {"level": "HIGH",
                          "allowed_byte_sigs": ["bcrypt_rsa_blob",
                                                  "cryptoapi_rsa_blob",
                                                  "wanakiwi_prime"]}},
            {"primitive": "file_present",
              "kwargs": {"rel_path": "key_residue_map.json"}},
        ],
    },
    {
        "case_id": "RC-03", "name": "memory_residue_prime_scan_cryptoapi",
        "strategy": "memory_residue_scan", "confidence_when_met": 0.55,
        # WannaKey and wanakiwi use divisibility by a captured modulus.
        # Trace metadata does not establish the host OS.
        "real_samples": ["WannaCry (XP/Win7, via wanakiwi/wannakey)"],
        "description":
            "wanakiwi/wannakey technique: CryptoAPI heap retains 128-byte RSA "
            "primes p, q after CryptReleaseContext on pre-Win10 systems. "
            "Found by sliding 128-byte window at 4-byte stride; accepted "
            "via N % candidate == 0 divisibility against on-disk public "
            "modulus.",
        "evidence_required": [
            # A CSP context also covers imported keys.
            {"primitive": "has_any_event",
              "kwargs": {"apis": list(CSP_APIS)}},
            # Only a modulus-divisor hit may promote residue here.
            {"primitive": "residue_class_at_least",
              "kwargs": {"level": "MID",
                          "allowed_byte_sigs": ["wanakiwi_prime"]}},
            {"primitive": "file_present",
              "kwargs": {"rel_path": "key_residue_map.json"}},
        ],
    },
    {
        "case_id": "RC-04", "name": "untraced_symmetric_key_root",
        "strategy": "untraced_root_replay", "confidence_when_met": 0.95,
        # Bajpai and Enbody (2020), Strategy C.
        "real_samples": ["JigSaw (.NET, 16-byte AES hardcoded in string table)",
                          "DirCrypt",
                          "Locky static fallback path",
                          "AIDS Trojan (1989)"],
        "description":
            "A symmetric-encryption sink whose observed key-flow path has no "
            "RNG ancestor (at least 80% of distinct symmetric sink tags). "
            "The root may be build-fixed (embedded in .rdata/.data) OR a "
            "derivation below the capture boundary; RC-04 flags the untraced "
            "root as a lead, and the key origin requires analyst verification "
            "(replay the captured/root key, then confirm whether it is "
            "build-fixed).",
        "evidence_required": [
            # Require a high untraced-sink ratio for either source of key evidence.
            {"primitive": "hardcoded_key_ratio_at_least",
              "kwargs": {"ratio": 0.8}},
            {"primitive": "hardcoded_key_recoverable",
              "kwargs": {"min_sym": 1, "min_embedded": 1}},
            {"primitive": "has_symmetric_operation", "kwargs": {}},
        ],
    },
    {
        "case_id": "RC-05", "name": "observed_rng_output",
        "strategy": "review_rng_provenance", "confidence_when_met": None,
        "lead_only": True, "real_samples": [],
        "description": "Review observed random output and any link to key generation. "
                       "Predictability, key use and file recovery require independent verification.",
        "evidence_required": [{"primitive": "observed_rng_output", "kwargs": {}}],
    },
    {
        "case_id": "RC-06", "name": "decisive_cipher_artifact_captured",
        "requires_key_flow": False,
        "strategy": "concrete_artifact_to_cipher_id", "confidence_when_met": 0.65,
        "real_samples": ["HDLocker (TEA-16 delta constant captured in a loop "
                         "immediate; binary-embedded keyspace bruteforce, own "
                         "paper §IV-B)"],
        "description":
            "A decisive cryptographic artifact -- a non-ambiguous cipher magic "
            "constant, a heap key-residue byte signature, or an ambiguous "
            "constant that an in-loop round pattern corroborates -- was "
            "captured in the trace. Unlike a vague AES/XOR library-API presence "
            "(which carries no recoverable value), or a pattern-only round "
            "structure with no backing constant, this concrete artifact pins "
            "the cipher/family and opens a partial-recovery path even when the "
            "full key is not dumped.",
        "evidence_required": [
            # A round pattern alone cannot satisfy RC-06.
            {"primitive": "decisive_cipher_artifact", "kwargs": {}},
        ],
    },
    {
        "case_id": "RC-07", "name": "captured_symmetric_session_keys",
        "strategy": "sym_brute_correlation", "confidence_when_met": 0.95,
        # PayBreak (Kolodenker et al., AsiaCCS 2017) motivates this case.
        "real_samples": ["12 of 20 active families in PayBreak Table 1: "
                          "Almalocker, Cerber, Chimera, CryptoFortress, "
                          "CryptoLocker, CryptoWall, CrypWall, GPcode, "
                          "Locky, SamSam, Thor Locky, Tox"],
        "description":
            "Captured symmetric key candidate bytes co-occur with a cipher operation "
            "and key-related metadata. File attribution and recovery require separate validation.",
        "evidence_required": [
            {"primitive": "captured_symmetric_keys_at_least", "kwargs": {"n": 1}},
            {"primitive": "has_symmetric_operation", "kwargs": {}},
            {"primitive": "file_present",
              "kwargs": {"rel_path": "decryption_essentials.json"}},
        ],
    },
]


def _resolve(spec: dict) -> Callable:
    name = spec.get("primitive")
    factory = PRIMITIVE_FACTORY.get(name)
    if factory is None:
        raise KeyError(f"unknown primitive: {name}")
    return factory(**(spec.get("kwargs") or {}))


def evaluate(ctx: dict, *, key_flow_enabled: bool = True) -> dict:
    """Run every RC case against the prepared ctx.  Returns:

        {
          "passed":  [ {case_id, strategy, confidence, ...}, ... ],
          "failed":  [ {case_id, blocking_evidence: [...]}, ... ],
          "feasible_strategies": [strategy, ...],
          "support_status": "OK" | "DEGRADED" | "BLOCKED",
        }

    support_status =
        OK        if every case's blocking primitives are answerable
                  (every required primitive resolves to OK or DEGRADED)
        DEGRADED  if any DEGRADED primitive was on a passing case's path
        BLOCKED   if at least one UNAVAILABLE primitive is in play
                  (typically: residue / buffer-bytes cases)
    """
    passed: list = []
    failed: list = []
    disabled = []
    saw_unavailable = False
    saw_degraded = False

    for case in CASES:
        # A masked stream is unavailable by design. Skip its predicates,
        # including filesystem probes, instead of scoring a negative.
        if not key_flow_enabled and case.get("requires_key_flow", True):
            disabled.append(case["case_id"])
            continue
        ev_results = []
        all_ok = True
        case_degraded = False
        for spec in case["evidence_required"]:
            check = _resolve(spec)
            ok, observed, support = check(ctx)
            if support == "UNAVAILABLE":
                saw_unavailable = True
            elif support == "DEGRADED":
                case_degraded = True
            ev_results.append({
                "primitive": spec["primitive"],
                "kwargs":    spec.get("kwargs") or {},
                "observed":  observed,
                "support":   support,
                "ok":        ok,
            })
            if not ok:
                all_ok = False
        record = {
            "case_id":            case["case_id"],
            "name":               case["name"],
            "strategy":           case["strategy"],
            "confidence_when_met": case["confidence_when_met"],
            "lead_only":           case.get("lead_only", False),
            "description":        case["description"],
            "real_samples":       case["real_samples"],
            "evidence":           ev_results,
        }
        if all_ok:
            passed.append(record)
            # Only passing cases contribute degraded support.
            if case_degraded:
                saw_degraded = True
        else:
            blocking = [e for e in ev_results if not e["ok"]]
            record["blocking_evidence"] = blocking
            failed.append(record)

    support_status = "OK"
    if saw_unavailable:
        support_status = "BLOCKED"
    elif saw_degraded:
        support_status = "DEGRADED"

    return {
        "passed":               passed,
        "failed":               failed,
        "feasible_strategies":  sorted({c["strategy"] for c in passed if not c["lead_only"]}),
        "passed_count":         len(passed),
        "total_cases":          len(CASES) - len(disabled),
        **({"disabled_cases": disabled} if disabled else {}),
        "support_status":       support_status,
    }
