"""Evidence for cipher reporting, independent of RCs and raw rule matches.

Only report-local key identifiers and summary metadata leave this module.
A positive decision describes a process, not necessarily a particular file.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import re

from ..common import algorithm_names
from ..cross_axis import corroboration as cross_axis
from ..key_flow import crypto_summary
from ..key_flow.byte_signature_scanner import _CALG_SYMMETRIC, _CRYPTOAPI_RSA_ALGS
from ..key_flow.key_evidence import nonkey_observation as _nonkey_observation
from ..loop import family_shapes, loop_dependencies, loop_evidence, round_evidence
from ..loop.instructions import instruction_views
from ..loop.loop_evidence import AES, MIX, NI, SBOX, TABLE, _cycle, _number, _shape, sha2_round
from ..loop.quarter_round import committed_quarter
from ..loop.verifiers import native

VERSION = "algorithm-inventory-v33"
UNRESOLVED_USE = "tagged use, family unresolved"
_ARX = {"crypto.chacha_quarter", "crypto.salsa20_quarter"}


# Keep generic operations separate from named ciphers.
LABELS = {
    **native.LABELS,
    NI: "AES", SBOX: "AES", MIX: "AES", TABLE: "AES",
    "crypto.chacha_quarter": "ChaCha", "crypto.salsa20_quarter": "Salsa20",
    "crypto.tea_round": "TEA", "crypto.des_feistel_round": "DES",
    "crypto.sha1_round": "SHA-1", "crypto.sha2_round": "SHA-2", "crypto.md5_round": "MD5",
    "crypto.crc32_table": "CRC32", "crypto.hmac_ipad_opad": "HMAC",
    "crypto.xor_stream": "XOR stream", "crypto.xor_rotate": "XOR rotate",
    "crypto.xor_chain_double": "Double XOR",
    "crypto.xor_pointer_walk_double": "XOR pointer walk",
    "crypto.bignum_montgomery": "Montgomery", "crypto.bignum_modexp": "ModExp",
}
LEVEL = {"candidate": 0, "inferred": 1, "supported": 2}
RNG = {"system RNG", "RtlGenRandom (alias)", "RNG"}

# Use an explicit vocabulary to keep new operations out of family counts.
_KINDS = {
    "cipher": {
        "AES", "ARIA", "Blowfish", "Camellia", "ChaCha", "ChaCha/Salsa", "DES", "3DES",
        "DES/3DES", "Kuznyechik", "RC2", "RC4", "RC5", "RC6", "RSA",
        "Salsa20", "SEED", "Serpent", "Skipjack", "TEA", "Twofish",
        "XTEA", "XXTEA", "XSalsa20-Poly1305",
    },
    "hash": {
        "SHA-1", "SHA-2", "SHA-3", "SHA3-224", "SHA3-256", "SHA3-384",
        "SHA3-512", "MD2", "MD4", "MD5", "RIPEMD-160", "BLAKE2", "BLAKE2s",
        "BLAKE2b", "BLAKE3", "Keccak", "Keccak/SHA-3",
    },
    "signature": {"ECDSA", "Ed25519", "DSA", "RSA signature"},
    "key_management": {"RSA key management"},
    "agreement": {"ECDH", "X25519", "X25519/Curve25519", "Curve25519 (NaCl box)"},
    "arithmetic": {"Montgomery", "ModExp", "Curve25519", "Curve25519/scalarmult"},
    "kdf": {"HKDF", "PBKDF2", "scrypt", "Argon2", "OpenSSL EVP_BytesToKey", "OpenSSL EVP_KDF"},
    "rng": RNG | {"RtlGenRandom", "NIST DRBG"},
    "mac": {"HMAC", "Poly1305"},
    "mode": {"GCM", "CCM"},
}
_KIND_BY_NAME = {name: kind for kind, members in _KINDS.items() for name in members}


def _normalize(name):
    """Aggregation key only. Preserve the original designation on its own evidence."""
    name = str(name or "").strip()
    if name == "SHA2":
        return "SHA-2"
    if name == "Salsa":
        return "Salsa20"
    if not name or name in ("unknown", "Unknown", "N/A") or name in RNG:
        return ""
    return algorithm_names.split(name)[0]


def _designation(row, label, status, source, key=None, *, profile=None):
    """Confidence and key scope belong to this observation, never its siblings."""
    family, detail = algorithm_names.split(str(label or "").strip())
    if family != row["algorithm"]:
        return
    if not detail and family in {"DES", "3DES", "RC2", "RC4", "RC5", "RC6", "BLAKE2s", "BLAKE2b",
                                 "XXTEA", "XTEA", "HChaCha20", "HSalsa20"}:
        detail = family
    if not detail:
        return
    item = dict(name=detail, status=status, source=source)
    if profile:
        item["profile"] = profile
    if item not in row.setdefault("variants", []):
        row["variants"].append(item)
    if key is not None and detail not in key.setdefault("variant_names", []):
        key["variant_names"].append(detail)


def _kind(name):
    if name in ("HChaCha20", "HSalsa20"):
        return "kdf"
    return _KIND_BY_NAME.get(_normalize(name) or name, "operation")


def implementation_family(item):
    """Resolve only complete transformations issued by a code recognizer.

    A family name, a key schedule or an operation involving cipher instructions
    does not in itself attest to a complete cipher implementation. Require the
    typed result and a source site, independent of the display text.
    """
    if (item.get("kind") != "implementation" or item.get("scope") != "snapshot"
            or item.get("component") != "cipher_transform"
            or item.get("status") not in ("supported", "inferred")
            or not item.get("loop_ids")):
        return ""
    name = _normalize(item.get("family"))
    return name if _kind(name) == "cipher" else ""


def family_sets(inventory):
    """Count each identified family once. Preserve the provenance of code-only hits."""
    ciphers, hashes, implementations, pending = set(), set(), set(), set()
    operation_ciphers = set()
    for item in inventory["cryptographic_findings"]:
        kind, level = item["kind"], item["status"]
        if kind == "implementation":
            family = implementation_family(item)
            if family:
                implementations.add(family)
        elif kind in ("cipher", "hash"):
            if level in ("supported", "inferred"):
                (ciphers if kind == "cipher" else hashes).add(item["algorithm"])
                if kind == "cipher" and item.get("structural_only"):
                    implementations.add(item["algorithm"])
                elif kind == "cipher" and not item.get("material_only"):
                    operation_ciphers.add(item["algorithm"])
            elif level == "candidate":
                pending.add(item["algorithm"])
            else:
                raise ValueError("Unrecognized finding status")
    names = ciphers | implementations | hashes
    return dict(identified_algorithms=sorted(names),
                identified_ciphers=sorted(ciphers | implementations),
                identified_hashes=sorted(hashes),
                operation_ciphers=sorted(operation_ciphers),
                material_only_ciphers=sorted(ciphers - operation_ciphers - implementations),
                code_only_ciphers=sorted(implementations - operation_ciphers),
                tentative_algorithms=sorted(pending - names))


HASH_RULES = {"crypto.sha1_round": loop_evidence.sha1_round, "crypto.sha2_round": sha2_round}


def _hash_round(ops, rule=None):
    if rule is not None:
        if rule in HASH_RULES and HASH_RULES[rule](ops):
            return LABELS[rule]
        return ""
    if sha2_round(ops):
        return "SHA-2"
    if loop_evidence.sha1_round(ops):
        return "SHA-1"
    return ""


_OBSERVED_SOURCES = algorithm_names.OBSERVED_SOURCES
_NAMED_SIZES = {alg: lengths for alg, lengths in _CALG_SYMMETRIC.values()}


def _key_labels(record):
    if record.get("algorithm_source") not in (None, *_OBSERVED_SOURCES):
        return
    for field in algorithm_names.IDENTIFIER_FIELDS:
        raw = record.get(field)
        if not raw:
            continue
        entry = _CALG_SYMMETRIC.get(_number(raw))
        yield entry[0] if entry else re.sub(r"^CALG_", "", str(raw).strip(), flags=re.I)


def _conflicting_key_labels(labels, *, wrapped=False):
    """Compare aliases for one object, not its wrapping or digest metadata."""
    labels = tuple(labels)
    if algorithm_names.conflicting(labels):
        return True
    symmetric = incompatible = False
    for value in labels:
        name = _normalize(value)
        kind = _kind(name)
        number = _number(value)
        if name.upper() in {"RSA", "RSA_KEYX", "RSA_SIGN"} or number in _CRYPTOAPI_RSA_ALGS:
            # Session-key records may identify the RSA wrapper separately.
            if not wrapped:
                incompatible = True
        elif kind == "cipher":
            symmetric = True
        elif (kind in ("hash", "kdf", "signature", "agreement")
              or name.upper() in {"SHA", "SHA1", "SHA_1"}
              or number in (0x8001, 0x8002, 0x8003, 0x8004, 0x800C, 0x800D, 0x800E)):
            # CryptoAPI digest IDs are incompatible with a symmetric key ID.
            incompatible = True
    return symmetric and incompatible


def _key_family_names(record):
    """Keep variant-specific size constraints until the binding is checked."""
    names = set()
    for value in _key_labels(record):
        name = _normalize(value)
        if _kind(name) != "cipher" or name in {"DES/3DES", "ChaCha/Salsa", "RSA"}:
            continue
        detail = algorithm_names.split(value)[1] or value
        lengths = _NAMED_SIZES.get(detail, _NAMED_SIZES.get(name))
        if name in ("AES", "ARIA", "Camellia"):
            bits = re.match(r"^[A-Za-z]+-(128|192|256)(?:-|$)", detail)
            lengths = (int(bits[1]) // 8,) if bits else _NAMED_SIZES["AES"]
            if name == "AES" and detail.endswith("-XTS"):
                lengths = tuple(n * 2 for n in lengths if n in (16, 32))
        elif name in ("ChaCha", "Salsa20"):
            lengths = (32,) if detail.startswith("X") or detail.endswith(("-Poly1305", "-IETF")) else (16, 32)
        elif name == "3DES" and detail.startswith("3DES_112"):
            lengths = (16,)
        elif name == "DES" and detail.startswith("DESX"):
            lengths = (24,)
        elif name in ("TEA", "XTEA", "XXTEA"):
            lengths = (16,)
        elif name == "Twofish":
            lengths = (16, 24, 32)
        elif name == "Kuznyechik":
            lengths = (32,)
        names.add((name, lengths))
    return names


def length_candidates(size):
    """Non-exhaustive compatibility hints, never an identity test."""
    return {_normalize(alg) for alg, lengths in _CALG_SYMMETRIC.values() if size in lengths}


def _import_uses(bundle, headers, *, allow_unknown=False):
    """Follow an exact import origin through nested providers to a successful use.

    A provider can publish the only header snapshot before its caller returns.
    A fresh import tag must link each layer in order, with identical input
    span and thread. The final use must agree on both tag and live handle.
    """
    if not headers:
        return {}
    from ..key_flow.handle_lifetime import (
        KEY_USES,
        Lifetime,
        has_effect,
        scoped_sessions,
        unique_origin,
    )
    snapshots = defaultdict(list)
    for row in bundle.get("keybirth_snapshots") or ():
        if row.get("snapshot_file"):
            snapshots[row["snapshot_file"]].append(row)
    starts = defaultdict(list)
    for idx, hit in enumerate(headers):
        matches = snapshots.get(hit.get("snapshot_file"), ())
        if (len(matches) != 1 or not has_effect(matches[0]) or not has_effect(hit)
                or hit.get("offset") != 0
                or not str(hit.get("alg", "")).startswith("CALG_")):
            continue
        snap = matches[0]
        size = _number(hit.get("key_size"))
        if (snap.get("event_kind") == "deriv_key_import" and size > 0
                and snap.get("reported_len") == 12 + size):
            starts[_number(snap.get("tag"))].append((idx, snap))
    if not starts:
        return {}
    events = bundle.get("crypto_events") or ()
    origins, producers = Counter(), defaultdict(list)
    for index, (scope, session) in enumerate(scoped_sessions(events)):
        for ev in session:
            if ev.get("ev") == "deriv" and ev.get("kind") == "key_import":
                child = _number(ev.get("child"))
                origins[index, child] += 1
                if child in starts:
                    producers[child].append((scope, ev, index))
    resolved = defaultdict(list)
    for child, rows in starts.items():
        for idx, snap in rows:
            index = unique_origin(snap, producers.get(child, ()))
            if index is not None:
                resolved[index, child].append((idx, snap))
    uses = defaultdict(set)
    for index, (_, session) in enumerate(scoped_sessions(events)):
        active, live = {}, Lifetime()
        for ev in session:
            api, tid = ev.get("api"), ev.get("tid")
            tag = _number(ev.get("tag")) or _number(ev.get("parent"))
            child = _number(ev.get("child"))
            parent_live = tag not in live.retired
            live.update(ev, child, tag)
            if ev.get("ev") == "sink" and api in KEY_USES:
                success = ev.get("success")
                if ((success is True or (allow_unknown and success is None))
                        and tag in active and live.agrees(ev, tag, require_handle=True)
                        and tid == active[tag][1][0]):
                    uses[active[tag][0]].add(api)
            if not child:
                continue
            active.pop(child, None)
            if (ev.get("ev") != "deriv" or ev.get("kind") != "key_import"
                    or origins[index, child] != 1 or type(tid) is not int or tid < 0):
                continue
            region = (tid, ev.get("in_buf"), ev.get("in_len"))
            if not region[1] or region[1] in ("0", "0x0"):
                continue
            parent = active.get(tag)
            if len(resolved.get((index, child), ())) == 1:
                idx, snap = resolved[index, child][0]
                if (snap.get("api"), snap.get("buf"), snap.get("reported_len")) == (api, *region[1:]):
                    active[child] = (idx, region)
            elif child not in starts and parent and parent[1] == region and parent_live:
                active[child] = parent
    return uses


def _bindings(bundle):
    """Map producer events to *later* uses in this PID only, before reuse.

    Keep snapshot origins separate from sink observations. A length, address
    or process match by itself cannot assign a candidate to an operation.
    """
    snapshots = [s for s in bundle.get("keybirth_snapshots") or ()
                 if s.get("event_kind") == "deriv_keygen_input" and s.get("snapshot_file")]
    wanted = {_number(s.get("tag")) for s in snapshots} - {0}
    if not wanted:
        return {}
    from ..key_flow.handle_lifetime import KEY_USES, Lifetime, scoped_sessions, unique_origin
    producers = defaultdict(list)
    for scope, session in scoped_sessions(bundle.get("crypto_events")):
        active, live = {}, Lifetime()
        for event in session:
            api = event.get("api")
            child = _number(event.get("child"))
            tag = _number(event.get("tag")) or _number(event.get("parent"))
            live.update(event, child, tag)
            if (tag in active and event.get("ev") == "sink" and api in KEY_USES
                    and live.agrees(event, tag)):
                active[tag]["uses"].add(api)
                active[tag]["identifiers"].update(_key_family_names(event))
                active[tag]["designations"].update(_key_labels(event))
                if _conflicting_key_labels(_key_labels(event)):
                    active[tag]["conflict"] = True
            if child:
                active.pop(child, None)
            if child in wanted and event.get("kind") == "keygen" and event.get("ev") == "deriv":
                labels = frozenset(_key_labels(event))
                rec = {"api": api, "uses": set(), "length": _number(event.get("in_len")),
                       "identifiers": _key_family_names(event), "designations": set(labels),
                       "call": event.get("call_id"), "producer_tag": child,
                       "producer_labels": labels, "conflict": _conflicting_key_labels(labels)}
                producers[child].append((scope, event, rec))
                active[child] = rec
    by_origin = defaultdict(list)
    for s in snapshots:
        rec = unique_origin(s, producers.get(_number(s.get("tag")), ()))
        if rec is None:
            continue
        if rec["api"] == s.get("api") and rec["length"] == _number(s.get("reported_len")):
            by_origin[(s["snapshot_file"], s.get("seq"))].append(rec)
    return by_origin


def _used_producer(candidate, bindings):
    """Require the input snapshot, producer and later operation to agree."""
    if candidate.get("kind") != "keygen" or _nonkey_observation(candidate):
        return None
    origin = candidate.get("snapshot_provenance") or {}
    matches = bindings.get((origin.get("snapshot_file"), origin.get("snapshot_seq")), ())
    if len(matches) != 1:
        return None
    event = matches[0]
    if (not event["uses"] or candidate.get("api") != event["api"] or
            _number(candidate.get("len")) != event["length"] or
            (candidate.get("call_id") is not None and candidate["call_id"] != event["call"])):
        return None
    for record in (candidate, origin):
        if record.get("producer_tag") is not None and _number(record["producer_tag"]) != event["producer_tag"]:
            return None
    return event


def _key_decision(candidate, event, *, wrapped=False):
    """Resolve explicit identifiers before considering operation checks."""
    explicit = candidate.get("algorithm_source") in _OBSERVED_SOURCES
    identifiers = _key_family_names(candidate) if explicit else set()
    if event:
        identifiers.update(event["identifiers"])
    names = {family for family, _ in identifiers}
    # Compare aliases on the same producer. Separate uses may legitimately
    # select different modes without contradicting the key's identity.
    labels = set(_key_labels(candidate)) if explicit else set()
    if event:
        labels.update(event.get("producer_labels", ()))
    if (len(names) > 1 or _conflicting_key_labels(labels, wrapped=wrapped)
            or (event and event.get("conflict"))):
        return "", "conflicting identifiers on key binding"
    if not names:
        return "", UNRESOLVED_USE if event else "no unique producer and use"
    name, = names
    size = _number(candidate.get("len"))
    if size <= 0 or any(lengths is not None and size not in lengths for _, lengths in identifiers):
        return "", "identifier conflicts with key length"
    return name, "explicit identifier"


def verified_rule(code, ops, bitness, shape, hardware, *, block=False, basis=None):
    """Verify one rule on a reachable cycle or a single complete basic block."""
    name = LABELS.get(code, code[7:])
    location = " in repeated block" if block else " on cycle"
    if code in native.LABELS:
        if not basis and (reason := native.proofs(ops, bitness).get(code)):
            yield name, "inferred", reason + location
        return
    if round_evidence.verified_round(code, ops):
        if code == "crypto.des_feistel_round":
            yield name, "candidate", "Six-bit indexed mixing without verified Feistel feedback"
            return
        if code == family_shapes.TEA and not family_shapes.complete(code, ops):
            yield name, "candidate", "Partial TEA mix without two linked state updates"
            return
        if code in _ARX and not family_shapes.complete(code, ops, register_outputs=True):
            yield name, "candidate", "Quarter-round arithmetic without four retained outputs"
            return
        if basis:
            yield name, "inferred", "Connected round via " + basis + location
        elif code in _ARX:
            yield name, "supported", "Connected quarter-round arithmetic" + location
        else:
            yield name, "inferred", "Family-specific round dependencies" + location
    elif code in _ARX or code == "crypto.tea_round":
        if code == "crypto.tea_round" and bitness == 32:
            reason = round_evidence.infer_tea_structure(ops)
            if reason:
                yield name, "candidate", reason
        elif block and bitness == 32 and code == "crypto.chacha_quarter":
            proof = committed_quarter(ops)
            if proof:
                yield name, "inferred", proof["reason"]
    if code == NI and shape == "aes_instruction" and not hardware.get("cycle_is_hash"):
        for kind in loop_evidence.aes_directions(ops):
            yield "AES", "supported", "AES " + kind + " instruction" + location
    elif code == TABLE and shape == "word_table_round":
        yield "AES", "inferred", "Four word tables with byte-lane extraction and XOR mixing"
    elif code == TABLE and shape == "word_table_structure":
        yield "AES", "inferred", "Four cyclic table columns, output use unverified"


def verified_hash(ops, rule=None, *, basis=None, joined=False):
    name = _hash_round(ops, rule)
    if name:
        reason = ("SHA-2 rotations with Choice and Majority feeding additions"
                  if name == "SHA-2" else "SHA-1 constants and state rotations")
        yield name, "inferred", reason + (" via " + basis if basis else "")


def block_scope(site):
    if site.get("main", True):
        return "main-image"
    if not site.get("image_id"):
        return "unmapped"
    return f"image {site['image_id']}"


def inventory(bundle, labels, crypto, byte_sigs=None, clusters=None,
              constants=None, profile=None):
    """Generate a per-process inventory, with no best-label reduction."""
    records = {}
    provisional_sites = defaultdict(lambda: defaultdict(set))
    keys, unassigned = [], []
    signatures = byte_sigs or {}
    loops = bundle.get("loops") or {}

    def record(name):
        if name not in records:
            records[name] = dict(algorithm=name, kind=_kind(name), status="candidate",
                                 evidence=[], loop_ids=set(), key_refs=[],
                                 evidence_sites=defaultdict(set))
        return records[name]

    def add(name, status, why, lid=None, *, material_only=False, structural_only=False):
        row = record(name)
        if LEVEL[status] > LEVEL[row["status"]]:
            row["status"] = status
        if status in ("inferred", "supported"):
            row["material_only"] = row.get("material_only", True) and material_only
            if not material_only:
                row["structural_only"] = row.get("structural_only", True) and structural_only
        if status == "candidate":
            sites = provisional_sites[name][why]
            if lid is not None:
                sites.add(int(lid))
            return row
        if why not in row["evidence"]:
            row["evidence"].append(why)
        if lid is not None:
            row["loop_ids"].add(int(lid))
            row["evidence_sites"][why].add(int(lid))
        return row

    def record_candidate(item, lid=None):
        name = item["family"]
        row = record(name)
        sites = provisional_sites[name][item["evidence"]]
        if lid is not None:
            sites.add(int(lid))
        row.setdefault("family_candidates", []).append(dict(item, loop_id=lid))

    def variant(site, lid=None):
        family, level = site["family"], site["status"]
        why = site["evidence"]
        if lid is not None:
            why += f" Location: {site['image_role']}."
        row = add(family, level, why, lid, structural_only=True)
        item = dict(site, loop_ids=[] if lid is None else [lid])
        if item not in row.setdefault("variant_evidence", []):
            row["variant_evidence"].append(item)
        if level == "candidate":
            return
        if item.get("kind") == "kdf":
            row["kind"] = "kdf"
        designation = dict(name=site["name"], status=level, source=site["scope"])
        if designation not in row.setdefault("variants", []):
            row["variants"].append(designation)

    for lid, label in labels.items():
        # Wider snapshots can show unrelated routines without proving execution or key use.
        loop = loops.get(lid) or {}
        observed = loop_evidence.observed(loop) and loop_evidence.valid_snapshot(loop)
        current = observed and not cross_axis.downgrade_info(label)
        info = label.get("aes_ni") or {}
        # Treat diagnostics without a current instruction window as hints.
        diagnostic = "inferred" if current else "candidate"
        if info.get("runtime_hash"):
            add("AES-based runtime hash", diagnostic,
                "Hash mixing with AES rounds in the snapshot, no cipher use implied", lid)
        if info.get("key_expansion"):
            row = add("AES key expansion code", diagnostic,
                      "Local expansion progression (snapshot only, execution unverified)", lid)
            row.update(kind="implementation", family="AES", scope="snapshot")
        for block in (info.get("blocks", ()) if current else ()):
            form = "internal loop" if block["form"] == "inner_loop" else "unrolled rounds"
            why = ("AES " + block["direction"] + " code, " + form +
                   " with whitening, final round and output store")
            row = add("AES block implementation", "inferred",
                      why + " (snapshot only, execution unverified)", lid)
            row.update(kind="implementation", family="AES", scope="snapshot",
                       component="cipher_transform")
        if observed:
            for item in label.get("family_candidates", ()):
                record_candidate(item, lid)
            for site in label.get("variant_sites", ()):
                if not cross_axis.rejects_family(label, site["family"]):
                    variant(dict(site, image_role=label.get("image_role", "unknown")), lid)
        checked = set()
        for match in (label, *label.get("verified_rules", ())):
            code = match.get("label") or ""
            if code in checked or not code.startswith("crypto.") or cross_axis.downgrade_info(match):
                continue
            checked.add(code)
            name = LABELS.get(code, code[7:])
            add(name, "candidate", "Loop rule " + code[7:], lid)
            if not observed:
                continue
            ops, basis = instruction_views.selected(loop, match)
            if not ops:
                continue
            shape = _shape(ops) if code in AES else None
            for family, level, reason in verified_rule(code, ops, loop["_disasm"].get("bitness"),
                                                      shape, info, basis=basis):
                add(family, level, reason, lid,
                    structural_only=code in native.LABELS or shape == "word_table_structure")
            for family, level, reason in verified_hash(ops, code, basis=basis):
                add(family, level, reason, lid)

    # Both source loops must still support the dependency.
    for edge in (clusters or {}).get("dependencies", ()):
        family = edge.get("family")
        ids = edge.get("loop_ids") or ()
        if (edge.get("supported") is False or family not in loop_dependencies.REASONS
                or len(ids) != 2 or ids[0] == ids[1]
                or any(i not in labels or not loop_evidence.observed(loops.get(i) or {})
                       or not _cycle(loops[i])
                       or cross_axis.rejects_family(labels[i], family)
                       for i in ids)):
            continue
        left, right = (loops[i] for i in ids)
        if (left.get("thread_id") is None or left["thread_id"] != right.get("thread_id")
                or not left.get("image_path")
                or left["image_path"].casefold() != (right.get("image_path") or "").casefold()):
            continue
        helper_status = edge.get("helper_status")
        reason = edge.get("reason") or loop_dependencies.REASONS[family]
        weak = family == loop_dependencies.CHACHA and helper_status != "standard"
        for lid in ids:
            row = add(family, "candidate" if weak else "inferred", reason, lid)
        if helper_status == "variant":
            record_candidate(dict(family=family, status="candidate", variant="possible",
                                  evidence=reason, rotation_amounts=edge["rotation_amounts"],
                                  loop_ids=list(ids)))
        if helper_status:
            row.setdefault("helper_evidence", []).append(dict(
                loop_ids=list(ids), status=helper_status, rotation_amounts=edge["rotation_amounts"]))

    operations = crypto_summary.evidence_apis(crypto)
    observed_names = defaultdict(list)
    for label, symbol, transform in crypto_summary.name_evidence(crypto):
        observed_names[label].append((symbol, transform))
    names = set(observed_names)
    completed = crypto_summary.verified_digest_names(crypto)
    for digest in sorted(completed):
        row = add(_normalize(digest), "supported", "CNG provider and completed hash: " + digest)
        _designation(row, digest, "supported", "completed digest")
    listed = (profile or {}).get("algorithms_detected_via_apis") or ()
    for alg in sorted(names.union(listed)):
        if alg in completed and alg not in names:
            continue
        family = _normalize(alg)
        if family and alg in names:
            for symbol, transform in observed_names[alg]:
                role = "API name"
                if _kind(family) == "hash" and "hmac" in symbol.lower():
                    role = "HMAC component"
                elif family in ("HChaCha20", "HSalsa20"):
                    role = "Subkey derivation only"
                elif _kind(family) == "cipher" and not transform:
                    role = "API name, transform unverified"
                profile_name = ("IETF" if family == "ChaCha" and
                                re.search(r"(?i)(?:^|_)ietf(?:_|$)", symbol) else None)
                source = role + " " + symbol
                row = add(family, "inferred", source + " (" + alg + ")",
                          material_only=_kind(family) == "cipher" and not transform)
                _designation(row, alg, "inferred", source, profile=profile_name)
        elif family:
            # Old profiles may still list a selector or a failed call.
            row = add(family, "candidate", "API name without operation evidence: " + alg)
            _designation(row, alg, "candidate", "unconfirmed API name")
    if ("CryptHashData" in operations or
            operations.get("BCryptFinishHash", 0) > crypto.get("verified_digest_calls", 0)):
        add("Hash operation", "supported", "Hash API observed, digest family not specified")
    for h in (constants or {}).get("hits") or ():
        family = _normalize(h.get("algo"))
        if family and not h.get("ambiguous"):
            row = add(family, "candidate", "Constant: " + str(h.get("constant_name")), h.get("loop_id"))
            _designation(row, h.get("algo"), "candidate", "constant")

    counters = Counter()

    def register(bucket, index, size, origin, prefix="K"):
        counters[prefix] += 1
        ref = f"{prefix}{counters[prefix]:02d}"
        item = dict(ref=ref, inventory=bucket, index=index, length=size,
                    source=origin, relation="unassigned")
        keys.append(item)
        return item

    def attach(item, row, relation):
        row["key_refs"].append(item["ref"])
        item.update(algorithm=row["algorithm"], relation=relation)

    # Count structures separately from candidate keys.
    for index, hit in enumerate(signatures.get("aeskeyfind_hits") or ()):
        row = add("AES", "supported", "AES schedule in this process", material_only=True)
        entry = register("aeskeyfind_hits", index, _number(hit.get("key_bits")) // 8,
                         "AES schedule", "S")
        attach(entry, row, "schedule only, use not established")
        _designation(row, f"AES-{entry['length'] * 8}", "supported", "key schedule", entry)
    for bucket in ("bcrypt_rsa_blob_hits", "cryptoapi_rsa_blob_hits"):
        for index, hit in enumerate(signatures.get(bucket) or ()):
            valid = hit.get("validated") is True
            source = ("RSA private structure" if hit.get("is_private") else "RSA public structure") if valid else "unverified RSA structure"
            row = add("RSA", "supported" if valid else "candidate", source + ", use unknown",
                      material_only=True)
            entry = register(bucket, index, _number(hit.get("bit_length")) // 8, source, "B")
            attach(entry, row, "RSA structure, use not established")
    for index, hit in enumerate(signatures.get("chacha_state_hits") or ()):
        row = add("ChaCha/Salsa", "candidate", "Shared initial state, family unresolved")
        attach(register("chacha_state_hits", index, _number(hit.get("key_size")), "state", "S"),
               row, "shared state, use not established")

    # An import header identifies only the imported object.
    headers = signatures.get("plaintext_key_blob_hits") or ()
    import_uses = _import_uses(bundle, headers)
    for index, hit in enumerate(headers):
        alg = hit.get("alg") or ""
        if not alg.startswith("CALG_"):
            continue
        name = _normalize(alg[5:])
        if not name:
            continue
        size = _number(hit.get("key_size"))
        row = add(name, "supported", "Import header " + alg, material_only=index not in import_uses)
        entry = register("plaintext_key_blob_hits", index, size, "import header", "B")
        attach(entry, row, "explicit import identifier")
        _designation(row, alg[5:], "supported", "import header", entry)
        if index in import_uses:
            entry["tagged_uses"] = sorted(import_uses[index])
            entry["relation"] = "import header with tagged handle use"

    bindings = _bindings(bundle)
    for bucket in ("sym_keys", "wrapped_session_keys"):
        for index, candidate in enumerate(crypto.get(bucket) or ()):
            size = _number(candidate.get("len"))
            api = candidate.get("api") or "unattributed"
            entry = register(bucket, index, size, api)
            event = _used_producer(candidate, bindings)
            if event:
                entry["tagged_uses"] = sorted(event["uses"])
            if _nonkey_observation(candidate):
                entry["reason"] = "digest, derivation or random output without a cipher binding"
            else:
                name, reason = _key_decision(candidate, event, wrapped=bucket == "wrapped_session_keys")
                if name:
                    row = add(name, "supported", "Explicit identifier on key binding from " + api,
                              material_only=not event)
                    attach(entry, row, reason)
                    labels_on_key = set(event.get("designations", ())) if event else set()
                    if candidate.get("algorithm_source") in _OBSERVED_SOURCES:
                        labels_on_key.update(_key_labels(candidate))
                    for label in sorted(labels_on_key):
                        _designation(row, label, "supported", "key identifier", entry)
                    continue
                entry["reason"] = reason
                if event:
                    check = (bundle.get("_operation_checks") or {}).get(event["producer_tag"])
                    if (bucket == "sym_keys" and reason == UNRESOLVED_USE
                            and check and "BCryptEncrypt" in event["uses"]):
                        entry.pop("reason")
                        entry["operation_check"] = check
                        row = add(check["family"], "supported",
                                  "BCryptEncrypt input/output match (" + check["pattern"] + ")")
                        attach(entry, row, "verified operation")
                        if check["family"] == "AES":
                            suffix = "-CBC" if check["pattern"] == "CBC" else ""
                            _designation(row, f"AES-{size * 8}{suffix}", "supported",
                                         "input/output match", entry)
                        elif check["family"] == "3DES" and check["pattern"] == "CBC":
                            _designation(row, "3DES-CBC", "supported", "input/output match", entry)
                        continue
                    options = candidate.get("algorithm_candidates") or sorted(length_candidates(size))
                    entry.update(relation="tagged use", family_candidates=options,
                                 family_status="candidate" if options else "unresolved")
            unassigned.append(entry["ref"])

    # Block counts cannot associate a site with a key or file.
    repeated = bundle.get("repeated_blocks")
    if repeated and repeated["status"] == "ok":
        for site in repeated.get("variant_sites", ()):
            variant(site)
        for item in repeated.get("family_candidates", ()):
            record_candidate(item)
        for site in repeated.get("rule_sites", ()):
            if site["status"] not in ("supported", "inferred"):
                continue
            row = add(site["family"], site["status"],
                      f"Repeated {block_scope(site)} block ({site['rule']}): {site['evidence']}",
                      structural_only=bool(site.get("fallthrough_rvas") or site.get("structural_only")))
            row.setdefault("repeated_block_sites", []).append(site)
            if site.get("table_contents") == "unobserved":
                row["table_contents"] = "unobserved"
                row["table_basis"] = "linked caller and round structure" if site.get("direct_call") else "round structure"
        def core_id(site):
            return (site["family"], site.get("image_id"), site.get("first_lookup_rva"),
                    site.get("last_xor_rva"))

        embedded = {core_id(s) for s in repeated.get("variant_sites", ())
                    if s.get("status") in ("inferred", "supported")
                    and "first_lookup_rva" in s and "last_xor_rva" in s}
        for site in repeated["sites"]:
            family = site["family"]
            location = "PC" if site.get("image_id") == 0 else "RVA"
            why = (f"{family} core in repeated {block_scope(site)} blocks. "
                   f"{site.get('evidence', site['form'])} ({location} {site['first_lookup_rva']:#x}, "
                   f"at least {site['entries']} entries per body block, table contents unobserved)")
            row = add(family, site.get("status", "inferred"), why,
                      structural_only=core_id(site) in embedded or bool(site.get("structural_only")))
            row.update(table_contents=site.get("table_contents", "unobserved"),
                       table_basis=site.get("table_basis", "round structure"))
            row.setdefault("repeated_block_sites", []).append(site)

    rows = []
    for name in sorted(records):
        row = records[name]
        if name in {"ChaCha", "Salsa20"} and not any(
                v["status"] != "candidate" for v in row.get("variants", ())):
            row["parameter_note"] = "Round count unverified."
        hints_by_site = row.get("family_candidates") or []
        if hints_by_site:
            descriptions = []
            for hint in hints_by_site:
                if hint.get("variant") == "possible":
                    detail = hint["evidence"]
                    for field in ("rotation_amounts", "shift_amounts"):
                        if hint.get(field):
                            detail += " (" + ", ".join(map(str, hint[field])) + ")"
                    if hint.get("sum_step") is not None:
                        detail += f", sum step {hint['sum_step']:#x}"
                    if detail not in descriptions:
                        descriptions.append(detail)
            if descriptions:
                row["variant_hints"] = descriptions
        # Keep weaker sites separate from the finding's supporting evidence.
        hints = provisional_sites.get(name, {})
        if row["status"] == "candidate":
            for why, lids in hints.items():
                if why not in row["evidence"]:
                    row["evidence"].append(why)
                row["loop_ids"].update(lids)
                row["evidence_sites"][why].update(lids)
        elif hints:
            # A raw loop label is already represented by its verified match.
            candidates = {}
            for why, lids in hints.items():
                if why.startswith("Loop rule "):
                    lids = lids - row["loop_ids"]
                    if not lids:
                        continue
                candidates[why] = sorted(lids)
            if candidates:
                row["candidate_sites"] = candidates
        row["loop_ids"] = sorted(row["loop_ids"])
        row["evidence_sites"] = {k: sorted(v) for k, v in row["evidence_sites"].items()}
        rows.append(row)
    # Keep snapshot diagnostics independent of family identification.
    issues = {str(lid): loop["snapshot_issue"] for lid, loop in loops.items()
              if loop.get("snapshot_issue")}
    modes = Counter(str(loop["_disasm"]["bitness"]) for loop in loops.values()
                    if (loop.get("_disasm") or {}).get("bitness"))
    return dict(**({"repeated_blocks": repeated} if repeated is not None else {}),
                snapshot_issues=issues, decode_modes=dict(modes),
                cryptographic_findings=rows, unassigned_key_refs=unassigned,
                key_references=keys, findings_version=VERSION)


def from_result(result):
    return inventory(result["bundle"], result["loop_labels"], result["crypto_summary"],
                     result.get("byte_sigs"), result.get("clusters"),
                     result.get("cipher_constants"), result.get("stage_profile"))


def from_saved(ar):
    """Old compact reports lack instruction paths. Preserve their raw hints."""
    loops = ar.get("loops") or {}
    result = inventory({"loops": loops}, loops, ar.get("crypto_global") or {},
                       ar.get("byte_signatures"), ar.get("loop_clusters"),
                       ar.get("cipher_constants"), ar.get("behavior_profile"))
    result["findings_version"] = ar.get("findings_version")
    return result
