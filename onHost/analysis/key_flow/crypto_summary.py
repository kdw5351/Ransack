"""Aggregate crypto_events.jsonl per loop, per kind, and per API.

Each event row is shaped:
    {"event":"crypto_api_call","api":"BCryptEncrypt","dll":"bcrypt.dll",
     "kind":"sym_enc","loop_id":12,"loop_iteration":N,
     "loop_is_captured":true|false,"loop_capture_state":"captured|pending",
     "args":["0x...","0x...","0x...","0x..."]}

`kind` is one of:
    rand | keygen | kdf | sym_enc | asym_enc | hash | key_import |
    key_export | memcpy | normal_op

`memcpy` and `normal_op` are NOT crypto sinks — they're tracked because
ransomware uses RtlCopyMemory/memcpy as a side-channel hint for key
material movement. We isolate them so consumers can ignore or surface
them at their discretion.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
import re

from ..common import algorithm_names
from .handle_lifetime import (
    DESTROY,
    MODE_CONTEXTS,
    PRODUCERS,
    RNG_SETUP,
    api_basename as _basename,
    compatible_origin,
    handle,
    has_effect,
    no_random_output,
    scoped_rows,
    sessions,
    size_query,
)
from .key_evidence import HOOKED_RNG, SERIALIZED_IMPORTS


CRYPTO_KINDS = {
    "rand", "keygen", "kdf", "sym_enc", "asym_enc", "hash",
    "key_import", "key_export",
}
MEMOP_KINDS  = {"memcpy"}

# CNG private blob tags from bcrypt.h. ECC tags with even suffixes are private.
ASYM_PRIV_MAGICS = {"RSA2", "RSA3",
                     "ECK2", "ECK4", "ECK6",   # ECDH P256/P384/P521 PRIVATE
                     "ECS2", "ECS4", "ECS6"}   # ECDSA P256/P384/P521 PRIVATE
ASYM_PUB_MAGICS = {"RSA1",
                    "ECK1", "ECK3", "ECK5",     # ECDH P256/P384/P521 PUBLIC
                    "ECS1", "ECS3", "ECS5"}     # ECDSA P256/P384/P521 PUBLIC


def _bucket(kind: str) -> str:
    if kind in CRYPTO_KINDS: return "crypto"
    if kind in MEMOP_KINDS:  return "memop"
    if kind == "normal_op": return "normal_op"
    return "other"


# Each standard covers a different set of key lengths.
def _spec_for_len(n: int) -> str:
    if n == 8:
        return "FIPS 46-3 (single DES, deprecated)"
    if n == 16:
        return "FIPS-197 (AES-128)"
    if n == 24:
        return "FIPS-197 (AES-192) / SP 800-67 (3DES)"
    if n == 32:
        return "FIPS-197 (AES-256) / RFC-7539 (ChaCha20)"
    if n == 64:
        return "HMAC block size / large-key (no specific NIST spec)"
    return "(unknown)"


def _hex_head(hex_str: str, n: int = 4) -> str:
    """ASCII-decode the first n bytes of a hex string (ransom blob magics
    are 4 ASCII bytes — RSA2 / ECK1 / ...). Non-printable chars are
    masked with '?' so the report does not break."""
    if not hex_str:
        return ""
    # Ignore incomplete hex payloads from partial captures.
    import string
    head = hex_str[: 2 * n]
    if len(head) < 2 * n or any(c not in string.hexdigits for c in head):
        return ""
    try:
        raw = bytes.fromhex(head)
    except ValueError:
        return ""
    return "".join(chr(b) if 32 <= b < 127 else "?" for b in raw)


def inspect_blob_format(hex_str: str) -> dict:
    """Classify an exported asymmetric blob as private/public/unknown using
    the 4-byte magic head. Returns {format, magic, is_private}."""
    magic = _hex_head(hex_str, 4)
    if magic in ASYM_PRIV_MAGICS:
        return {"format": magic, "magic": magic, "is_private": True}
    if magic in ASYM_PUB_MAGICS:
        return {"format": magic, "magic": magic, "is_private": False}
    # MS CryptoAPI legacy PRIVATEKEYBLOB: BLOBHEADER (0x07 0x02 0x00 0x00)
    # + RSAPUBKEY {magic="RSA2"} at offset 8.
    if hex_str.startswith("07020000") and len(hex_str) >= 2 * 12 \
            and _hex_head(hex_str[2 * 8:], 4) == "RSA2":
        return {"format": "MS_CRYPTOAPI_PRIVATEKEYBLOB",
                "magic":  "RSA2",
                "is_private": True}
    return {"format": magic or "(unknown)",
            "magic":  magic,
            "is_private": False}


_LIFECYCLE_APIS = frozenset({"CPSetKeyParam", "CPGetKeyParam", "CPDestroyKey"})
_SIGNATURE = re.compile(
    r"(?:^|_)(?:sign|verify)(?:_|$)|^EVP_Digest(?:Sign|Verify)"
    r"|^RSA_(?:private_encrypt|public_decrypt)$", re.I)
DIGEST_NAMES = {
    "MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
    "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3-224": "SHA3-224",
    "SHA3-256": "SHA3-256",
    "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512",
}


def verified_digest_names(summary):
    return {name for name, count in (summary.get("verified_digests") or {}).items()
            if name in DIGEST_NAMES.values() and type(count) is int and count > 0}


def _completed_digests(events):
    """Resolve a named provider through the live hash handle to a successful finish."""
    completed = Counter()
    for session in sessions(events):
        providers, hashes = {}, {}
        for row in session:
            api = _basename(row.get("api") or "")
            if api not in PRODUCERS and api not in DESTROY and api != "BCryptFinishHash":
                continue
            key = handle(row.get("handle"))
            if not key:
                continue
            success = row.get("success") is True
            if api == "BCryptFinishHash":
                if success and key in hashes:
                    completed[hashes[key]] += 1
                continue
            # A returned handle can reuse a value formerly owned by another object.
            providers.pop(key, None)
            hashes.pop(key, None)
            if api == "BCryptOpenAlgorithmProvider":
                name = DIGEST_NAMES.get(row.get("digest_algorithm"))
                if success and name:
                    providers[key] = name
            elif api in ("BCryptCreateHash", "BCryptDuplicateHash"):
                source = providers if api == "BCryptCreateHash" else hashes
                name = source.get(handle(row.get("parent_handle")))
                if success and name:
                    hashes[key] = name
    return completed


def _rng_activity(calls):
    """Count direct output lengths separately from delegated RNG calls."""
    attempts, observed = Counter(), Counter()
    failed, invalid = Counter(), Counter()
    confirmed = direct = byte_count = missing = 0
    for row in calls:
        kind = row.get("kind")
        api = _basename(row.get("api") or "?")
        if api in RNG_SETUP or not (kind in ("rand", "rng") or (not kind and api in HOOKED_RNG)):
            continue
        attempts[api] += 1
        if row.get("success") is False:
            failed[api] += 1
            continue
        if row.get("length_valid") is False:
            invalid[api] += 1
            continue
        event = row.get("ev")
        if event not in ("src", "deriv") or row.get("unpaired_phase"):
            continue
        if not has_effect(row if kind else dict(row, kind="rand")):
            continue
        length = row.get("len" if event == "src" else "out_len")
        if isinstance(length, str) and length.isascii() and length.isdecimal() and len(length) <= 20:
            length = int(length)
        tag = row.get("tag" if event == "src" else "child")
        if length is None:
            if not handle(tag):
                continue
        elif type(length) is not int or length <= 0:
            continue
        observed[api] += 1
        confirmed += int(row.get("success") is True)
        if event == "src":
            direct += 1
            missing += int(length is None)
            byte_count += length or 0
    count = sum(observed.values())
    unavailable = attempts - observed - failed - invalid
    return dict(attempts=sum(attempts.values()), by_api=dict(attempts),
                failed_calls=sum(failed.values()), failed_by_api=dict(failed),
                invalid_length_calls=sum(invalid.values()), invalid_length_by_api=dict(invalid),
                unobserved_calls=sum(unavailable.values()), unobserved_by_api=dict(unavailable),
                output_calls=count, output_by_api=dict(observed), confirmed=confirmed,
                status_unknown=count - confirmed, direct_calls=direct, delegated_calls=count - direct,
                direct_bytes=byte_count, missing_lengths=missing)


def rng_activity(summary):
    """Older call counts do not establish that an RNG produced output."""
    if isinstance(summary.get("rng_activity"), dict):
        return summary["rng_activity"]
    fallback = _rng_activity(())
    attempts = Counter()
    for name, count in (summary.get("by_api") or {}).items():
        api = _basename(name)
        if api in HOOKED_RNG and count:
            attempts[api] += count
    fallback.update(by_api=dict(attempts), attempts=sum(attempts.values()), legacy_counts=True)
    return fallback


def _method_lookup(api: str) -> bool:
    # Method descriptors and PKEY type constants carry no operation result.
    name = _basename(api)
    return name.startswith("EVP_") and (
        name[4:].islower() or name.startswith(("EVP_CIPHER_fetch", "EVP_MD_fetch"))
        or bool(re.fullmatch(r"EVP_PKEY_[A-Z][A-Z_0-9]*", name)))


_KEY_SETUP = re.compile(
    r"(?:^|_|::)(?:set_?(?:(?:encrypt|decrypt)_)?key(?:_unchecked|_checked|_enc|_dec)?"
    r"|set_key_length|start_operation|keygen)$", re.I)


def is_transform_name(api):
    """Exclude setup operations even in older summaries tagged as ciphers."""
    name = _basename(api)
    return _operation_name(name) and not (_KEY_SETUP.search(name) or algorithm_names.subkey_symbol(name))


_ADMIN = re.compile(
    r"(?:^|_)(?:options|new|free|up_ref|size|bits|security_bits|reset|"
    r"(?:key|nonce|state|message|input|output|nsec|npub|a|const|header|salt|seed)bytes(?:_max)?|primitive|"
    r"get[012]?|set[01]|set_(?!key|encrypt_key|decrypt_key)\w+|meth|destroy|copy|"
    r"init|stop_operation|ctx_ctrl|blinding|padding|hash_id|openssl)(?:_|$)", re.I)


def _operation_name(api: str) -> bool:
    name = _basename(api)
    return bool(name and name != "?" and name not in _LIFECYCLE_APIS
                and name not in RNG_SETUP and name not in MODE_CONTEXTS
                and not _method_lookup(name) and not _ADMIN.search(name)
                and not name.startswith(("BCryptDestroy", "CryptDestroy", "CPDestroy")))


def evidence_apis(summary: dict) -> dict[str, int]:
    """Operation counts. A deliberately empty filtered map is authoritative."""
    if "evidence_by_api" in summary:
        return summary["evidence_by_api"]
    # Older summaries have no call-level status for non-cipher operations.
    failed = summary.get("cipher_failed_by_api") or {}
    return {api: n - failed.get(api, 0)
            for api, n in (summary.get("by_api") or {}).items()
            if n > failed.get(api, 0) and _operation_name(api)}


def canonical_event(row: dict) -> dict:
    """Keep the source spelling while matching decorated and qualified API names."""
    raw = row.get("api")
    if not isinstance(raw, str) or not raw:
        return row
    name = _basename(raw)
    if name == raw or not name:
        return row
    result = dict(row, api=name, original_api=raw)
    if "!" in raw and not result.get("dll"):
        result["dll"] = raw.rpartition("!")[0]
    return result


_NON_TRANSFORM = {"lookup": "normal_op", "setup": "normal_op",
                  "signature": "signature", "subkey": "kdf"}


def _normalized(event: dict) -> dict:
    event = canonical_event(event)
    api = event.get("api") or ""
    if event.get("ev") in ("start", "img", "api_status"):
        return event
    if event.get("ev") in _NON_TRANSFORM:
        kind = _NON_TRANSFORM[event["ev"]]
        return event if event.get("kind") == kind else dict(event, kind=kind)

    def reclassify(ev, kind):
        # Preserve the raw call identity for sink/output pairing.
        return dict(event, ev=ev, kind=kind, lookup_event=event.get("ev"), lookup_kind=event.get("kind"))

    if (event.get("kind") not in ("keygen", "kdf", "key_export", "key_import")
            and _SIGNATURE.search(api)):
        # Older catalogues emitted signature calls as asymmetric cipher sinks.
        return reclassify("signature", "signature")
    if _method_lookup(api):
        # Keep selector records for pairing only.
        return reclassify("lookup", "normal_op")
    if algorithm_names.subkey_symbol(api):
        return reclassify("subkey", "kdf")
    if _KEY_SETUP.search(api) and (event.get("kind") in ("sym_enc", "asym_enc")
                                  or event.get("ev") == "sink"):
        # Some catalog versions mark key scheduling as encryption. Do not
        # fabricate a key buffer or a data transform from the setup arguments.
        return reclassify("setup", "normal_op")
    if api in MODE_CONTEXTS and event.get("kind") == "keygen":
        # A legacy parent may be the IV's source rather than the block cipher.
        return dict(event, kind="normal_op", parent=0)
    if api in RNG_SETUP and event.get("kind") == "rand":
        return dict(event, ev="api_status" if event.get("ev") == "src" else event.get("ev"),
                    kind="normal_op", parent=0, child=0)
    if no_random_output(event):
        return dict(event, ev="api_status", no_data_output=True)
    # Legacy CSP accessors and destructors do not produce new keys.
    if event.get("kind") == "keygen" and event.get("api") in _LIFECYCLE_APIS:
        return dict(event, kind="normal_op", parent=0, child=0)
    return event


def normalize_events(events: list[dict]) -> list[dict]:
    """Present one event vocabulary to historical and current consumers."""
    if any(ev.get("phase") in ("enter", "exit") for ev in events):
        events = pair_enter_exit(events)
    return [_normalized(ev) for ev in events]


def _api_rows(events: Iterable[dict]) -> Iterator[dict]:
    """Project the Pin event stream onto calls without altering the raw graph."""
    # Only merge adjacent sink and output records from the same thread and call.
    shared = ("api", "kind", "ip", "in_buf", "in_len", "out_buf", "out_len",
              "handle", "loop_id", "dll", "caller_return_ip", "success", "lookup_kind",
              "length_valid", "size_query", "no_data_output", "algorithm_source",
              *algorithm_names.IDENTIFIER_FIELDS)
    pending: dict[int, dict] = {}
    previous = None
    last = None
    for index, _, raw in scoped_rows(events):
        if index != last:
            previous, last = None, index
            pending.clear()
        ev = _normalized(raw)
        event = ev.get("ev")
        if event in ("start", "img"):
            previous = None
            continue
        tid = ev.get("tid")
        sink = pending.pop(tid, None) if isinstance(tid, int) else previous
        previous = None
        if event in _NON_TRANSFORM:
            event = ev.get("lookup_event")
        if (ev.get("lookup_kind", ev.get("kind")) in ("sym_enc", "asym_enc") and ev.get("api")
                and ev.get("call_id") is None and ev.get("phase") is None):
            if event == "sink" and ev.get("tag"):
                if isinstance(tid, int):
                    pending[tid] = ev
                elif tid is None:
                    previous = ev
            elif (event == "deriv" and sink and ev.get("child")
                  and ev.get("parent") == sink["tag"]
                  and all(ev.get(k) == sink.get(k) for k in shared)):
                continue
        yield ev


def pair_enter_exit(crypto_events: Iterable[dict]) -> list[dict]:
    """Match legacy entry and return records within one session and thread."""
    overrides = {"out_buf", "out_buf_hex", "out_len", "handle_out_hex", "ret_val",
                 "exit_ip", "success", "size_query", "length_valid", "no_data_output"}
    calls, pending = [], defaultdict(list)
    last = None
    for index, _, ev in scoped_rows(crypto_events):
        if index != last:
            pending.clear()
            last = index
        ev = canonical_event(ev)
        phase, cid = ev.get("phase"), ev.get("call_id")
        if phase not in ("enter", "exit"):
            calls.append(dict(ev))
            continue
        if type(cid) not in (int, str) or cid == "":
            calls.append(dict(ev, unpaired_phase=True))
            continue
        if phase == "enter":
            pending[cid].append(len(calls))
            calls.append(dict(ev, unpaired_phase=True))
            continue
        matches = [pos for pos in pending.get(cid, ())
                   if all(calls[pos].get(k) is None or ev.get(k) is None
                          or calls[pos][k] == ev[k] for k in ("tid", "api", "dll", "kind"))]
        if len(matches) != 1:
            calls.append(dict(ev, unpaired_phase=True))
            continue
        pos = matches[0]
        pending[cid].remove(pos)
        slot = calls[pos]
        slot.pop("unpaired_phase")
        # A status-only half or incompatible call roles cannot attest a
        # transform, even if the other half was recorded as a cipher sink.
        roles = {role for role in (slot.get("ev"), ev.get("ev"))
                 if role in _NON_TRANSFORM or role == "api_status"}
        if roles:
            slot["ev"] = next(iter(roles)) if len(roles) == 1 else "api_status"
        for key, value in ev.items():
            if key in overrides or key not in slot:
                slot[key] = value
        slot.pop("phase", None)
    for row in calls:
        if row.get("unpaired_phase"):
            row["ev"] = "api_status"
            row.pop("phase", None)
    return calls


def _address(value):
    try:
        if isinstance(value, str):
            return int(value, 16)
        return value if type(value) is int else 0
    except ValueError:
        return 0


def _caller_sites(loops_meta):
    """Index fall-through PCs of decoded calls on observed loop cycles."""
    from ..loop import loop_evidence

    sites = defaultdict(list)
    loops = loops_meta.values() if isinstance(loops_meta, dict) else loops_meta or ()
    for loop in loops:
        if not isinstance(loop, dict):
            continue
        tid = loop.get("pin_thread_id")
        lid = loop.get("loop_id")
        if (type(tid) is not int or tid < 0 or type(lid) is not int or lid <= 0
                or not loop_evidence.observed(loop)
                or not loop_evidence.valid_snapshot(loop)):
            continue
        ops = loop["_disasm"]["instructions"]
        if not any(op[1] == "call" for op in ops):
            continue
        low, high = _address(loop.get("header")), _address(loop.get("loop_end"))
        if not 0 < low < high:
            continue
        cycle = {op[0] for op in loop_evidence._cycle(loop)}
        refs = defaultdict(list)
        for ref in loop.get("control_transfer_refs") or ():
            if isinstance(ref, dict) and ref.get("kind") == "call":
                refs[_address(ref.get("address"))].append(ref)
        for (pc, op, operand), nxt in zip(ops, ops[1:]):
            ret = nxt[0]
            if (op != "call" or pc not in cycle or ret not in cycle
                    or not low <= pc < ret < high or not 2 <= ret - pc <= 15):
                continue
            try:
                direct = int(operand, 0)
            except (TypeError, ValueError):
                direct = None
            info = refs.get(pc) or []
            if len(info) > 1 or (info and info[0].get("multiple_targets")):
                continue
            resolved = _address(info[0].get("target_address")) if info else 0
            if direct is not None and (direct <= 0 or (resolved and resolved != direct)):
                continue
            if direct is None and not operand:
                continue
            sites[(tid, ret)].append((lid, direct or resolved, "direct" if direct else "indirect"))
    return sites


def attribute_events_to_loops_by_ip(crypto_events: list[dict],
                                     loops_meta, *, evidence=None) -> dict[int, list[dict]]:
    """Attribute an orphan to one validated call site, never to the callee IP.

    A return address falling somewhere in the loop is insufficient. The same
    Pin thread must have a call whose next instruction is exactly that return
    address. A known callee must agree. Ambiguous nested sites stay unassigned.
    Historical explicit loop IDs are handled directly in summarize().
    """
    if not any(ev.get("caller_return_ip") for ev in crypto_events):
        return {}
    sites = _caller_sites(loops_meta)
    result = defaultdict(list)
    for ev in crypto_events:
        if ev.get("loop_id") is not None or type(ev.get("tid")) is not int:
            continue
        key = (ev["tid"], _address(ev.get("caller_return_ip")))
        choices = sites.get(key)
        callee = _address(ev.get("ip"))
        if not choices or len(choices) != 1 or callee <= 0:
            continue
        lid, target, source = choices[0]
        if target and target != callee:
            continue
        result[lid].append(ev)
        if evidence is not None:
            evidence[lid][source] += 1
    return dict(result)


def _producer_tag(value):
    """A missing or zero tag cannot identify a producer."""
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        value = int(value)
    return value if type(value) is int and value > 0 else None


def enrich_sym_keys_with_snapshots(crypto_sum: dict, bundle: dict) -> dict:
    """For sym_keys entries with hex=None (length-only inference),
    look up a matching deriv_keygen_input snapshot and fill `hex` from
    the snapshot file. Modifies crypto_sum['sym_keys'] in place and
    returns the same dict.

    Mapping: PinTool dumps each captured key buffer starting at the
    buf address (offset 0 in the snapshot file) for `reported_len`
    bytes. Require an unambiguous producer tag within an API and length.
    For legacy rows without either tag, match only a one-to-one shape.
    Missing evidence is grouped by shape, never counted once per call.
    """
    import os

    trace_dir = bundle.get("trace_dir") or bundle.get("root")
    snaps = bundle.get("keybirth_snapshots") or []
    sym_keys = crypto_sum.get("sym_keys") or []
    if not trace_dir or not snaps or not sym_keys:
        return crypto_sum

    candidates = defaultdict(list)
    files = Counter(os.path.normcase(os.path.normpath(s["snapshot_file"])) for s in snaps
                    if isinstance(s.get("snapshot_file"), str))
    tags = Counter()
    for s in snaps:
        if s.get("event_kind") != "deriv_keygen_input" or not has_effect(s):
            continue
        length = _producer_tag(s.get("reported_len"))
        name = s.get("snapshot_file")
        if not length or not isinstance(name, str) or not name:
            continue
        tag = _producer_tag(s.get("tag"))
        candidates[(s.get("api"), length, tag)].append(s)
        if tag:
            tags[tag] += 1

    def origins(k):
        return k.get("producer_tags") or (k.get("producer_tag"),)

    eligible = [k for k in sym_keys if k.get("kind") == "keygen"
                and k.get("source", "").startswith("in_buf")]
    owners = Counter(tag for k in eligible for tag in origins(k) if tag)
    shapes = Counter((k.get("api"), k.get("len")) for k in eligible)
    # Numeric tags can recur after a collector restart. A grouped summary
    # must not turn two potential producers into one plausible match.
    producers = defaultdict(list)
    events = bundle.get("crypto_events") or ()
    for _, scope, ev in scoped_rows(events):
        if ev.get("kind") != "keygen" or not has_effect(ev):
            continue
        tag = _producer_tag(ev.get("child"))
        key = tag if tag else (ev.get("api"), ev.get("in_len"))
        if tag in tags or key in shapes:
            producers[key].append((scope, ev))

    def consistent(snap, shape, tag, candidate):
        rows = producers.get(tag or shape, ())
        if not events:
            return compatible_origin(snap, candidate, candidate)
        if len(rows) != 1:
            return False
        scope, ev = rows[0]
        return ((ev.get("api"), ev.get("in_len")) == shape
                and (tag or ev.get("child") is None)
                and compatible_origin(snap, ev, scope))

    result = []
    base = os.path.realpath(trace_dir)
    for k in sym_keys:
        if (k.get("hex") or k.get("kind") != "keygen"
                or _basename(k.get("api") or "") in MODE_CONTEXTS
                or k.get("source") != "in_buf_length_only"):
            result.append(k)
            continue
        shape = (k["api"], k["len"])
        observed = []
        for tag in origins(k):
            rows = candidates.get((*shape, tag))
            if not rows:
                continue
            s = rows[0]
            if (len(rows) != 1 or files[os.path.normcase(os.path.normpath(s["snapshot_file"]))] != 1
                    or (tag and (owners[tag] != 1 or tags[tag] != 1))
                    or not consistent(s, shape, tag, k)
                    or (not tag and (s.get("tag") is not None or shapes[shape] != 1
                                    or k.get("observation_count", 1) != 1))
                    or (k.get("call_id") is not None and s.get("call_id") is not None
                        and k["call_id"] != s["call_id"])):
                continue
            p = os.path.realpath(os.path.join(base, s["snapshot_file"]))
            if os.path.dirname(p) != base or not os.path.isfile(p):
                continue
            try:
                with open(p, "rb") as fp:
                    raw = fp.read(k["len"])
            except OSError:
                continue
            if not raw or len(raw) < k["len"]:
                continue
            item = dict(k, hex=raw.hex(), source=k["source"] + "+snapshot_extracted",
                        producer_tag=tag)
            item.pop("producer_tags", None)
            item.pop("observation_count", None)
            item["snapshot_provenance"] = {
                "snapshot_file":  s["snapshot_file"],
                "buf_address":    s.get("buf"),
                "offset_in_file": 0,
                "snapshot_seq":   s.get("seq"),
                "producer_tag":   tag,
            }
            observed.append(item)
        if observed:
            # Unmatched tags are metadata, not additional observed values.
            resolved = {item["producer_tag"] for item in observed}
            remaining = [t for t in origins(k) if t not in resolved]
            if remaining:
                observed[0]["unobserved_producer_tags"] = remaining
            result.extend(observed)
        else:
            result.append(k)

    crypto_sum["sym_keys"] = result
    crypto_sum["sym_keys_count"] = len(result)
    return crypto_sum


def harvest_wrapped_session_keys(crypto_sum: dict, bundle: dict) -> dict:
    """Retain candidate wrap inputs only with independent operation evidence."""
    import os
    from ..loaders import _read_jsonl_chunks
    from .residue_scanner import _read_snapshot_bytes

    trace_dir = bundle.get("trace_dir") or bundle.get("root")
    if not trace_dir or not os.path.isdir(trace_dir):
        return crypto_sum
    snapshots = (bundle.get("keybirth_snapshots") or () if "keybirth_snapshots" in bundle
                 else _read_jsonl_chunks(trace_dir, "key_residue_snapshots"))
    short = [s for s in snapshots if s.get("event_kind") == "sink_plaintext"
             and 40 <= (_producer_tag(s.get("reported_len")) or 0) <= 64 and has_effect(s)]
    if not short:
        return crypto_sum

    def scope(s, call=False):
        addr = _address(s.get("in_buf" if call else "buf"))
        length = _producer_tag(s.get("in_len" if call else "reported_len"))
        return s.get("api"), addr, length

    # Reused input addresses cannot identify an invocation by themselves.
    wanted = {scope(s) for s in short}
    calls = defaultdict(list)
    for _, origin, ev in scoped_rows(bundle.get("crypto_events")):
        if ev.get("ev") != "sink" or not has_effect(ev):
            continue
        pair = scope(ev, True)
        if pair in wanted:
            calls[pair].append((origin, ev))
    names = Counter(os.path.normcase(str(s.get("snapshot_file"))) for s in snapshots)

    def wrap_call(s):
        matches = []
        for origin, ev in calls.get(scope(s), ()):
            if not compatible_origin(s, ev, origin):
                continue
            if _address(s.get("buf")) > 0 or s.get("call_id") is not None and ev.get("call_id") is not None:
                matches.append(ev)
            if len(matches) > 1:
                return False
        if not matches:
            return False
        event = matches[0]
        return (event.get("kind") == "asym_enc"
                or str(event.get("algorithm") or "").upper() == "RSA"
                or _basename(event.get("api") or "") in ("RSA_public_encrypt", "EVP_PKEY_encrypt"))

    cap = 32
    wrapped, hints, seen = [], [], set()
    unmatched = 0
    for s in short:
        size = _producer_tag(s["reported_len"])
        api = str(s.get("api") or "")
        name = s.get("snapshot_file")
        if (not isinstance(name, str) or not api or "decrypt" in api.lower()
                or _SIGNATURE.search(_basename(api)) or names[os.path.normcase(name)] != 1
                or ("snapshot_bytes" in s and (_producer_tag(s["snapshot_bytes"]) or 0) < size)):
            continue
        try:
            raw = _read_snapshot_bytes(trace_dir, name)[:size]
        except (OSError, ValueError):
            continue
        if len(raw) != size:
            continue
        if re.fullmatch(rb"[A-Za-z0-9]{32}\|[A-Za-z0-9]{16}", raw):
            key, iv = raw[:32], raw[33:]
            src = "wrapped_key_sink_plaintext"
        elif (size in (40, 44, 48, 56, 64) and len(set(raw)) >= size * 3 // 4
              and sum(32 <= b < 127 or b in (9, 10, 13) for b in raw) <= size // 2):
            key, iv = raw[:32], raw[32:]
            src = "wrapped_key_sink_plaintext_binary"
        else:
            continue
        if not wrap_call(s):
            unmatched += 1
            if len(hints) < cap:
                hints.append(dict(api=api, len=size, snapshot_file=name,
                                  reason="short input without a unique asymmetric operation"))
            continue
        if key in seen:
            continue
        seen.add(key)
        if len(wrapped) < cap:
            wrapped.append(dict(api=api, len=32, hex=key.hex(), iv_hex=iv.hex(), source=src,
                                snapshot_provenance={"snapshot_file": name,
                                                     "snapshot_seq": s.get("seq")},
                                spec="Candidate at a matched asymmetric encryption input"))
    if wrapped:
        crypto_sum["wrapped_session_keys"] = wrapped
        crypto_sum["wrapped_session_keys_count"] = len(seen)
    if hints:
        crypto_sum["wrapping_hints"] = hints
        crypto_sum["wrapping_hint_count"] = unmatched
    return crypto_sum


# Separate parameters after enrichment so mode strings and IVs retain their bytes.
_PROP_SETTER_APIS = ("BCryptSetProperty", "CryptSetKeyParam", "CPSetKeyParam")
# BCRYPT_CHAIN_MODE_* values from bcrypt.h.
_CHAINING_MODE_VALUES = {
    "ChainingModeCBC": "CBC", "ChainingModeECB": "ECB",
    "ChainingModeCFB": "CFB", "ChainingModeGCM": "GCM",
    "ChainingModeCCM": "CCM", "ChainingModeNA": "NA",
}


def _utf16le_str(hex_str: str) -> str:
    """Decode a hex string as UTF-16LE, dropping NULs. Returns '' on any error
    or odd-length input (a real random key just yields garbage, which will not
    match the exact _CHAINING_MODE_VALUES keys below — so no false positives)."""
    if not hex_str:
        return ""
    try:
        return bytes.fromhex(hex_str).decode("utf-16-le", errors="ignore").replace("\x00", "")
    except (ValueError, UnicodeError):
        return ""


def partition_cipher_params(crypto_sum: dict) -> dict:
    """Split property-setter entries (mode/IV) out of sym_keys into a separate
    `cipher_params` inventory, and surface a recovered chaining mode +
    IV candidates. Modifies and returns crypto_sum in place.

    Adds:
      crypto_sum['cipher_params']  – list of {api, len, hex, role, ...}
      crypto_sum['cipher_mode']    – single mode str iff unambiguous, else None
      crypto_sum['cipher_modes']   – list of all distinct modes seen
      crypto_sum['iv_candidates']  – up to 16 unique IV hex strings
      crypto_sum['iv_total']       – total IV-shaped setter buffers seen
    and recomputes sym_keys / sym_keys_count to real keys only.
    """
    sym_keys = crypto_sum.get("sym_keys") or []
    keys: list[dict] = []
    params: list[dict] = []
    modes: list[str] = []
    ivs: list[str] = []
    iv_total = 0

    for k in sym_keys:
        if (k.get("api") or "") not in _PROP_SETTER_APIS:
            keys.append(k)
            continue
        hexs = k.get("hex")
        entry = {
            "call_id": k.get("call_id"), "api": k.get("api"),
            "len": k.get("len"), "hex": hexs, "source": k.get("source"),
            "snapshot_provenance": k.get("snapshot_provenance"),
            "role": "unknown",
        }
        dec = _utf16le_str(hexs) if hexs else ""
        if dec in _CHAINING_MODE_VALUES:
            entry["role"] = "mode"
            entry["mode"] = _CHAINING_MODE_VALUES[dec]
            if entry["mode"] not in modes:
                modes.append(entry["mode"])
        elif (k.get("len") in (8, 16)):
            # Treat other 8- or 16-byte property buffers as possible IVs.
            entry["role"] = "iv" if hexs else "iv_length_only"
            iv_total += 1
            if hexs and hexs not in ivs and len(ivs) < 16:
                ivs.append(hexs)
        params.append(entry)

    crypto_sum["sym_keys"] = keys
    crypto_sum["sym_keys_count"] = len(keys)
    crypto_sum["cipher_params"] = params
    crypto_sum["cipher_modes"] = modes
    crypto_sum["cipher_mode"] = modes[0] if len(modes) == 1 else None
    crypto_sum["iv_candidates"] = ivs
    crypto_sum["iv_total"] = iv_total
    return crypto_sum


def summarize(crypto_events: list[dict],
              loops_meta: list[dict] | None = None) -> dict:
    """Report per-call totals. Only explicit IDs and validated calls link loops."""
    # Count each call once across entry and exit.
    events = crypto_events
    if any(ev.get("phase") in ("enter", "exit") for ev in events):
        events = pair_enter_exit(events)
    calls = list(_api_rows(events))
    digests = (_completed_digests(events)
               if any(e.get("digest_algorithm") for e in calls) else Counter())
    caller_evidence = defaultdict(Counter)
    ip_attribution = attribute_events_to_loops_by_ip(calls, loops_meta or [], evidence=caller_evidence)
    cipher_return = Counter()
    failed_cipher_apis = Counter()
    cipher_apis = Counter()
    symmetric_apis = Counter()

    by_kind:   Counter = Counter()
    by_api:    Counter = Counter()
    evidence_api, evidence_kind = Counter(), Counter()
    cipher_evidence = Counter()
    by_dll:    Counter = Counter()
    by_bucket: Counter = Counter()
    per_loop:  dict = defaultdict(lambda: {
        "total": 0, "crypto_calls": 0, "memop_calls": 0,
        "by_kind": Counter(), "by_api": Counter(),
        "evidence_by_api": Counter(), "evidence_crypto_calls": 0,
        "by_dll": Counter(),
    })
    orphan = 0
    captured_only_total = 0

    # Legacy events may include blob contents. Pointer-only traces use snapshots.
    asym_blobs: list[dict] = []
    # Candidate buffers retain their source and measured length.
    sym_keys:   list[dict] = []

    def record_loop(slot, ev, eligible):
        kind = ev.get("kind") or "?"
        api = ev.get("api") or "?"
        bk = _bucket(kind)
        slot["total"] += 1
        if bk == "crypto":
            slot["crypto_calls"] += 1
            if eligible:
                slot["evidence_crypto_calls"] += 1
        elif bk == "memop":
            slot["memop_calls"] += 1
        if eligible:
            slot["evidence_by_api"][api] += 1
        slot["by_kind"][kind] += 1
        slot["by_api"][api] += 1
        slot["by_dll"][ev.get("dll") or "?"] += 1

    for ev in calls:
        kind = ev.get("kind") or "?"
        api  = ev.get("api")  or "?"
        dll  = ev.get("dll")  or "?"
        bk   = _bucket(kind)
        if kind in ("sym_enc", "asym_enc"):
            cipher_apis[api] += 1
            if kind == "sym_enc":
                symmetric_apis[api] += 1
            status = ev.get("success")
            if status is False:
                outcome = "failed"
            elif size_query(ev):
                outcome = "size_query"
            elif ev.get("length_valid") is False:
                outcome = "invalid_length"
            elif ev.get("no_data_output") is True:
                outcome = "no_data_output"
            else:
                outcome = "succeeded" if status is True and has_effect(ev) else "unknown"
            cipher_return[outcome] += 1
            if status is False:
                failed_cipher_apis[api] += 1
        by_kind[kind]   += 1
        by_api[api]     += 1
        by_dll[dll]     += 1
        by_bucket[bk]   += 1
        effective = ev.get("ev") != "lookup" and has_effect(ev)
        eligible = effective and _operation_name(api)
        if eligible:
            evidence_api[api] += 1
            evidence_kind[kind] += 1
            if kind in ("sym_enc", "asym_enc") or (ev.get("ev") == "sink" and kind == "?"):
                cipher_evidence[api] += 1

        if ev.get("loop_is_captured"):
            captured_only_total += 1

        lid = ev.get("loop_id")
        if lid is None:
            orphan += 1
        else:
            record_loop(per_loop[lid], ev, eligible)
        if not effective:
            continue

        out_hex = ev.get("out_buf_hex")
        out_len = ev.get("out_len")
        in_hex  = ev.get("in_buf_hex")
        in_len  = ev.get("in_len")

        if out_hex and kind in ("key_export",):
            blob = inspect_blob_format(out_hex)
            asym_blobs.append({
                "call_id": ev.get("call_id"), "api": api, "kind": kind,
                "handle_in":  ev.get("handle_in_hex"),
                "out_len":    out_len, "hex": out_hex,
                "source":     "out_buf",
                **blob,
            })
        # Include private blobs passed as import inputs.
        if in_hex and kind == "key_import":
            blob = inspect_blob_format(in_hex)
            asym_blobs.append({
                "call_id": ev.get("call_id"), "api": api, "kind": kind,
                "handle_in":  ev.get("handle_in_hex"),
                "in_len":     in_len, "hex": in_hex,
                "source":     "in_buf",
                **blob,
            })
        previous_count = len(sym_keys)
        if kind in ("keygen", "kdf", "rand"):
            if out_hex and out_len:
                sym_keys.append({"call_id": ev.get("call_id"),
                                  "api": api, "kind": kind,
                                  "len": out_len, "hex": out_hex,
                                  "source": "out_buf"})
            elif out_len and out_len in (8, 16, 24, 32, 64):
                # Preserve observed length without claiming captured bytes or a cipher family.
                sym_keys.append({"call_id": ev.get("call_id"),
                                  "api": api, "kind": kind,
                                  "len": out_len, "hex": None,
                                  "source": "out_buf_length_only",
                                  "spec": _spec_for_len(out_len)})
            elif in_len and in_len in (8, 16, 24, 32, 64):
                # Some producers return a handle and take the secret as input.
                if in_hex:
                    sym_keys.append({"call_id": ev.get("call_id"),
                                      "api": api, "kind": kind,
                                      "len": in_len, "hex": in_hex,
                                      "source": "in_buf"})
                else:
                    sym_keys.append({"call_id": ev.get("call_id"),
                                      "api": api, "kind": kind,
                                      "len": in_len, "hex": None,
                                      "source": "in_buf_length_only",
                                      "spec": _spec_for_len(in_len)})
        if kind == "key_import" and _basename(api) not in SERIALIZED_IMPORTS:
            # Exclude imports outside symmetric key lengths.
            if in_hex and in_len in (8, 16, 24, 32, 64):
                sym_keys.append({"call_id": ev.get("call_id"),
                                  "api": api, "kind": kind,
                                  "len": in_len, "hex": in_hex,
                                  "source": "in_buf"})
            elif in_len and in_len in (8, 16, 24, 32, 64):
                sym_keys.append({"call_id": ev.get("call_id"),
                                  "api": api, "kind": kind,
                                  "len": in_len, "hex": None,
                                  "source": "in_buf_length_only",
                                  "spec": _spec_for_len(in_len)})

        if len(sym_keys) > previous_count:
            candidate = sym_keys[-1]
            if (kind in ("keygen", "key_import")
                    and ev.get("algorithm_source") in algorithm_names.OBSERVED_SOURCES):
                for field in ("algorithm_source", *algorithm_names.IDENTIFIER_FIELDS):
                    if type(ev.get(field)) in (str, int):
                        candidate[field] = ev[field]
            if kind == "keygen":
                tag = _producer_tag(ev.get("child"))
                if tag:
                    candidate["producer_tag"] = tag
            if kind in ("kdf", "rand") or api in ("BCryptFinishHash", "CryptHashData", "CryptGetHashParam"):
                candidate.pop("spec", None)

    # Track validated caller sites separately from direct loop IDs.
    attributed_via_ip = 0
    for lid_geo, evs in ip_attribution.items():
        slot = per_loop[lid_geo]
        for ev in evs:
            if ev.get("loop_id") is not None:
                # Already attributed via the PinTool's own loop_id above.
                continue
            attributed_via_ip += 1
            record_loop(slot, ev, ev.get("ev") != "lookup" and has_effect(ev)
                        and _operation_name(ev.get("api") or ""))

    # Keep producer tags for the snapshot join. Equal lengths do not distinguish keys.
    groups = {}
    origin_tags = defaultdict(dict)
    for k in sym_keys:
        tag = k.get("producer_tag")
        shape = (k["api"], k["kind"], k["len"], k["source"], k.get("call_id"),
                 (k.get("hex") or "").lower(), bool(tag), k.get("algorithm_source"),
                 *(k.get(field) for field in algorithm_names.IDENTIFIER_FIELDS))
        item = groups.setdefault(shape, k)
        if tag:
            origin_tags[shape][tag] = None
        if item is not k:
            item["observation_count"] = item.get("observation_count", 1) + 1
    for shape, tags in origin_tags.items():
        if len(tags) > 1:
            item = groups[shape]
            item.pop("producer_tag", None)
            item["producer_tags"] = list(tags)
    unique_sym_keys = list(groups.values())

    return {
        "total_events":         len(crypto_events),
        "merged_call_count":    len(calls),
        "cipher_api_calls":     dict(cipher_apis),
        "symmetric_api_calls":  dict(symmetric_apis),
        "rng_activity":         _rng_activity(calls),
        "cipher_return_status": dict(cipher_return),
        "cipher_failed_by_api": dict(failed_cipher_apis),
        "captured_only_total":  captured_only_total,
        "by_kind":              dict(by_kind.most_common()),
        "by_api":               dict(by_api.most_common()),
        "evidence_by_api":      dict(evidence_api.most_common()),
        "evidence_by_kind":     dict(evidence_kind.most_common()),
        "cipher_evidence_by_api": dict(cipher_evidence),
        "verified_digests":      dict(digests),
        "verified_digest_calls": sum(digests.values()),
        "by_dll":               dict(by_dll.most_common()),
        "by_bucket":            dict(by_bucket.most_common()),
        "per_loop": {
            lid: {
                "total":         slot["total"],
                "crypto_calls":  slot["crypto_calls"],
                "evidence_crypto_calls": slot["evidence_crypto_calls"],
                "evidence_by_api": dict(slot["evidence_by_api"].most_common()),
                "caller_sites":  dict(caller_evidence.get(lid, {})),
                "memop_calls":   slot["memop_calls"],
                "by_kind":       dict(slot["by_kind"].most_common()),
                "by_api":        dict(slot["by_api"].most_common()),
                "by_dll":        dict(slot["by_dll"].most_common()),
            }
            for lid, slot in per_loop.items()
        },
        # Exclude calls recovered through caller attribution from the orphan count.
        "orphan_count":           max(0, orphan - attributed_via_ip),
        "orphan_recovered_by_ip": attributed_via_ip,
        "orphan_raw":             orphan,
        "asym_blobs":             asym_blobs,
        "sym_keys":               unique_sym_keys,
        "sym_keys_count":         len(unique_sym_keys),
    }


# Name hints are separate from operation counts.
def name_evidence(summary):
    """Keep the naming symbol and operation scope paired, even for mixed APIs."""
    transforms = summary.get("cipher_evidence_by_api") or {}
    for api, count in sorted(evidence_apis(summary).items()):
        if not count or count <= 0 or _ADMIN.search(_basename(api)):
            continue
        name = _basename(api)
        transform = transforms.get(api, 0) > 0 and is_transform_name(name)
        for label in algorithms_detected({name: count}):
            yield label, name, transform


ALGO_KEYWORDS = [
    # (kw, name, disqualifiers)
    ("rsa",            "RSA",                       []),
    ("ecdh",           "ECDH",                      []),
    ("ecdsa",          "ECDSA",                     []),
    ("curve25519",     "Curve25519",                []),
    ("x25519",         "X25519",                    []),
    ("ed25519",        "Ed25519",                   []),
    ("scalarmult",     "Curve25519/scalarmult",     []),
    ("box_keypair",    "Curve25519 (NaCl box)",     []),
    ("sha1",           "SHA-1",                     []),
    ("sha224",         "SHA-224",                   []),
    ("sha256",         "SHA-256",                   []),
    ("sha384",         "SHA-384",                   []),
    ("sha512",         "SHA-512",                   []),
    ("md5",            "MD5",                       []),
    ("blake2",         "BLAKE2",                    []),
    ("hmac",           "HMAC",                      []),
    ("pbkdf2",         "PBKDF2",                    []),
    ("hkdf",           "HKDF",                      []),
    ("scrypt",         "scrypt",                    []),
    ("argon",          "Argon2",                    []),
    ("gcm",            "GCM",                       []),
    ("ccm",            "CCM",                       []),
    ("poly1305",       "Poly1305",                  []),
    ("secretbox",      "XSalsa20-Poly1305",         ["chacha", "salsa"]),
    ("drbg",           "NIST DRBG",                 []),
    ("genrandom",      "system RNG",                []),
    ("rtlgenrandom",   "RtlGenRandom",              []),
    ("systemfunction", "RtlGenRandom (alias)",      []),
]


def algorithms_detected(by_api: dict[str, int]) -> list[str]:
    """Keep specific names when the same API symbol supplies them."""
    found = set()
    for api, count in by_api.items():
        if not count or count < 0:
            continue
        a = _basename(api).lower().replace("rsaes", "rsa")
        if "scryptsalsa" in a:
            # A KDF component is not a standalone stream cipher operation.
            found.add("scrypt")
            continue
        if a.startswith("crypto_box_") and a.endswith(("_keypair", "_beforenm")):
            # A box key pair identifies the agreement scheme, not usage of
            # the symmetric construction in its suite name.
            if "curve25519" in a or a in ("crypto_box_keypair", "crypto_box_seed_keypair"):
                found.add("Curve25519 (NaCl box)")
            continue
        if re.fullmatch(r"mbedtls_sha(?:256|512)_(?:starts|update|finish)(?:_ret)?", a):
            # These context APIs also serve SHA-224 and SHA-384 respectively.
            found.add("SHA-2")
            continue
        if a.startswith("mbedtls_chachapoly_"):
            found.update(("ChaCha20-Poly1305", "Poly1305"))
            continue
        if "rsa" in a and _SIGNATURE.search(a):
            found.add("RSA signature")
            continue
        if a.startswith(("rsa_generate_", "rsa_check_", "mbedtls_rsa_gen_")):
            found.add("RSA key management")
            continue
        specific = set(algorithm_names.from_api(a))
        found.update(detail for _, detail in specific)
        covered = {family for family, _ in specific}
        for token in algorithm_names.stream_bases(a):
            found.add({"chacha": "ChaCha", "salsa": "Salsa", "aesni": "AES"}[token])
        if covered.intersection({"BLAKE2s", "BLAKE2b"}):
            covered.add("BLAKE2")
        for kw, name, disq in ALGO_KEYWORDS:
            if name in covered or (kw.startswith("sha") and "SHA-2" in covered):
                continue
            if kw in a and not any(d in a for d in disq):
                found.add(name)
    return sorted(found)
