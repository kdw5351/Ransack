"""Check a captured CNG operation using only its own recorded observations.

This is an identity test for an already-bound key. No key search, plaintext
recovery, mode labels from filenames, or persistence of intermediate bytes.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
import re

from Crypto.Cipher import AES, DES3
from Crypto.Util.strxor import strxor

from ..loaders import _hex_int
from .handle_lifetime import Lifetime, _positive_count, scoped_sessions

GEN = "BCryptGenerateSymmetricKey"
ENC = "BCryptEncrypt"
MAX_PREFIX = 512
MIN_CHECKS = 3


def _consistent(*rows, fields):
    return all(len({str(r[f]) for r in rows if r.get(f) is not None}) <= 1
               for f in fields)


def _check_blocks(key, plain, cipher):
    """Check full blocks after the first. Never label counter evidence GCM."""
    if len(plain) != len(cipher) or plain == cipher:
        return None
    matches = []
    for family, primitive in (("AES", AES), ("3DES", DES3)):
        width = primitive.block_size
        n = len(plain) // width
        if len(key) not in primitive.key_size or n <= MIN_CHECKS:
            continue
        try:
            model = primitive.new(key, primitive.MODE_ECB)
        except ValueError:  # e.g. degenerate TDEA
            continue
        # CBC uses block zero for chaining. Require distinct test inputs.
        end = n * width
        x = strxor(plain[width:end], cipher[:end-width])
        if (model.encrypt(x) == cipher[width:end]
                and len({x[i:i+width] for i in range(0, len(x), width)}) >= MIN_CHECKS):
            matches.append((family, "CBC", n - 1))
        if family == "AES":
            # Predict subsequent counters from the first block. This does not verify a tag.
            seed = model.decrypt(strxor(plain[:width], cipher[:width]))
            first = int.from_bytes(seed[-4:], "big")
            following = b"".join(seed[:-4] + ((first+i) & 0xffffffff).to_bytes(4, "big")
                                 for i in range(1, n))
            if model.encrypt(following) == strxor(plain[width:end], cipher[width:end]):
                matches.append((family, "counter", n - 1))
    if len(matches) != 1:
        return None
    family, pattern, matched = matches[0]
    return dict(family=family, pattern=pattern, matched=matched)


def _calls(events, wanted):
    """Index only single, live producer/use pairs. Never join by handle alone."""
    pairs = {}
    counts, births = Counter(), Counter()
    for scope, session in scoped_sessions(events):
        live, producers = Lifetime(), {}
        for row in session:
            child = _positive_count(row.get("child"))
            tag = _positive_count(row.get("tag")) or _positive_count(row.get("parent"))
            live.update(row, child, tag)
            if child in wanted:
                producers.pop(child, None)
                if row.get("ev") == "deriv" and row.get("kind") == "keygen" and row.get("api") == GEN:
                    births[child] += 1
                    producers[child] = row
            if row.get("api") != ENC or row.get("ev") != "sink" or tag not in wanted:
                continue
            counts[tag] += 1
            if (tag in producers and live.agrees(row, tag, require_handle=True)
                    and row.get("kind") == "sym_enc"
                    and all(type(r.get("tid")) is int and r["tid"] >= 0 for r in (producers[tag], row))
                    and _consistent(producers[tag], row, fields=("tid", "pid", "session"))):
                pairs[tag] = scope, producers[tag], row
    # Tag-indexed results require a unique producer and use.
    return {tag: ({**gen, **scope}, {**sink, **scope})
            for tag, (scope, gen, sink) in pairs.items() if counts[tag] == births[tag] == 1}


def _prefix(base, row, size):
    path = (base / row["snapshot_file"]).resolve()
    if path.parent != base or not path.is_file() or path.stat().st_size < size:
        return None
    with path.open("rb") as f:
        data = f.read(size)
    return data if len(data) == size else None


def _matches_buffer(snapshot, call, side):
    addr = _hex_int(snapshot.get("buf"))
    size = _positive_count(snapshot.get("reported_len"))
    return (addr and addr == _hex_int(call.get(side + "_buf"))
            and size and size == _positive_count(call.get(side + "_len"))
            and _consistent(snapshot, call, fields=("call_id", "tid", "pid", "session")))


def verify(bundle, eligible):
    """Return non-sensitive evidence indexed by the producer tag within a PID.

    eligible contains only uniquely bound, otherwise unresolved candidates.
    Require contiguous input/output records, including for legacy untagged
    inputs. Never apply a result to other producers sharing a buffer.
    """
    if not eligible or not bundle.get("trace_dir"):
        return {}
    pairs = _calls(bundle.get("crypto_events") or (), eligible)
    if not pairs:
        return {}
    snapshots = bundle.get("keybirth_snapshots") or []
    base = Path(bundle["trace_dir"]).resolve()
    seqs, files, outputs = Counter(), Counter(), defaultdict(list)
    origins = {}
    for i, row in enumerate(snapshots):
        seqs[_positive_count(row.get("seq"))] += 1
        files[str(row.get("snapshot_file")).casefold()] += 1
        tag = _positive_count(row.get("tag"))
        if tag not in pairs:
            continue
        if row.get("event_kind") == "deriv_keygen_input":
            origins[tag] = i
        if row.get("event_kind") == "sink_ciphertext" and row.get("api") == ENC:
            outputs[tag].append(i)

    def unique(row):
        name = row.get("snapshot_file")
        seq = _positive_count(row.get("seq"))
        return (isinstance(name, str) and re.fullmatch(r"crypto_[0-9]+\.bin", name)
                and files[name.casefold()] == 1 and seq and seqs[seq] == 1)

    checked = {}
    for tag, (gen, sink) in pairs.items():
        if tag not in origins or len(outputs[tag]) != 1:
            continue
        i, j = origins[tag], outputs[tag][0]
        if i >= j - 1:
            continue
        start, before, after = snapshots[i], snapshots[j-1], snapshots[j]
        if not all(unique(s) for s in (start, before, after)):
            continue
        candidate = eligible[tag]
        provenance = candidate["snapshot_provenance"]
        size = _positive_count(candidate.get("len"))
        if (start.get("api") != GEN or before.get("api") != ENC
                or not _consistent(start, before, after, gen, sink, fields=("pid", "tid", "session"))
                or before.get("event_kind") != "sink_plaintext"
                or before.get("tag") not in (0, "0", tag, str(tag))
                or _positive_count(start["seq"]) >= _positive_count(before["seq"])
                or _positive_count(before["seq"]) + 1 != _positive_count(after["seq"])
                or start["seq"] != provenance.get("snapshot_seq")
                or start["snapshot_file"] != provenance.get("snapshot_file")
                or not _consistent(before, after, fields=("call_id", "tid", "pid", "session"))
                or size not in AES.key_size or size != _positive_count(start.get("reported_len"))
                or _positive_count(start.get("snapshot_bytes")) < size
                or not _matches_buffer(start, gen, "in")
                or not _matches_buffer(before, sink, "in")
                or not _matches_buffer(after, sink, "out")):
            continue
        lengths = [_positive_count(r.get("reported_len")) for r in (before, after)]
        captured = [_positive_count(r.get("snapshot_bytes")) for r in (before, after)]
        if not lengths[0] <= lengths[1] <= lengths[0] + AES.block_size:
            continue
        count = min(MAX_PREFIX, *lengths, *captured)
        if count < (MIN_CHECKS + 1) * DES3.block_size:
            continue
        try:
            key = bytes.fromhex(candidate.get("hex") or "")
            if len(key) != size:
                continue
            x, y = (_prefix(base, s, count) for s in (before, after))
        except (OSError, ValueError, RuntimeError, TypeError):
            continue
        result = _check_blocks(key, x, y) if x and y else None
        if not result:
            continue
        if result["pattern"] == "counter":
            if lengths[0] != lengths[1]:
                continue
        else:
            width = AES.block_size if result["family"] == "AES" else DES3.block_size
            if lengths[1] % width or lengths[1] - lengths[0] > width:
                continue
        checked[tag] = dict(result, input_seq=before["seq"], output_seq=after["seq"])
    return checked
