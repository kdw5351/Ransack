"""Optional basic block counts emitted by onVM.

An entry counter describes a site, not a chronological execution trace. Keep
the data separate from loop snapshots, I/O, key flow and file attribution.
Versions 1 and 2 cover one x86 image. Versions 3 and 4 also cover other
images and anonymous code. Version 4 embeds the block index in JSON.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import NamedTuple

_LIMITS = {"json": 4096, "csv": 12 << 20, "bin": 64 << 20}
_HEADER = b"rva,size,instructions,entries,offset"
_V3_HEADER = b"image_id,image_base,main," + _HEADER
_V3_CSV_LIMIT = 24 << 20
_COLUMNS = _V3_HEADER.decode("ascii").split(",")
_V4_JSON_LIMIT = _V3_CSV_LIMIT + _LIMITS["json"]
_MAX_BLOCKS = 131072


class Span(NamedTuple):
    rva: int
    size: int
    instructions: int
    entries: int
    offset: int


class ImageSpan(NamedTuple):
    image_id: int
    image_base: int
    main: bool
    rva: int
    size: int
    instructions: int
    entries: int
    offset: int


_NUMBERED = re.compile(r"blocks_[0-9]+\.(?:json|bin)\Z")


def is_block_file(name):
    return name in ("repeated_blocks.json", "repeated_blocks.bin", "repeated_blocks.csv") or bool(
        _NUMBERED.fullmatch(name))


def present(directory):
    return any(is_block_file(name) for name in os.listdir(directory))


def _read(directory):
    names = {name for name in os.listdir(directory) if is_block_file(name)}
    stems = {name.rsplit(".", 1)[0] for name in names if name.endswith((".json", ".bin"))}
    if len(stems) != 1:
        raise ValueError("Missing or ambiguous repeated block index")
    stem = stems.pop()
    digest = hashlib.sha256()
    data = {}
    for ext, limit in _LIMITS.items():
        if ext == "json":
            limit = _V4_JSON_LIMIT
        elif ext == "csv":
            version = data["meta"].get("version")
            if version == 4:
                continue
            if version == 3:
                limit = _V3_CSV_LIMIT
        path = Path(directory) / (stem + "." + ext)
        if path.is_symlink() or not path.is_file():
            raise ValueError("Missing repeated block input")
        size = path.stat().st_size
        if size > limit:
            raise ValueError("Oversized repeated block input")
        with path.open("rb") as src:
            raw = src.read(size + 1)
        if len(raw) != size:
            raise ValueError("Changing repeated block input")
        digest.update(ext.encode("ascii") + len(raw).to_bytes(8, "little"))
        digest.update(raw)
        if ext == "json":
            meta = json.loads(raw)
            if not isinstance(meta, dict) or (size > _LIMITS["json"] and meta.get("version") != 4):
                raise ValueError("Invalid repeated block metadata")
            if stem != "repeated_blocks" and meta.get("version") != 4:
                raise ValueError("Numbered block indexes require version 4")
            data["meta"] = meta
        data[ext] = raw
    return digest.hexdigest(), data


def content_digest(directory):
    """Return a bounded content fingerprint for resume checks."""
    if not present(directory):
        return None
    try:
        return _read(directory)[0]
    except (OSError, ValueError, RecursionError):
        return "invalid"


def _address(value):
    return value if type(value) is int else int(str(value), 16)


def _observed_images(images):
    """Image logs may be truncated or omit the Pin ID. Never infer an ID.

    A base can be reused following an unload. Only unique observations can
    constrain a mapped span. Anonymous PCs have no associated image.
    """
    by_base = {}
    main_bases = set()
    for image in images:
        if not isinstance(image, dict):
            raise ValueError("Invalid repeated block image")
        if image.get("low") is None:
            continue
        base = _address(image["low"])
        if image.get("main"):
            main_bases.add(base)
        if base in by_base and by_base[base] != image:
            by_base[base] = None
        else:
            by_base[base] = image
    return by_base, main_bases


def _image_limit(block, observed, bits):
    high = (1 << bits) - 1
    if block.image_id == 0:
        if block.image_base or block.main:
            raise ValueError("Anonymous block must use absolute addresses")
        return high
    if block.image_id >= 2**64 or not 0 < block.image_base <= high:
        raise ValueError("Invalid mapped block identity")
    by_base, main_bases = observed
    if block.main and main_bases and block.image_base not in main_bases:
        raise ValueError("Inconsistent main image base")
    image = by_base.get(block.image_base)
    if image is not None:
        # API hook eligibility does not determine block coverage.
        declared = image.get("bitness") or image.get("image_bitness")
        if ((image.get("main") is not None and bool(image["main"]) != block.main)
                or (declared and str(declared) != str(bits))):
            raise ValueError("Inconsistent repeated block image")
        if image.get("high") is not None:
            high = min(high, _address(image["high"]))
    return high


def _index_rows(meta, data):
    if meta["version"] == 4:
        rows = meta.get("rows")
        if (meta.get("columns") != _COLUMNS or not isinstance(rows, list)
                or len(rows) != meta["blocks"]):
            raise ValueError("Invalid embedded repeated block index")
        for fields in rows:
            if (not isinstance(fields, list) or len(fields) != len(_COLUMNS)
                    or any(type(n) is not int or not 0 <= n < 2**64 for n in fields)):
                raise ValueError("Invalid embedded repeated block row")
            yield fields
        return

    raw = data["csv"]
    if raw.count(b"\n") > _MAX_BLOCKS + 1 or raw.count(b"\r") > _MAX_BLOCKS + 1:
        raise ValueError("Too many repeated block rows")
    lines = raw.splitlines()
    header = _V3_HEADER if meta["version"] == 3 else _HEADER
    if not lines or lines[0] != header or len(lines) != meta["blocks"] + 1:
        raise ValueError("Invalid repeated block index")
    for line in lines[1:]:
        fields = line.split(b",")
        if len(fields) != (8 if meta["version"] == 3 else 5) or any(
                len(f) > 20 or not f.isdigit() for f in fields):
            raise ValueError("Invalid repeated block row")
        yield list(map(int, fields))


def _validate(data, images, bitness):
    meta = data["meta"].copy() if "meta" in data else json.loads(data["json"])
    multi = isinstance(meta, dict) and meta.get("version") in (3, 4)
    numbers = ("version", "minimum", "matched", "rejected", "omitted", "blocks", "bytes")
    numbers += ("bitness", "regions") if multi else ("image_base",)
    if (not isinstance(meta, dict) or meta.get("complete") is not True
            or any(type(meta.get(n)) is not int or meta[n] < 0 for n in numbers)
            or meta["version"] not in (1, 2, 3, 4) or meta["minimum"] < 2
            or not meta["blocks"] <= meta["matched"] <= _MAX_BLOCKS
            or meta["bytes"] != len(data["bin"]) or meta["bytes"] > _LIMITS["bin"]):
        raise ValueError("Invalid or incomplete repeated block summary")

    if multi:
        bits = meta["bitness"]
        if ("image_base" in meta or bits not in (32, 64) or bitness not in (None, bits)
                or meta["blocks"] + meta["rejected"] > meta["matched"]
                or any(meta[n] >= 2**64 for n in numbers)
                or (meta["version"] == 3 and len(data["csv"]) > _V3_CSV_LIMIT)):
            raise ValueError("Invalid multi-image block summary")
        observed = _observed_images(images)
    else:
        base = meta["image_base"]
        high = 0xffffffff
        if (not 0 < base <= high or bitness not in (None, 32)
                or meta["omitted"] or meta["rejected"] > _MAX_BLOCKS):
            raise ValueError("Expected a complete x86 image")
        for image in images:
            if not isinstance(image, dict):
                raise ValueError("Invalid repeated block image")
            if not image.get("main"):
                continue
            bits = image.get("bitness") or image.get("image_bitness")
            if _address(image["low"]) != base or (bits and str(bits) != "32"):
                raise ValueError("Inconsistent repeated block image")
            high = min(high, _address(image["high"]))

    # Bound the number of allocated rows before splitting a malformed file.
    spans, cursor, last = [], 0, None
    merged = meta["version"] >= 2
    regions = logical = 0
    code = memoryview(data["bin"])
    # Packed spans may overlap. Track the rightmost end within each image.
    for fields in _index_rows(meta, data):
        rva, size, count, entries, offset = fields[-5:]
        if multi:
            ident, base, main = fields[:3]
            if main not in (0, 1) or (not ident and not rva):
                raise ValueError("Invalid main flag or anonymous address")
            block = ImageSpan(ident, base, bool(main), rva, size, count, entries, offset)
            if not last or ident != last.image_id:
                if last and ident < last.image_id:
                    raise ValueError("Unsorted image IDs")
                # Reset address bounds at image boundaries and retain the packed cursor.
                last = None
                high = _image_limit(block, observed, bits)
            elif base != last.image_base or block.main != last.main:
                raise ValueError("Changed identity within image")
        else:
            block = Span(rva, size, count, entries, offset)
        right = last.rva + last.size if last else 0
        expected = cursor - max(0, right - rva) if merged else cursor
        logical += size
        if (offset != expected or offset + size > len(code) or logical > _LIMITS["bin"]
                or base + rva + size - 1 > high
                or not 0 < count <= size <= 15 * count
                or not meta["minimum"] <= entries < 2**64
                or (last and (rva, size) <= (spans[-1].rva, spans[-1].size))):
            raise ValueError("Invalid repeated block span or count")
        if not last or rva > right:
            regions += 1
        if last and not merged:
            overlap = min(size, last.rva + last.size - rva)
            start = last.offset + rva - last.rva
            if overlap > 0 and code[offset:offset+overlap] != code[start:start+overlap]:
                raise ValueError("Conflicting repeated block bytes")
        if not last or rva + size > right:
            last = block
        spans.append(block)
        cursor = max(cursor, offset + size)
    if cursor != len(code):
        raise ValueError("Unused repeated block bytes")
    if merged and (type(meta.get("regions")) is not int or meta["regions"] != regions):
        raise ValueError("Inconsistent merged region count")
    meta.pop("rows", None)
    meta.pop("columns", None)
    meta.update(regions=regions, logical_bytes=logical)
    return meta, spans


def _image_roles(spans, images, roles_path):
    """Recover a role only from an unambiguous image observation.

    A missing log or a reused base is not evidence that a DLL is the main
    executable. The collector has already applied its system-image policy.
    """
    from . import loop_classifier

    by_base, _ = _observed_images(images)
    roles = loop_classifier.load_dll_roles(
        roles_path or Path(__file__).resolve().parents[3] / "assets" / "dll_roles.json")
    result = {}
    for span in spans:
        if span.image_id in result:
            continue
        image = by_base.get(span.image_base) if span.image_id else None
        _, role = loop_classifier.resolve_role(
            (image or {}).get("path") or "", "", roles, main=span.main)
        result[span.image_id] = role
    return result


def analyze(directory, images=(), bitness=None, *, patterns_path=None, catalogs=None,
            roles_path=None, loops=None):
    if not present(directory):
        return None
    digest = "invalid"
    try:
        digest, data = _read(directory)
        images = tuple(images)
        meta, spans = _validate(data, images, bitness)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        reason = "Incomplete or inconsistent repeated block input"
        return dict(status="invalid", reason=reason, content_sha256=digest, blocks=0, sites=[])

    from . import block_rules, loop_classifier, variant_analysis
    from .calls import leaf_calls
    base, bits = meta.get("image_base", 0), meta.get("bitness", 32) if meta["version"] >= 3 else 32
    roles = {}
    active = spans
    if meta["version"] >= 3:
        roles = _image_roles(spans, images, roles_path)
        active = [s for s in spans if loop_classifier.structural_role(roles[s.image_id])]
    if loops and bits == 32 and not meta.get("omitted"):
        leaf_calls.attach(loops, images, active if meta["version"] >= 3 else (), data["bin"])
    complete = meta["version"] >= 3 and not meta.get("omitted")
    rules = block_rules.scan(base, active, data["bin"], patterns_path, catalogs, bitness=bits,
                             image_roles=roles, complete_image=complete)
    sites, skipped = variant_analysis.chains(base, active, data["bin"], bits, rules["rules"], roles)
    if bits == 32 and complete:
        from .calls import call_paths
        call_paths.extend(rules, active, data["bin"], roles)
    extra = {}
    if meta["version"] >= 3:
        extra = dict(bitness=bits, omitted=meta["omitted"])
        if len(spans) != len(active):
            extra["excluded_by_role"] = len(spans) - len(active)
        skipped = len(active) - rules["scanned"]
    return dict(status="limited" if meta["omitted"] else "ok",
                content_sha256=digest, blocks=len(spans),
                version=meta["version"], regions=meta["regions"],
                logical_bytes=meta["logical_bytes"],
                minimum=meta["minimum"], code_bytes=meta["bytes"],
                rejected=meta["rejected"], skipped=skipped, sites=sites, **extra, **rules)
