"""Accept cumulative I/O checkpoints or aggregate legacy event rows.

Each event row is shaped:
    {"event":"io_api","thread_id":...,"api":"NtCreateFile",
     "dll":"ntdll.dll","group":"file_io","kind":"out",
     "loop_id":31,"loop_header":"...","loop_backedge":"...",
     "args":["0x...","0x...","0x...","0x..."]}

`args` are raw register values; the new PinTool does not dereference
them, so this module never tries to interpret pointers. The buckets here
are what we *can* trust.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re


_CHECKPOINT = re.compile(r"io_summary_([0-9]+)\.jsonl")
_MAX_BYTES = 1 << 20
_U64 = 2**64 - 1


def _decode_checkpoint(raw: bytes, seq: int) -> tuple[dict, bool]:
    if len(raw) > _MAX_BYTES or not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise ValueError("Incomplete I/O checkpoint")
    data = json.loads(raw.decode("utf-8"))
    if (not isinstance(data, dict) or type(data.get("version")) is not int
            or data["version"] != 1 or type(data.get("seq")) is not int
            or data["seq"] != seq or seq < 1 or type(data.get("final")) is not bool
            or type(data.get("total_events")) is not int or not isinstance(data.get("counts"), list)
            or not 0 <= data["total_events"] <= _U64):
        raise ValueError("Invalid I/O checkpoint")
    counters = {k: Counter() for k in ("group", "kind", "api")}
    total = 0
    for item in data["counts"]:
        if (not isinstance(item, dict) or set(item) != {"group", "kind", "api", "count"}
                or type(item["count"]) is not int or not 0 < item["count"] <= _U64
                or not all(isinstance(item[k], str) for k in counters)):
            raise ValueError("Invalid I/O counter")
        total += item["count"]
        for field, counter in counters.items():
            counter[item[field] or "?"] += item["count"]
    if total != data["total_events"]:
        raise ValueError("Inconsistent I/O counter sum")
    # Aggregated I/O carries no loop or DLL attribution.
    counts = {"by_" + k: dict(v.most_common()) for k, v in counters.items()}
    counts["by_dll"] = {"?": total} if total else {}
    return dict(total_events=total, **counts, per_loop={}, orphan_count=total,
                orphan_breakdown={k: v.copy() for k, v in counts.items()}), data["final"]


def read_checkpoint(directory) -> tuple[dict | None, dict | None]:
    """Read one self-contained cumulative snapshot, newest sequence first.

    Partial captures remain usable but cannot pass as complete measurements.
    A stream with no valid snapshot must never masquerade as zero activity.
    """
    paths = {}
    root = Path(directory)
    for path in root.glob("io_summary_*.jsonl"):
        match = _CHECKPOINT.fullmatch(path.name)
        if match:
            seq = int(match[1])
            if seq in paths:
                raise ValueError("Ambiguous I/O checkpoint sequence")
            paths[seq] = path
    if not paths:
        return None, None
    if any(re.fullmatch(r"io_events_[0-9]+\.jsonl", p.name) for p in root.glob("io_events_*.jsonl")):
        raise ValueError("Mixed raw and cumulative I/O input")
    for invalid, seq in enumerate(sorted(paths, reverse=True)):
        path = paths[seq]
        if path.is_symlink() or not path.is_file():
            raise ValueError("Unexpected I/O checkpoint path")
        try:
            with path.open("rb") as fh:
                raw = fh.read(_MAX_BYTES + 1)
            summary, final = _decode_checkpoint(raw, seq)
        except (OSError, ValueError, RecursionError):
            continue
        partial = not final or invalid > 0
        return summary, dict(format="io_summary_v1", seq=seq, partial=partial,
                             invalid_newer=invalid, content_sha256=hashlib.sha256(raw).hexdigest(),
                             limit_reached=partial, row_limit_reached=False,
                             skipped_chunks=0, unread_chunks=0, rows_dropped=0)
    raise ValueError("No valid I/O checkpoint")


def summarize(io_events: list[dict]) -> dict:
    """Cross-loop totals + per-loop per-group counts.

    Returns:
        {
          "total_events": N,
          "by_group":     {file_io: ..., dir_io: ..., mmap_io: ..., handle_io: ...},
          "by_kind":      {in: ..., out: ...},
          "by_api":       {"NtCreateFile": ..., ...},
          "by_dll":       {"ntdll.dll": ..., ...},
          # sync docstring to actual emission - per_loop entries also include by_kind and by_dll
          "per_loop":     {loop_id: {"total": N,
                                     "by_group": {...},
                                     "by_api":   {...},
                                     "by_kind":  {...},
                                     "by_dll":   {...}}},
          "orphan_count": N        (events with loop_id == null)
        }
    """
    by_group: Counter = Counter()
    by_kind:  Counter = Counter()
    by_api:   Counter = Counter()
    by_dll:   Counter = Counter()
    per_loop: dict = defaultdict(lambda: {
        "total": 0,
        "by_group": Counter(),
        "by_api":   Counter(),
        "by_kind":  Counter(),
        "by_dll":   Counter(),
    })
    orphan = 0

    # Account for events without a loop ID in each breakdown.
    orphan_by_group: Counter = Counter()
    orphan_by_kind:  Counter = Counter()
    orphan_by_api:   Counter = Counter()
    orphan_by_dll:   Counter = Counter()

    for ev in io_events:
        grp  = ev.get("group") or "?"
        kind = ev.get("kind")  or "?"
        api  = ev.get("api")   or "?"
        dll  = ev.get("dll")   or "?"
        by_group[grp] += 1
        by_kind[kind] += 1
        by_api[api]   += 1
        by_dll[dll]   += 1

        lid = ev.get("loop_id")
        if lid is None:
            orphan += 1
            orphan_by_group[grp] += 1
            orphan_by_kind[kind] += 1
            orphan_by_api[api]   += 1
            orphan_by_dll[dll]   += 1
            continue
        slot = per_loop[lid]
        slot["total"] += 1
        slot["by_group"][grp] += 1
        slot["by_api"][api]   += 1
        slot["by_kind"][kind] += 1
        slot["by_dll"][dll]   += 1

    return {
        "total_events": len(io_events),
        "by_group":     dict(by_group.most_common()),
        "by_kind":      dict(by_kind.most_common()),
        "by_api":       dict(by_api.most_common()),
        "by_dll":       dict(by_dll.most_common()),
        "per_loop": {
            lid: {
                "total":    slot["total"],
                "by_group": dict(slot["by_group"].most_common()),
                "by_api":   dict(slot["by_api"].most_common()),
                "by_kind":  dict(slot["by_kind"].most_common()),
                "by_dll":   dict(slot["by_dll"].most_common()),
            }
            for lid, slot in per_loop.items()
        },
        "orphan_count": orphan,
        "orphan_breakdown": {
            "by_group": dict(orphan_by_group.most_common()),
            "by_kind":  dict(orphan_by_kind.most_common()),
            "by_api":   dict(orphan_by_api.most_common()),
            "by_dll":   dict(orphan_by_dll.most_common()),
        },
    }


