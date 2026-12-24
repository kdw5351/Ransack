"""Read every artifact a Ransack PinTool run drops into `-out_dir`.

Tool outputs (see Ransack/onVM/README.md).  Unified `<name>_<N>.<ext>`
naming everywhere; everything lives flat at the top of -out_dir:

    loaded_dlls.json                       - DLL summary (one-shot)
    loop_events.jsonl                      - one row per captured loop
                                             (one-shot at end-of-run)
    loop_<N>.json                          - per-loop control-flow meta
    loop_<N>.bin                           - per-loop body bytes
    io_events_<N>.jsonl                    - legacy chunked I/O API events
    io_summary_<N>.jsonl                   - cumulative I/O checkpoints
    crypto_events_<N>.jsonl                - chunked crypto API events
    key_residue_snapshots_<N>.jsonl        - chunked key-birth index
    crypto_<N>.bin                         - key-birth memory snapshot
    images_<N>.jsonl                       - chunked image-load rows
    ransomflow_done.json                   - runtime + peak working set

This module returns a single `TraceBundle` dict the rest of the pipeline
can rely on without re-touching the filesystem.
"""
from __future__ import annotations

import json
import os
import re

from .common import io_summary
from .key_flow import crypto_summary
from .key_flow.handle_lifetime import has_effect


def _read_json(path: str):
    # Treat incomplete metadata as missing.
    if not os.path.isfile(path):
        return None
    try:
        # Keep readable fields when paths contain invalid UTF-8.
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            txt = f.read().strip()
            if not txt:
                return None
            return json.loads(txt)
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return None


def _invalid_constant(value):
    raise ValueError("Non-finite JSON number")


_INVALID_UTF8 = re.compile(r"[\udc80-\udcff]")


def _jsonl_rows(path, issues):
    """Preserve usable objects and count bad records without logging payloads."""
    decoder = json.JSONDecoder(parse_constant=_invalid_constant)
    with open(path, encoding="utf-8-sig", errors="surrogateescape") as f:
        for line in f:
            if not line.isascii() and _INVALID_UTF8.search(line):
                issues["invalid_utf8_rows"] += 1
                line = line.encode("utf-8", errors="surrogateescape").decode("utf-8", errors="replace")
            line = line.strip()
            if not line:
                continue
            try:
                row = decoder.decode(line)
            except (ValueError, RecursionError):
                issues["malformed_rows"] += 1
                continue
            if not isinstance(row, dict):
                issues["non_object_rows"] += 1
            elif row.get("_truncated"):
                issues["truncated_rows"] += 1
            else:
                yield row


def _read_stream(paths, base, stream_limits, *, max_chunks, max_rows):
    issues = dict(malformed_rows=0, non_object_rows=0, truncated_rows=0, invalid_utf8_rows=0)
    rows = []
    opened = dropped = 0
    for path in paths:
        if opened >= max_chunks or (max_rows is not None and len(rows) >= max_rows):
            break
        opened += 1
        for row in _jsonl_rows(path, issues):
            if max_rows is not None and len(rows) >= max_rows:
                dropped += 1
            else:
                rows.append(row)
    if stream_limits is not None:
        at_cap = max_rows is not None and len(rows) >= max_rows
        unread = len(paths) - opened
        # Reaching an exact row cap alone does not prove loss.
        stream_limits[base] = {
            "limit_reached": at_cap or len(paths) > max_chunks,
            "row_limit_reached": at_cap,
            "skipped_chunks": max(0, len(paths) - max_chunks),
            "unread_chunks": unread,
            "rows_dropped": dropped,
            "partial": bool(unread or dropped or any(issues.values())),
            **issues,
        }
    return rows


def _read_jsonl(path: str, *, stream_limits: dict | None = None) -> list[dict]:
    if not os.path.isfile(path):
        return []
    base = os.path.splitext(os.path.basename(path))[0]
    return _read_stream([path], base, stream_limits, max_chunks=1, max_rows=None)


_CHUNK_FILE_RE = re.compile(r"^(?P<base>.+)_(?P<n>\d+)\.jsonl$")


def _read_jsonl_chunks(trace_dir: str, base: str,
                        max_chunks: int = 2000,
                        max_rows: int = 1_000_000, *,
                        stream_limits: dict | None = None) -> list[dict]:
    """Concatenate every `<base>_<N>.jsonl` chunk under `trace_dir` in
    ascending N order.  Returns [] when none exist (so callers can still
    iterate without guarding).

    Guard: some ransomware floods file I/O, so the PinTool
    emits tens of thousands of 128KB chunks (trace_Clay/BlackOut had ~45-50k
    io_events chunks). Reading them all OOMs/freezes the host. We cap at
    `max_chunks` files and `max_rows` accumulated rows. Record any limit
    separately from the events. An exact row-cap hit alone cannot prove
    data loss. Count dropped rows only within chunks we actually opened.
    """
    pairs: list[tuple[int, str]] = []
    for name in os.listdir(trace_dir) if os.path.isdir(trace_dir) else ():
        m = _CHUNK_FILE_RE.match(name)
        if not m:
            continue
        if m.group("base") != base:
            continue
        try:
            n = int(m.group("n"))
        except ValueError:
            continue
        pairs.append((n, os.path.join(trace_dir, name)))
    pairs.sort(key=lambda p: p[0])
    return _read_stream([path for _, path in pairs], base, stream_limits,
                        max_chunks=max_chunks, max_rows=max_rows)


def read_io_checkpoint(trace_dir, *, done=None):
    if done is None:
        done = _read_json(os.path.join(trace_dir, "ransomflow_done.json")) or {}
    summary, limits = io_summary.read_checkpoint(trace_dir)
    if "io_summary_version" in done:
        version = done["io_summary_version"]
        if type(version) is not int or version != 1:
            raise ValueError("Unsupported I/O summary version")
        if summary is None:
            raise ValueError("Missing promised I/O summary")
        if done.get("io_summary_final") is not True:
            limits.update(partial=True, limit_reached=True)
    return summary, limits


def read_io(trace_dir, stream_limits, *, done=None):
    """Return legacy rows or a precomputed summary, never both."""
    summary, limits = read_io_checkpoint(trace_dir, done=done)
    if summary is not None:
        stream_limits["io_events"] = limits
        return [], summary
    return _read_jsonl_chunks(trace_dir, "io_events", stream_limits=stream_limits), None


def _hex_int(v) -> int:
    """Read Pin HexAddr fields. Even digit-only strings are hexadecimal.

    JSON integers are already numeric. Keep zero as the missing/invalid
    address sentinel and do not apply this conversion to decimal counters.
    """
    if type(v) is int:
        return v if 0 <= v <= 0xffffffffffffffff else 0
    if not isinstance(v, str):
        return 0
    s = v.strip()
    if not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", s):
        return 0
    return int(s, 16)


_LOOP_FILE_RE = re.compile(r"^loop_(\d+)\.json$")


def discover_loop_metas(trace_dir: str) -> dict[int, str]:
    """Map loop_id -> absolute meta path. Keeps loops the trace dropped on
    disk even if loop_events.jsonl is truncated or missing."""
    out: dict[int, str] = {}
    if not os.path.isdir(trace_dir):
        return out
    for name in os.listdir(trace_dir):
        m = _LOOP_FILE_RE.match(name)
        if m:
            out[int(m.group(1))] = os.path.join(trace_dir, name)
    return out


def _check_snapshot_channel(trace_dir, name, prefix):
    """A reduced run may reference only its own direct snapshot files."""
    if name is None or name == "":
        return
    if (not isinstance(name, str) or not re.fullmatch(prefix + r"_[0-9]+\.bin", name)
            or os.path.islink(os.path.join(trace_dir, name))):
        raise ValueError(f"Invalid {prefix} snapshot reference for ablation")


def load_loop(trace_dir: str, loop_id: int, meta_path: str, *, isolated=False) -> dict:
    meta = _read_json(meta_path)
    if not isinstance(meta, dict) or not meta:
        meta = {"snapshot_issue": "invalid_metadata"}
    meta.setdefault("loop_id", loop_id)
    snap_name = meta.get("snapshot_file") or f"loop_{loop_id}.bin"
    if isolated:
        _check_snapshot_channel(trace_dir, snap_name, "loop")
        # Addressed calls describe code structure. Do not retain API names.
        for ref in meta.get("control_transfer_refs") or ():
            if isinstance(ref, dict):
                ref.pop("target_symbol", None)
    if not isinstance(snap_name, str) or "\x00" in snap_name:
        meta["snapshot_issue"] = "invalid_snapshot_name"
        snap_name = f"loop_{loop_id}.bin"
    snap_path = os.path.join(trace_dir, snap_name)
    snap_bytes = b""
    if os.path.isfile(snap_path):
        with open(snap_path, "rb") as f:
            snap_bytes = f.read()
    meta["_snapshot_path"] = snap_path
    meta["header_int"]   = _hex_int(meta.get("header"))
    meta["backedge_int"] = _hex_int(meta.get("backedge"))
    meta["loop_end_int"] = _hex_int(meta.get("loop_end"))
    # Keep metadata for diagnostics but withhold inconsistent bytes.
    meta["snapshot_actual_bytes"] = len(snap_bytes)
    meta["snapshot_issue"] = meta.get("snapshot_issue") or _snapshot_issue(meta, len(snap_bytes))
    meta["_snapshot_bytes"] = b"" if meta["snapshot_issue"] else snap_bytes
    return meta


def _counter(value) -> int | None:
    """IDs and counts are decimal even when Pin writes addresses in hex."""
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        value = int(value)
    return value if type(value) is int and 0 <= value <= 0xffffffffffffffff else None


def snapshot_status(loop: dict) -> str:
    """Keep failed capture attempts separate from the measured loop population."""
    if loop.get("snapshot_written") is False or loop.get("snapshot_complete") is False:
        return "incomplete"
    return "invalid" if loop.get("snapshot_issue") else "valid"


def _snapshot_issue(meta: dict, actual: int) -> str:
    """Check independently declared byte counts and the half-open address range."""
    problems = []
    if not actual:
        problems.append("empty_snapshot")
    if meta.get("snapshot_written") is False:
        problems.append("snapshot_not_written")
    if meta.get("snapshot_complete") is False:
        problems.append("partial_snapshot")
    for field in ("snapshot_bytes", "range_size"):
        if field in meta and _counter(meta[field]) != actual:
            problems.append(field + "_mismatch")
    start, end = meta["header_int"], meta["loop_end_int"]
    if "header" in meta and "loop_end" in meta:
        if not 0 < start < end or end - start != actual:
            problems.append("address_range_mismatch")
    if start and actual and "backedge" in meta:
        if not start <= meta["backedge_int"] < start + actual:
            problems.append("backedge_out_of_range")
    return ",".join(problems)


def legacy_images(events):
    """Project only module metadata from older traces without an image stream."""
    fields = ("path", "low", "high", "main", "bitness", "image_bitness")
    return [{k: event[k] for k in fields if k in event}
            for event in events if event.get("ev") == "img"
            and isinstance(event.get("path"), str) and event["path"]]


def _process_bitness(info: dict, images: list[dict]) -> tuple[int, str] | None:
    """Identify a process from its own metadata and loaded Windows images.

    A low main-image base does not imply x86. A random DLL with a high
    address is also insufficient to decide the mode of a low-address loop.
    """
    for field in ("bitness", "image_bitness", "process_bitness"):
        bits = _counter(info.get(field))
        if bits in (32, 64):
            return bits, "proc_info." + field
    main_modes = set()
    system_modes = set()
    for image in images:
        if not isinstance(image, dict):
            continue
        low = _hex_int(image.get("low"))
        if image.get("main") in (True, 1):
            bits = _counter(image.get("bitness")) or _counter(image.get("image_bitness"))
            if bits in (32, 64):
                main_modes.add((bits, "main_image.bitness"))
            elif low > 0xffffffff:
                main_modes.add((64, "main_image.high_va"))
        path = str(image.get("path") or "").replace("\\", "/").lower()
        if path.endswith("/system32/ntdll.dll") and low > 0xffffffff:
            system_modes.add((64, "ntdll.high_va"))
        elif path.endswith("/syswow64/ntdll.dll") and 0 < low <= 0xffffffff:
            system_modes.add((32, "ntdll.syswow64"))
    choices = main_modes or system_modes
    if len({bits for bits, _ in choices}) == 1:
        return min(choices)
    return None


def _merge_loop_summaries(loops: dict[int, dict], events: list[dict],
                          pid: int | None = None) -> None:
    """Join only unambiguous summaries for the same capture and address range."""
    matches: dict[int, dict | None] = {}
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if pid is not None and "pid" in ev and _counter(ev["pid"]) != pid:
            continue
        lid = _counter(ev.get("loop_id"))
        if lid is None or lid not in loops:
            continue
        loop = loops[lid]
        if _counter(loop.get("loop_id")) != lid:
            continue
        start, end = loop["header_int"], loop["loop_end_int"]
        if not 0 < start < end:
            continue
        if (_hex_int(ev.get("header")), _hex_int(ev.get("loop_end"))) != (start, end):
            continue
        if "backedge" in ev and "backedge" in loop:
            if not loop["backedge_int"] or _hex_int(ev["backedge"]) != loop["backedge_int"]:
                continue
        if any(_counter(ev[k]) != _counter(loop[k]) for k in ("thread_id", "pin_thread_id")
               if k in ev and k in loop):
            continue
        # Conflicting rows must not make the result depend on input order.
        if lid in matches and matches[lid] != ev:
            matches[lid] = None
        else:
            matches[lid] = ev

    for lid, ev in matches.items():
        if ev is None:
            continue
        loop = loops[lid]
        capture = _counter(loop.get("iteration_at_capture"))
        if "capture_iteration" in ev:
            source_capture = _counter(ev["capture_iteration"])
            if source_capture is None or (capture is not None and source_capture != capture):
                continue
            capture = source_capture
        reported = _counter(ev.get("total_iterations"))
        legacy = _counter(ev.get("iterations"))
        if reported is not None:
            # The initial total can still equal the count at capture.
            loop["reported_total_iterations"] = reported
            if (capture is not None and reported >= capture
                    and (ev.get("iterations_final") is True or
                         ("iterations_final" not in ev and reported > capture))):
                loop["final_iterations"] = reported
        elif legacy is not None and (capture is None or legacy >= capture):
            loop["final_iterations"] = legacy
        threads = _counter(ev.get("thread_count"))
        if threads is not None:
            loop["thread_count_seen"] = threads


def _module_summary(legacy, images, source):
    """Prefer an explicit legacy summary. Count distinct Windows DLL paths per PID."""
    if legacy.get("dlls") or _counter(legacy.get("dll_count")):
        entries = legacy.get("dlls") or []
        return entries, legacy.get("dll_count") or len(entries), "loaded_dlls"
    dlls = {}
    for row in images:
        path = row.get("path")
        if row.get("main") or not isinstance(path, str) or not path.lower().endswith(".dll"):
            continue
        norm = path.replace("\\", "/")
        record = dlls.setdefault(norm.casefold(), {"path": path, "base_name": norm.rsplit("/", 1)[-1]})
        if isinstance(row.get("crypto"), bool):
            record["crypto"] = row["crypto"] or record.get("crypto", False)
    if images:
        return list(dlls.values()), len(dlls), source
    if legacy.get("dlls") == [] or _counter(legacy.get("dll_count")) == 0:
        return [], 0, "loaded_dlls"
    return [], None, "unavailable"


def load_bundle(trace_dir: str, *, include_loops=True, include_key_flow=True) -> dict:
    """Keep process metadata and file activity common to both analysis axes."""
    trace_dir = os.path.abspath(trace_dir)
    if not os.path.isdir(trace_dir):
        raise FileNotFoundError(trace_dir)

    loaded_dlls = _read_json(os.path.join(trace_dir, "loaded_dlls.json")) or {}
    # Loop summaries use one file. Event streams use numbered chunks.
    stream_limits = {}
    loop_events = (_read_jsonl(os.path.join(trace_dir, "loop_events.jsonl"),
                               stream_limits=stream_limits) if include_loops else [])
    done = _read_json(os.path.join(trace_dir, "ransomflow_done.json")) or {}
    io_events, io_counts = read_io(trace_dir, stream_limits, done=done)
    if io_counts is None and not (include_loops and include_key_flow):
        # Match cumulative I/O checkpoints even on legacy event streams.
        for row in io_events:
            row.pop("loop_id", None)
        io_counts = io_summary.summarize(io_events)
        io_events = []
    crypto_events, keybirth_snaps = [], []
    if include_key_flow:
        crypto_events = _read_jsonl_chunks(trace_dir, "crypto_events", stream_limits=stream_limits)
        snapshots = _read_jsonl_chunks(trace_dir, "key_residue_snapshots", stream_limits=stream_limits)
        keybirth_snaps = [crypto_summary.canonical_event(row) for row in snapshots if has_effect(row)]
        crypto_events = crypto_summary.normalize_events(crypto_events)
        if not include_loops:
            for row in keybirth_snaps:
                _check_snapshot_channel(trace_dir, row.get("snapshot_file"), "crypto")
            for events in (crypto_events, keybirth_snaps):
                for event in events:
                    for field in tuple(event):
                        if field.startswith("loop_"):
                            del event[field]
    images         = _read_jsonl_chunks(trace_dir, "images", stream_limits=stream_limits)
    image_source = "images" if images else "legacy_images"
    if not images:
        # Old collectors multiplex image records with API rows. Retain only
        # the fields used for module boundaries and instruction decoding.
        images = legacy_images(crypto_events if include_key_flow else
                               _read_jsonl_chunks(trace_dir, "crypto_events"))
    dlls, dll_count, dll_source = _module_summary(loaded_dlls, images, image_source)

    # Read process metadata from either a trace root or a single PID directory.
    proc_infos: dict[str, dict] = {}
    direct_pi = None
    if os.path.isdir(trace_dir):
        direct_pi_path = os.path.join(trace_dir, "proc_info.json")
        direct_pi = _read_json(direct_pi_path)
        if direct_pi:
            # Prefer the recorded PID over the directory name.
            embedded_pid = direct_pi.get("pid") or direct_pi.get("PID")
            if embedded_pid is not None:
                key = f"proc_{embedded_pid}"
            else:
                key = os.path.basename(os.path.normpath(trace_dir)) or "proc_self"
            proc_infos[key] = direct_pi
        for entry in os.listdir(trace_dir):
            if not entry.startswith("proc_"):
                continue
            pi_path = os.path.join(trace_dir, entry, "proc_info.json")
            pi = _read_json(pi_path)
            if pi:
                proc_infos[entry] = pi
    main_exe_from_proc = None
    for pi in proc_infos.values():
        img = pi.get("image")
        if img:
            main_exe_from_proc = img
            break
    if not main_exe_from_proc:
        main_exe_from_proc = done.get("image")

    metas_by_id = discover_loop_metas(trace_dir) if include_loops else {}
    # Infer bitness only from the process that owns the snapshots.
    mode = _process_bitness(direct_pi or {}, images) if metas_by_id else None
    loops: dict[int, dict] = {}
    for lid, path in metas_by_id.items():
        loops[lid] = load_loop(trace_dir, lid, path, isolated=not include_key_flow)
        if mode:
            loops[lid]["_process_bitness"], loops[lid]["_bitness_source"] = mode

    if include_loops:
        proc = re.fullmatch(r"proc_(\d+)", os.path.basename(trace_dir))
        _merge_loop_summaries(loops, loop_events, int(proc[1]) if proc else _counter(done.get("pid")))

    return {
        "trace_dir":      trace_dir,
        "main_exe":       loaded_dlls.get("main_exe") or main_exe_from_proc,
        "dlls":           dlls,
        "dll_count":      dll_count,
        "dll_source":     dll_source,
        "images":         images,
        "proc_infos":     proc_infos,
        "loops":          loops,
        "loop_events":    loop_events,
        "io_events":      io_events,
        **({"io_summary": io_counts} if io_counts is not None else {}),
        "crypto_events":  crypto_events,
        "keybirth_snapshots": keybirth_snaps,
        "stream_limits": stream_limits,
        "runtime_seconds":         done.get("runtime_seconds"),
        "peak_working_set_bytes":  done.get("peak_working_set_bytes"),
    }


