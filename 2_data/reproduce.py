"""Extract archived observations and reproduce the benchmark tables offline."""

import argparse
import csv
import hashlib
import io
import json
import os
import re
import zipfile
from collections import Counter, defaultdict
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

ROOT = Path(__file__).resolve().parent
COMPARE = ROOT / "compare"
CASES = ROOT / "case_review"
TRACE = ROOT / "ransack_ground_truth"
MANIFEST = ROOT / "ground_truth" / "manifest"

TOOLS = ("YARA-X", "capa", "PayBreak", "CipherTrace", "RANSACK")
TIMES = ("yara_s", "capa_s", "pb_s", "ct_s", "ransack_s")
KEY_TOOLS = ("PayBreak", "RANSACK")
CHANGES = {
    "UPX": {"upx"},
    "Control flow": {"structural"},
    "No inlining": {"noinline"},
    "Function split": {"parts", "round"},
}
# Group the names reported by individual runs at the family level used in the paper.
ALIASES = {
    "CHACHA": "ChaCha", "XCHACHA20": "ChaCha", "SALSA": "Salsa20",
    "XSALSA20": "Salsa20", "XTEA": "TEA", "XXTEA": "TEA", "DESX": "DES",
}


def tool_folder(tool, run):
    # Two modes can share one executable, so do not split the run ID on underscores.
    return COMPARE / tool / f"{run['condition']}_{Path(run['exe']).stem}"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source(path):
    return Path(os.path.relpath(path, COMPARE)).as_posix() if path else ""


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def read_json(path):
    return json.loads(path.read_bytes(), parse_float=Decimal)


def select(items, field, run, *, optional=False):
    matches = [item for item in items if item[field] == run]
    if optional and not matches:
        return None
    require(len(matches) == 1, f"{run} has {len(matches)} records for {field}")
    return matches[0]


def fields(record, *keys):
    return {key: record[key] for key in keys}


def labels(values):
    require(all(";" not in value for value in values), "Invalid list separator")
    return ";".join(sorted(values))


def seconds(value):
    return f"{value:.9f}"


def yara(run, binary):
    folder = tool_folder("YARA-X", run)
    samples = folder / "timing-samples.csv"
    groups = defaultdict(list)
    for item in read_csv(samples):
        require(item["exe_sha256"] == binary["pe_sha256"], samples)
        groups[item["tag"]].append(item)
    tags = {p.stem for p in folder.glob("*.ndjson") if not p.name.endswith(".evidence.ndjson")}
    require(tags == groups.keys() and tags, folder)
    for tag in sorted(tags):
        report = folder / f"{tag}.ndjson"
        evidence = folder / f"{tag}.evidence.ndjson"
        names = [item["identifier"] for item in read_json(report)["rules"]]
        require(names == [item["identifier"] for item in read_json(evidence)["rules"]], evidence)
        batch = groups[tag]
        require(sorted(int(item["round"]) for item in batch) == list(range(1, 7)), samples)
        require(all(item["exit_code"] == "0" and item["matched_batch"] == "1"
                    and int(item["match_count"]) == len(names) for item in batch), samples)
        times = [Decimal(item["elapsed_s"]) for item in sorted(batch, key=lambda r: int(r["round"]))]
        repeats = {f"round_{i}_s": seconds(value) for i, value in enumerate(times, 1)}
        yield dict(binary, rule_set=tag, rule_count=len(names), rules=labels(names),
                   repetitions=len(times), elapsed_s=seconds(sum(times) / len(times)),
                   **repeats,
                   source=source(report), evidence=source(evidence), samples=source(samples))


def capa(run, binary):
    report = tool_folder("capa", run) / f"{run['pe_sha256']}.json"
    status = report.with_suffix(".status")
    data, meta = read_json(report), read_json(status)
    require(data["meta"]["sample"]["sha256"] == meta["sha256"] == binary["pe_sha256"], report)
    require(hashlib.sha256(report.read_bytes()).hexdigest() == meta["report_sha256"], status)
    rules = data["rules"]
    return dict(binary, status=meta["status"], exit_code=meta["exit_code"],
                rule_count=len(rules), match_count=sum(len(v["matches"]) for v in rules.values()),
                rules=labels(rules), elapsed_s=seconds(meta["elapsed_s"]),
                source=source(report), status_file=source(status))


def paybreak(run, key):
    report = tool_folder("PayBreak", run) / "measured.json"
    files = report.with_name("files.csv")
    item = select(read_json(report)["items"], "id", run["run_id"])
    link = select(read_csv(files), "run_id", run["run_id"])
    require(link["original"] == run["pe_sha256"] and link["trial"] == item["sha"]
            and link["mode"] == run["mode"] and item["exe"] == run["exe"], report)
    return dict(key, trial_sha256=item["sha"],
                **fields(item, "valid", "complete", "timed", "exit", "attach", "cryptoapi",
                         "cng", "public_key_records", "modules", "author_image", "user32"),
                elapsed_s=seconds(item["wall_ms"] / 1000), source=source(report), files=source(files))


def paybreak_primary_match(observation):
    """Use the recorded verdict for this run without changing the observation CSV."""
    rid = observation["run_id"]
    require(observation["valid"] is True and observation["complete"] is True,
            f"Incomplete PayBreak measurement for {rid}")
    count = observation["public_key_records"]
    require(type(count) is int and count >= 0, f"Invalid PayBreak record count for {rid}")
    if count == 0:
        return 0
    # A file can cover multiple modes. A missing verdict is not a negative verdict.
    path = tool_folder("PayBreak", observation) / "verified.json"
    verdict = select(read_json(path)["rows"], "run_id", rid)
    require(isinstance(verdict.get("target"), bool), f"Missing PayBreak decision for {rid}")
    return int(verdict["target"])


def event(path, tag, run, *, optional=False):
    if optional and not path.exists():
        return None
    prefix = tag + " "
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    records = (json.loads(line[len(prefix):], parse_float=Decimal)
               for line in lines if line.startswith(prefix))
    return select(records, "run_id", run, optional=optional)


def ciphertrace(run, key):
    rid = run["run_id"]
    folder = tool_folder("CipherTrace", run)
    pilot_file = folder / "pilot-3" / "ciphertrace.json"
    primary_log = folder / "retry" / "primary.log"
    retry_log = folder / "retry" / "second.log"
    # A pilot, a regular run and a retry may belong to different modes in this folder.
    pilot = read_json(pilot_file) if pilot_file.is_file() else None
    pilot_row = pilot["analysis"].get(rid) if pilot is not None else None
    regular = event(primary_log, "PILOT_RESULT", rid, optional=True)
    require((pilot_row is None) != (regular is None), f"Expected one initial record for {rid}")
    if pilot_row is not None:
        initial, first = pilot_file, pilot_row
        require(pilot["recordings"][rid]["sha"] == run["pe_sha256"], initial)
        clock = initial.with_name("timing.csv")
        capture = Decimal(select(read_csv(clock), "run_id", rid)["record_estimate_s"])
        kind = "estimated"
    else:
        initial, first = primary_log, regular
        clock = initial
        capture = event(initial, "CT_CAPTURE", rid)["seconds"]
        kind = "measured"
    second = event(retry_log, "PILOT_RESULT", rid, optional=True)
    retry = retry_log if second is not None else None
    final = second if second is not None else first
    for record in (first, final):
        require(record["run_id"] == rid and record["exe_sha256"] == run["pe_sha256"]
                and record["mode"] == run["mode"], initial)
    replay_dir = folder / f"trace_{rid}"
    replay = replay_dir if replay_dir.exists() else None
    replay_data = read_json(replay / "result.json") if replay else {}
    if replay:
        require(replay_data["run_id"] == rid, replay)
    # The follow-up site review is distinct from a retry of the initial analysis.
    return dict(key, capture_kind=kind, capture_s=seconds(capture),
                first_status=first["status"], first_analysis_s=seconds(first["elapsed_s"]),
                retried=bool(retry), status=final["status"], stage=final["stage"],
                callers=final["callers"], tap_points=final.get("tap_points", ""),
                analysis_s=seconds(final["elapsed_s"]), elapsed_s=seconds(capture + final["elapsed_s"]),
                replay_status=replay_data.get("status", ""), replay_stage=replay_data.get("stage", ""),
                replay_points=len(read_json(replay / "point.json")) if replay else "",
                replay_s=replay_data.get("elapsed_s", ""), source=source(initial),
                capture_source=source(clock), retry=source(retry),
                replay=source(replay / "result.json") if replay else "",
                points=source(replay / "point.json") if replay else "")


def ransack(run, key, traces, host_times):
    rid = run["run_id"]
    report = TRACE / "result" / f"trace_{rid}" / "_detail" / "analysis_report.json"
    data = read_json(report)
    trace = select(traces, "run_id", rid)
    host = select(host_times, "run_id", rid)
    require(all(host[k] == run[k] for k in ("mode", "condition", "plan_id", "provider",
                                             "operation", "aux_operation", "control", "exe"))
            and trace["pe_sha256"] == host["pe_sha256"] == run["pe_sha256"]
            and trace["mode"] == run["mode"] and trace["exe"] == run["exe"]
            and Path(trace["trace_dir"]).name == f"trace_{rid}"
            and Path(data["_meta"]["trace_dir"]) == Path(TRACE.name) / trace["process_dir"]
            and Path(data["_meta"]["main_exe"]).name == run["exe"], report)
    capture = Decimal(trace["elapsed_s"])
    analysis = host["host_elapsed_s"]
    names = ("identified_ciphers", "operation_ciphers", "code_only_ciphers",
             "material_only_ciphers", "identified_hashes")
    return dict(key, **{name: labels(data[name]) for name in names},
                runtime_s=data["runtime"]["seconds"], capture_s=seconds(capture),
                host_s=seconds(analysis), elapsed_s=seconds(capture + analysis),
                source=source(report), capture_source=source(TRACE / "manifest.csv"),
                host_source=source(TRACE / "result/full.json"))


def extract(plans):
    traces = read_csv(TRACE / "manifest.csv")
    inventory = TRACE / "result/full.json"
    recorded = read_json(TRACE / "result/full.provenance.json")["results"]
    require(hashlib.sha256(inventory.read_bytes()).hexdigest() == recorded, "Changed full.json")
    hosts = read_json(inventory)
    ids = {r["run_id"] for r in plans}
    for records in (plans, traces, hosts):
        require(len(records) == len(ids) and {r["run_id"] for r in records} == ids,
                "Duplicate or missing run identifiers")
    tables = {name: [] for name in ("yara-x", "capa", "paybreak", "ciphertrace", "ransack")}
    binaries = {}
    for run in plans:
        key = fields(run, "run_id", "condition", "exe", "mode", "pe_sha256")
        sha = run["pe_sha256"]
        static = fields(run, "condition", "exe", "pe_sha256")
        if sha not in binaries:
            binaries[sha] = static
            tables["yara-x"].extend(yara(run, static))
            tables["capa"].append(capa(run, static))
        require(binaries[sha] == static, f"Conflicting static reports for {sha}")
        tables["paybreak"].append(paybreak(run, key))
        tables["ciphertrace"].append(ciphertrace(run, key))
        tables["ransack"].append(ransack(run, key, traces, hosts))
    require(len(plans) == 128 and len(binaries) == 120, "Incomplete benchmark manifest")
    require(all({r["rule_set"] for r in tables["yara-x"] if r["pe_sha256"] == sha}
                == {"community", "findcrypt", "kionactf", "previous"} for sha in binaries),
            "Missing or unexpected YARA-X rule sets")
    return tables


def csv_bytes(records, newline="\n", *, bom=True):
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=list(records[0]), lineterminator=newline)
    writer.writeheader()
    for row in records:
        writer.writerow({key: int(value) if isinstance(value, bool) else value
                         for key, value in row.items()})
    return buf.getvalue().encode("utf-8-sig" if bom else "utf-8")


def observation_csv(tables):
    return {f"{name}.csv": csv_bytes(data, bom=False) for name, data in tables.items()}


def check_outputs(outputs):
    """An unpacked artifact can contain inputs only. Compare every saved output."""
    checked = 0
    for path, content in outputs.items():
        if path.exists():
            require(path.is_file() and path.read_bytes() == content, f"Stale output: {path}")
            checked += 1
    if checked:
        print(f"Validated inputs. Matched {checked} of {len(outputs)} output files on disk.")
    else:
        print(f"Validated inputs and rebuilt {len(outputs)} files in memory. No saved outputs to compare.")


def unique(records, *columns):
    result = {}
    for row in records:
        key = tuple(row[c] for c in columns)
        if len(key) == 1:
            key = key[0]
        require(key not in result, f"Duplicate record {key}")
        result[key] = row
    return result


def per_binary(tables, plans):
    images = {r["pe_sha256"]: r["image"] for r in plans.values()}
    times = {sha: dict(pe_sha256=sha, image=images[sha]) for sha in sorted(images)}
    for tool, col in zip(TOOLS, TIMES):
        values = defaultdict(Decimal)
        for row in tables[tool.lower()]:
            if tool == "YARA-X" and row["rule_set"] != "kionactf":
                continue
            values[row["pe_sha256"]] += Decimal(row["elapsed_s"])
        require(values.keys() == images.keys(), f"Missing or unknown binary for {tool}")
        for sha, value in values.items():
            times[sha][col] = seconds(value)
    return times


def read_reviews(plans):
    reviews = unique(read_csv(COMPARE / "reviews.csv"), "run_id", "tool")
    require(reviews.keys() == {(rid, tool) for rid in plans for tool in TOOLS},
            "Incomplete review coverage")
    for (rid, tool), row in reviews.items():
        candidates = row["candidate_families"].split("|") if row["candidate_families"] else []
        accepted = row["accepted_family"]
        where = f"{rid} / {tool}"
        require(row["role"] in ("", "primary", "auxiliary"), f"Unknown role for {where}")
        if accepted and plans[rid]["control"] == "positive" and plans[rid]["aux_operation"]:
            require(row["role"], f"Missing role on a mixed path for {where}")
        require(row["reason"].strip(), f"Missing review reason for {where}")
        require(not accepted or accepted in candidates, f"Unlisted accepted family for {where}")
        # A review describes the evidence, before comparison with the expected family.
        decision = "accepted" if accepted else "excluded" if candidates else "no_candidate"
        require(row["decision"] == decision, f"Inconsistent review decision for {where}")
    return reviews


def family_of(label):
    return ALIASES.get(label, label)


def reviewed_score(review, family, positive):
    accepted = review["accepted_family"]
    if not positive:
        return int(bool(accepted))
    return int(review["role"] != "auxiliary" and family_of(accepted) == family)


def cipher_findings(data):
    return [f for f in data["cryptographic_findings"]
            if f["kind"] == "cipher" and f["status"] in ("inferred", "supported")
            and not f.get("material_only")]


def primary_site(host):
    # Older reviews use a short location type and put the IDs in primary_evidence.
    if host["attribution"] == "implementation-only":
        return host["location"]
    if host["attribution"] == "family-operation":
        return host["primary_basis"]
    return host["primary_evidence"]


def check_site(data, finding, site, impl, rid):
    """Verify the archived primary-site annotation against the original report."""
    error = f"Unverified {impl} site for {rid}: {site}"
    if impl == "API":
        api = site.removeprefix("tagged ")
        require(site.startswith("tagged ") and
                data["crypto_global"]["cipher_evidence_by_api"].get(api, 0) > 0, error)
        return

    require(impl == "Native", error)
    if site.startswith("main-image loops "):
        loops = {int(i) for i in site.removeprefix("main-image loops ").split(",")}
        blocks = set()
    elif site.startswith("main-image blocks "):
        loops = set()
        blocks = {int(i, 16) for i in site.removeprefix("main-image blocks ").split(",")}
    else:
        loops = {int(i) for i in re.findall(r"\bL(\d+)@", site)}
        blocks = {int(i, 16) for i in re.findall(r"\bblock@(0x[0-9a-fA-F]+)", site)}
    require(loops or blocks, error)
    if loops:
        cited = {i for ids in finding["evidence_sites"].values() for i in ids}
        require(loops <= cited and loops <= set(finding["loop_ids"]), error)
        for i in loops:
            loop = data["loops"].get(str(i), {})
            require(loop.get("image_role") == "executable.target" and loop.get("loop_id") == i, error)
    if blocks:
        located = set()
        for group in ("sites", "rule_sites", "variant_sites"):
            for item in data["repeated_blocks"].get(group, []):
                if (item.get("main") and item.get("family") == finding["algorithm"]
                        and item.get("status") in ("supported", "inferred")):
                    located.update(item.get("block_rvas", []))
                    located.update(item[k] for k in ("rva", "first_lookup_rva") if k in item)
        require(blocks <= located, error)


def split_evidence(record, host, finding, data, impl):
    """Use separate axes only after verifying that they explain the fixed report."""
    rid = host["run_id"]
    require(all(record[k] == host[k] for k in ("run_id", "pe_sha256", "mode", "input_sha", "io_sha")),
            f"Unmatched axis inputs for {rid}")
    full = record["full"]
    archived = select(full["findings"], "algorithm", finding["algorithm"])
    require(all(archived[k] == finding[k] for k in ("status", "loop_ids", "evidence", "evidence_sites",
                                                    "structural_only", "material_only"))
            and full["operation_ciphers"] == data["operation_ciphers"],
            f"Different full-report evidence for {rid}")
    # These are cross-checks for this benchmark's recorded API and native sites.
    axes = {"API": record["no-loop"], "Native": record["no-key-flow"]}
    parts = [f for axis in axes.values() for f in axis["findings"]
             if f["algorithm"] == finding["algorithm"]]
    require({e for f in parts for e in f["evidence"]} == set(finding["evidence"])
            and {i for f in parts for i in f["loop_ids"]} == set(finding["loop_ids"]),
            f"Axis evidence does not explain {rid}")
    if host["attribution"] == "both":
        other = "API" if impl == "Native" else "Native"
        auxiliary = select(axes[other]["findings"], "algorithm", finding["algorithm"])
        check_site(data, auxiliary, host["auxiliary_evidence"], other, rid)
    axis = axes[impl]
    primary = select(axis["findings"], "algorithm", finding["algorithm"], optional=True)
    return primary, axis["operation_ciphers"]


def primary_decision(host, data, family, impl, record=None):
    """Count evidence at the primary implementation. Never read the old TP bits."""
    rid = host["run_id"]
    attribution = host["attribution"]
    findings = [f for f in cipher_findings(data) if family_of(f["algorithm"]) == family]
    if attribution == "auxiliary-only":
        require(host["aux_operation"] and host["auxiliary_evidence"]
                and not host["primary_evidence"], f"Inconsistent auxiliary attribution for {rid}")
        return 0, 0, "", ""
    if attribution in ("no-exact-family", "no-attributed-family"):
        return 0, 0, "", ""
    require(attribution in ("single-cipher", "both", "primary", "implementation-only",
                            "family-operation"), f"Unknown attribution for {rid}: {attribution}")
    require(len(findings) == 1, f"Missing or ambiguous family evidence for {rid}")
    finding = findings[0]
    label = finding["algorithm"]
    require(label in data["identified_ciphers"], f"Missing reported family for {rid}")
    site = primary_site(host)
    check_site(data, finding, site, impl, rid)
    primary, operations = finding, data["operation_ciphers"]
    if host["aux_operation"]:
        require(record is not None, f"Missing split evidence for {rid}")
        primary, operations = split_evidence(record, host, finding, data, impl)
        require(primary and primary["status"] in ("inferred", "supported")
                and not primary["material_only"], f"Missing primary-axis finding for {rid}")
        check_site(data, primary, site, impl, rid)
    require(attribution != "both" or (host["aux_operation"] and host["auxiliary_evidence"]),
            f"Incomplete joint attribution for {rid}")
    op = (attribution != "implementation-only" and not primary["structural_only"]
          and not finding["structural_only"] and label in operations
          and label in data["operation_ciphers"] and label not in data["code_only_ciphers"])
    return 1, int(op), finding["status"], primary["status"]


def benchmark(tables, plans):
    designs = unique(read_csv(MANIFEST / "paths-37.csv"), "plan_id")
    reviews = read_reviews(plans)
    pb = unique(tables["paybreak"], "run_id")
    host = unique(read_json(TRACE / "result" / "full.json"), "run_id")
    observed = unique(tables["ransack"], "run_id")
    split = unique(read_json(COMPARE / "axis-evidence.json")["runs"], "run_id")
    require(split.keys() == {rid for rid, p in plans.items() if p["aux_operation"]},
            "Auxiliary-operation inventory differs from the axis archive")
    require(plans.keys() == pb.keys() == host.keys() == observed.keys(),
            "Run inventories differ")
    times = per_binary(tables, plans)
    runs = []
    for rid, plan in plans.items():
        observation = observed[rid]
        sha = plan["pe_sha256"]
        require(all(row["pe_sha256"] == sha for row in (observation, pb[rid], host[rid])),
                f"Image mismatch for {rid}")
        family = family_of(plan["expected"])
        positive = plan["control"] == "positive"
        require(positive == bool(family), f"Missing family for {rid}")
        impl = "Native" if plan["condition"] == "variant" else designs[plan["plan_id"]]["implementation"]

        scores = {tool: reviewed_score(reviews[rid, tool], family, positive) for tool in TOOLS[:-1]}
        item = host[rid]
        require(impl == item["implementation"] and family == item["expected_family"],
                f"Design disagreement for {rid}")
        keys = {}
        op, overall, grade = 0, "", ""
        if positive:
            data = read_json(COMPARE / observation["source"])
            scores["RANSACK"], op, overall, grade = primary_decision(item, data, family, impl, split.get(rid))
            require(item["target"] in ("yes", "no"), f"Missing RANSACK match record {rid}")
            keys = {"PayBreak": paybreak_primary_match(pb[rid]),
                    "RANSACK": int(item["target"] == "yes")}
        else:
            scores["RANSACK"] = int(bool(observation["identified_ciphers"]))
        require(scores["RANSACK"] == reviewed_score(reviews[rid, "RANSACK"], family, positive),
                f"Report and archived site review disagree for {rid}")
        audit = dict(run_id=rid, pe_sha256=sha, mode=plan["mode"], implementation=impl,
                     primary_family=family, auxiliary_operation=plan["aux_operation"],
                     identified=observation["identified_ciphers"], attribution=item["attribution"],
                     primary_site=primary_site(item), auxiliary_site=item["auxiliary_evidence"],
                     report_grade=overall, primary_grade=grade, family_tp=scores["RANSACK"] if positive else "",
                     operation_tp=op if positive else "", control_fp="" if positive else scores["RANSACK"],
                     primary_match=keys.get("RANSACK", ""), auxiliary_match=item["aux"],
                     source=observation["source"])
        runs.append(dict(entry=plan, family=family, impl=impl, positive=positive,
                         op=op, scores=scores, keys=keys, audit=audit))

    combined = []
    for tool, clock in zip(TOOLS[:-1], TIMES[:-1], strict=True):
        observations = tables[tool.lower()]
        if tool == "YARA-X":
            observations = [r for r in observations if r["rule_set"] == "kionactf"]
        field = "pe_sha256" if tool in ("YARA-X", "capa") else "run_id"
        reports = unique(observations, field)
        for run in runs:
            entry = run["entry"]
            review = reviews[entry["run_id"], tool]
            report = reports[entry[field]]
            replay = report.get("replay")
            combined.append(dict(
                tool=tool, **fields(entry, "run_id", "condition", "exe", "mode", "pe_sha256"),
                metric="tp" if run["positive"] else "control_fp", primary=run["family"],
                prior=review["prior_score"], score=run["scores"][tool],
                candidates=review["candidate_families"], qualified=review["accepted_family"],
                basis=review["reason"],
                binary_seconds=times[entry["pe_sha256"]][clock], source=report["source"],
                source_line=1 if tool == "YARA-X" else "", retry=report.get("retry", ""),
                detail=Path(replay).parent.as_posix() if replay else ""))
    return runs, combined, list(times.values())


def table4(runs):
    def group(run):
        if not run["positive"]:
            return "SHA-256" if run["entry"]["control"] == "hash" else "Checksum or bypass"
        if run["impl"] == "API":
            aliases = {"DES": "DES, 3DES", "3DES": "DES, 3DES", "RC2": "RC2, RC4", "RC4": "RC2, RC4"}
        else:
            aliases = {"ChaCha": "ChaCha, XChaCha20", "Salsa20": "Salsa20, XSalsa20",
                       "TEA": "TEA, XTEA, XXTEA", "DES": "DES, DESX"}
        return aliases.get(run["family"], run["family"])

    groups = defaultdict(list)
    for run in runs:
        groups[run["impl"], group(run)].append(run)
    order = ("AES", "DES, 3DES", "RC2, RC4", "ChaCha, XChaCha20", "Salsa20, XSalsa20",
             "TEA, XTEA, XXTEA", "DES, DESX", "SHA-256", "Checksum or bypass")

    def ratio(num, den):
        return f"{num}/{den}" if den else ""

    def row(impl, name, selected):
        pos = [r for r in selected if r["positive"]]
        neg = [r for r in selected if not r["positive"]]
        return dict(implementation=impl, family_or_control=name, n=len(selected),
                    family_tp=ratio(sum(r["scores"]["RANSACK"] for r in pos), len(pos)),
                    operation_tp=ratio(sum(r["op"] for r in pos), len(pos)),
                    fp=ratio(sum(r["scores"]["RANSACK"] for r in neg), len(neg)),
                    primary_match=ratio(sum(r["keys"]["RANSACK"] for r in pos), len(pos)))

    result = [row(impl, name, groups[impl, name])
              for impl, name in sorted(groups, key=lambda k: (k[0], order.index(k[1])))]
    return result + [row("Total", "", runs)]


def check_selection(samples):
    """Repeat the fixed, family-balanced draw from the archived candidate pool."""
    pairs = unique(read_csv(CASES / "population.csv"), "capture_id", "family")
    eligible = defaultdict(list)
    for (cid, family), row in pairs.items():
        if row["excluded"]:
            continue
        rank = hashlib.sha256(f"ransack-table5-inferred-v1\n{family}\n{cid}".encode()).hexdigest()
        eligible[family].append((rank, cid, row["label_group"]))
    for options in eligible.values():
        options.sort()
    selected = []
    seen = set()
    while len(selected) < 20:
        size = len(selected)
        for family in sorted(eligible):
            for rank, cid, label in eligible[family]:
                if label not in seen:
                    seen.add(label)
                    selected.append((cid, family, rank))
                    break
            if len(selected) == 20:
                break
        require(len(selected) > size, "Too few eligible labels for Table 5")
    require(selected == [(cid, row["family"], row["rank"]) for cid, row in samples.items()],
            "Table 5 selection differs from the archived draw")


def check_case_files(samples, traces, claims):
    blind = unique(read_csv(CASES / "blind-review.csv"), "review_id")
    require(blind.keys() == {s["review_id"] for s in samples.values()}, "Missing first-pass review")
    sites = unique(read_csv(CASES / "sites.csv"), "review_id", "trace_id", "site")
    fragments = defaultdict(set)
    counts = Counter()
    for (review, tid, _), site in sites.items():
        cid = claims[review]["capture_id"]
        require(site["report_sha256"] == traces[cid, tid]["detail_sha256"], f"Wrong source: {tid}")
        counts[review] += 1
        fragments[review].add(site["fragment"])
    for review, claim in claims.items():
        require(counts[review] == int(claim["code_sites"]), f"Site count differs: {review}")
    for review, row in blind.items():
        require(len(fragments[review]) == int(row["fragments"]), f"Fragment count differs: {review}")
    for (cid, tid), row in traces.items():
        folder = CASES / cid.split("/")[-1]
        run_dir = folder / "onHost" / tid
        page = run_dir / "_paper_report" / "report.md"
        require(CASES / row["full_report"] == page and page.is_file(), f"Missing full report: {tid}")
        trace = folder / "traces" / f"{tid}.zip"
        detail = CASES / row["detail_archive"]
        require(CASES / row["trace_archive"] == trace and detail.parent.parent.parent == run_dir / "_analysis"
                and detail.name == "analysis_report.json.zip", f"Wrong case layout: {tid}")
        for file, field in ((trace, "trace_sha256"), (detail, "detail_archive_sha256")):
            require(hashlib.sha256(file.read_bytes()).hexdigest() == row[field], file)
        with zipfile.ZipFile(trace) as archive:
            names = archive.namelist()
            require(len(names) == int(row["trace_members"]) and
                    all(n.startswith(tid + "/") and n.endswith((".json", ".jsonl"))
                        and ".." not in Path(n).parts for n in names), trace)
        with zipfile.ZipFile(detail) as archive:
            require(archive.namelist() == ["analysis_report.json"], detail)
            with archive.open("analysis_report.json") as src:
                digest = hashlib.sha256()
                for chunk in iter(lambda: src.read(1024 * 1024), b""):
                    digest.update(chunk)
            require(digest.hexdigest() == row["released_detail_sha256"], detail)


def table5():
    samples = unique(read_csv(CASES / "selection.csv"), "capture_id")
    traces = unique(read_csv(CASES / "traces.csv"), "capture_id", "trace_id")
    claims = unique(read_csv(CASES / "claims.csv"), "review_id")
    expected = {(cid, tid) for cid, row in samples.items() for tid in row["trace_ids"].split(";")}
    require(traces.keys() == expected, "Selection and trace metadata disagree")
    for (cid, _), trace in traces.items():
        require(trace["selected_review_id"] == samples[cid]["review_id"], cid)
    check_selection(samples)
    check_case_files(samples, traces, claims)
    result = []
    for review, row in claims.items():
        cid = row["capture_id"]
        require(cid in samples and int(row["trace_count"]) == len(samples[cid]["trace_ids"].split(";")),
                f"Claim without corresponding trace metadata {review}")
        if row["outcome"] == "unscored":
            continue
        require(row["outcome"] in ("TP", "FP"), f"Unknown decision {review}")
        text = re.sub(r"\\texttt\{([^{}]*)\}", r"\1", row["evidence_tex"])
        result.append(dict(sample=cid.split("/")[-1], reported=row["reported"],
                           outcome=row["outcome"], evidence=text, review_id=review))
    return result


def paired_changes(runs):
    originals = unique([r["entry"] for r in runs if r["entry"]["condition"] == "plain"], "plan_id")
    lookup = {r["entry"]["run_id"]: r for r in runs}
    results = []
    for change, conditions in CHANGES.items():
        modified = [r for r in runs if r["entry"]["condition"] in conditions]
        for metric in ("tp", "control_fp", "primary_key_match"):
            paired = []
            for run in modified:
                use_positive = metric != "control_fp"
                if run["positive"] != use_positive:
                    continue
                before = lookup[originals[run["entry"]["plan_id"]]["run_id"]]
                require(before["family"] == run["family"], f"Inconsistent pair for {change}")
                field = "keys" if metric == "primary_key_match" else "scores"
                paired.append((before[field], run[field]))
            if not paired:
                continue
            for tool in KEY_TOOLS if metric == "primary_key_match" else TOOLS:
                values = [(a[tool], b[tool]) for a, b in paired]
                results.append(dict(change=change, metric=metric, n=len(values), tool=tool,
                                    original=sum(a for a, _ in values), modified=sum(b for _, b in values),
                                    lost=values.count((1, 0)), gained=values.count((0, 1)),
                                    both=values.count((1, 1)), neither=values.count((0, 0))))
    return results


def table6(runs, times, paired):
    results = []

    def add(group, measure, selected, field="scores"):
        n = len(selected)
        counts = dict(group=group, measure=measure, n=n)
        for tool in TOOLS:
            if field == "keys" and tool not in KEY_TOOLS:
                counts[tool] = "—"
                continue
            hits = sum(row[field][tool] for row in selected)
            pct = (Decimal(100 * hits) / n).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
            counts[tool] = f"{hits} ({str(pct).removesuffix('.0')}%)"
        results.append(counts)

    positive = [r for r in runs if r["positive"]]
    add("Overall", "Family TP", positive)
    add("Overall", "Control alerts", [r for r in runs if not r["positive"]])
    for impl, title, families in (("API", "Windows API", ("AES", "DES", "3DES", "RC2", "RC4")),
                                  ("Native", "Native", ("AES", "ChaCha", "Salsa20", "TEA", "DES"))):
        group = [r for r in positive if r["impl"] == impl]
        require({r["family"] for r in group} == set(families), title)
        add(title, title, group)
        for family in families:
            add(title, family, [r for r in group if r["family"] == family])
    add("Overall", "Key match", positive, "keys")
    means = dict(group="Overall", measure="Mean time (s)", n=len(times))
    for tool, column in zip(TOOLS, TIMES):
        means[tool] = f"{sum(Decimal(r[column]) for r in times) / len(times):.3f}"
    results.append(means)
    for number, change in enumerate(CHANGES, 1):
        group = [r for r in paired if r["change"] == change and r["metric"] == "tp"]
        row = dict(group="Paired TP", measure=f"({number}) {change}", n=group[0]["n"])
        for pair in group:
            row[pair["tool"]] = f"{pair['original']} → {pair['modified']}"
        results.append(row)
    return results


def build():
    manifest = read_csv(MANIFEST / "paths-128-structural.csv")
    tables = extract(manifest)
    runs, results, times = benchmark(tables, unique(manifest, "run_id"))
    paired = paired_changes(runs)
    summaries = {
        "attribution-128.csv": [r["audit"] for r in runs],
        "table4.csv": table4(runs),
        "table5.csv": table5(),
        "table6.csv": table6(runs, times, paired),
        "paired-changes.csv": paired,
        "times-120.csv": times,
    }
    observations = observation_csv(tables)
    observations["result.csv"] = csv_bytes(results, "\r\n")
    return observations, summaries


def write_outputs(outputs):
    for path, data in outputs.items():
        if not path.exists() or path.read_bytes() != data:
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Recompute in memory and check available outputs")
    args = parser.parse_args()
    observations, summaries = build()
    generated = ROOT / "generated"
    outputs = {COMPARE / name: data for name, data in observations.items()}
    outputs.update({generated / name: csv_bytes(rows) for name, rows in summaries.items()})
    if args.check:
        check_outputs(outputs)
    else:
        write_outputs(outputs)
    for name, rows in summaries.items():
        print(f"{name}  {len(rows)} rows")
    for field in ("report_grade", "primary_grade"):
        counts = Counter(r[field] for r in summaries["attribution-128.csv"] if r[field])
        print(f"{field}: {dict(counts)}")
    if not args.check:
        print(f"Outputs in {COMPARE} and {generated}")


if __name__ == "__main__":
    main()
