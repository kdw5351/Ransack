from __future__ import annotations

import json
import os
from dataclasses import dataclass, field


@dataclass
class Catalogs:
    crypto_constants: list[dict] = field(default_factory=list)
    sym_key_inference: list[dict] = field(default_factory=list)
    assets_dir: str = ""
    api_labels: dict[tuple[str, str], str] = field(default_factory=dict)


def _read_json(path: str, default):
    if not os.path.isfile(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_catalogs(assets_dir: str) -> Catalogs:
    c = Catalogs(assets_dir=os.path.abspath(assets_dir))
    # Algorithm selectors alone do not establish use.
    choices = {}
    for rule in _read_json(os.path.join(assets_dir, "crypto_api.json"), []):
        if rule.get("catalog_only") or not rule.get("algorithm"):
            continue
        dll, func = rule.get("dll"), rule.get("func")
        if dll and func:
            choices.setdefault((dll.casefold(), func), set()).add(rule["algorithm"])
    c.api_labels = {key: next(iter(labels)) for key, labels in choices.items()
                    if len(labels) == 1}

    const_doc = _read_json(os.path.join(assets_dir, "crypto_constants.json"), {})
    c.crypto_constants = const_doc.get("constants") or []

    sym_doc = _read_json(os.path.join(assets_dir, "sym_key_inference_rules.json"), {})
    c.sym_key_inference = sym_doc.get("rules") or []

    return c


def named_api_observations(catalogs, events):
    """Return exact catalogue descriptions without promoting a selector to TP."""
    seen = set()
    for ev in events:
        api, dll = ev.get("api"), ev.get("dll")
        if not (isinstance(api, str) and isinstance(dll, str)) or ev.get("success") is False:
            continue
        dll = dll.replace("\\", "/").rsplit("/", 1)[-1].casefold()
        label = catalogs.api_labels.get((dll, api))
        if label:
            seen.add((dll, api, label))
    return [dict(dll=dll, api=api, algorithm=name) for dll, api, name in sorted(seen)]

