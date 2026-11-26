"""C2 CPU and option-module names from the CLICK 3.92 module table.

Labeled rows supply the part name, point counts, current, port flags, and
analog channel text. ``option_slots`` is 2 only when the CPU description says
``(2) option slots``. An option module is any other C2 section in that table.
The table has no slot-record bytes, so choosing a module does not download it.

``C2-14AR`` keeps the file's own fields: the description says 100-120 VAC and
the input-voltage row says ``24VDC``.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).with_name("modules.json")


class ModuleError(ValueError):
    pass


@lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def list_modules(kind: str | None = None) -> list[dict]:
    rows = list(_load()["modules"])
    if kind is None:
        return rows
    if kind not in ("cpu", "option"):
        raise ModuleError("kind is cpu or option")
    return [row for row in rows if row["kind"] == kind]


def find_module(name: str) -> dict:
    folded = name.casefold()
    hits = [row for row in _load()["modules"] if row["name"].casefold() == folded]
    if len(hits) == 1:
        return hits[0]
    raise ModuleError(f"unknown module {name}")


def require_cpu(name: str) -> dict:
    row = find_module(name)
    if row["kind"] != "cpu":
        raise ModuleError(f"{row['name']} is an option module, not a CPU")
    return row


def require_option(name: str) -> dict:
    row = find_module(name)
    if row["kind"] != "option":
        raise ModuleError(f"{row['name']} is a CPU, not an option module")
    return row
