"""CLICK software-setup template key names.

The names are the English keys in the CLICK 3.92 ``SC_FS.ini`` template.
``KeyN`` spellings are omitted. Values are not stored. A saved project may
use ``SecN`` and ``KeyN`` for the same settings, and this list does not
decode that file. Nothing here is written to the CPU.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).with_name("setup_keys.json")


class SetupError(ValueError):
    pass


@lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def setup_sections() -> list[dict]:
    return list(_load()["sections"])


def setup_keys(section: str | None = None) -> list[dict]:
    rows = setup_sections()
    if section is None:
        return rows
    folded = section.casefold()
    hits = [row for row in rows if row["name"].casefold() == folded]
    if len(hits) == 1:
        return hits
    raise SetupError(f"unknown setup section {section}")
