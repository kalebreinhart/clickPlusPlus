"""CLICK editor instruction menu.

Names, numeric IDs, and help text come from the CLICK 3.92 instruction-set
table. They are the editor's families, not the mnemonic opcodes. ``Next`` and
``End`` are stored with ID 0 in that table. ``instructions`` lists the opcodes
this encoder emits.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).with_name("instruction_menu.json")


class MenuError(ValueError):
    pass


@lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def families(group: str | None = None) -> list[dict]:
    rows = list(_load()["families"])
    if group is None:
        return rows
    if group not in ("contact", "coil", "box"):
        raise MenuError("group is contact, coil, or box")
    return [row for row in rows if row["group"] == group]
