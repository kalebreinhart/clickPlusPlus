"""CLICK address map and which of those addresses the ladder encoder can emit.

Ranges and system nicknames come from the CLICK 3.92 ``PLCType0`` table:
memory type, numeric span, datatype, whether initial value and retentive
can change, and read or read/write. This CPU's ladder also uses X and Y
addresses that table does not list. Those stay encodable when the mnemonic
word is known. DS, SD, SC, TD, CTD, and TXT have fixed address words.
DD, DF, and DH add a type-list base that is not a fixed immediate, so they
are not encoded. XD and YD take a trailing U flag and are not encoded.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .mnemonic import (
    MnemonicError,
    c_word,
    ct_word,
    ctd_word,
    dd_word,
    df_word,
    dh_word,
    ds_word,
    sc_word,
    sd_word,
    t_word,
    td_word,
    txt_word,
    x_word,
    xd_word,
    y_word,
    yd_word,
)

_DATA = Path(__file__).with_name("plctype0.json")

PREFIXES = (
    "CTD", "TXT", "XD", "YD", "SC", "SD", "DS", "DD", "DF", "DH",
    "CT", "TD", "C", "T", "X", "Y",
)


class CatalogError(ValueError):
    pass


@lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def ranges() -> list[dict]:
    return list(_load()["ranges"])


def system_names() -> list[dict]:
    return list(_load()["system"])


def span_for(memory: str, number: int) -> dict | None:
    hits = [
        row for row in _load()["ranges"]
        if row["memory"] == memory and row["min"] <= number <= row["max"]
    ]
    if not hits:
        return None
    return min(hits, key=lambda row: row["max"] - row["min"])


def system_for(name: str) -> dict | None:
    folded = name.casefold()
    hits = [row for row in _load()["system"] if row["nickname"].casefold() == folded]
    if len(hits) == 1:
        return hits[0]
    exact = [row for row in hits if row["nickname"] == name]
    return exact[0] if len(exact) == 1 else None


def parse_address(text: str) -> tuple[str, int] | None:
    for prefix in PREFIXES:
        if text.startswith(prefix) and text[len(prefix):].isdigit():
            return prefix, int(text[len(prefix):])
    return None


def ladder_word(memory: str, number: int) -> int | None:
    """The mnemonic address word, or None when this encoder has no proven form."""
    try:
        if memory == "C":
            return c_word(number)
        if memory == "T":
            return t_word(number)
        if memory == "CT":
            return ct_word(number)
        if memory == "X":
            return x_word(number)
        if memory == "Y":
            return y_word(number)
        if memory == "DS":
            return ds_word(number)
        if memory == "DD":
            return dd_word(number)
        if memory == "DH":
            return dh_word(number)
        if memory == "DF":
            return df_word(number)
        if memory == "SD":
            return sd_word(number)
        if memory == "SC":
            return sc_word(number)
        if memory == "TD":
            return td_word(number)
        if memory == "CTD":
            return ctd_word(number)
        if memory == "TXT":
            return txt_word(number)
        if memory == "XD":
            return xd_word(number // 2, bool(number % 2))
        if memory == "YD":
            return yd_word(number // 2, bool(number % 2))
    except MnemonicError:
        return None
    return None


def describe(text: str) -> dict:
    """Explain a system nickname or an address such as ``C321`` or ``SC11``."""
    named = system_for(text)
    if named is not None:
        record = _describe_number(named["memory"], named["number"])
        record["query"] = text
        record["system_nickname"] = named["nickname"]
        return record
    parsed = parse_address(text)
    if parsed is None:
        raise CatalogError(f"{text} is not a CLICK address or system nickname")
    record = _describe_number(*parsed)
    record["query"] = text
    system_name = _system_at(parsed[0], parsed[1])
    if system_name is not None:
        record["system_nickname"] = system_name
    return record


def _system_at(memory: str, number: int) -> str | None:
    for row in _load()["system"]:
        if row["memory"] == memory and row["number"] == number:
            return row["nickname"]
    return None


def _describe_number(memory: str, number: int) -> dict:
    span = span_for(memory, number)
    word = ladder_word(memory, number)
    if span is None and word is None:
        raise CatalogError(f"{memory}{number} is outside the CLICK memory map and has no ladder encoding")
    if span is None:
        access = "R/W"
        datatype = "BIT"
        listed = "cpu-ladder"
        can_initial = True
        can_retentive = True
    else:
        access = _load()["access_overrides"].get(f"{memory}{number}", span["access"])
        datatype = span["datatype"]
        listed = "plctype0"
        can_initial = span["can_change_initial"]
        can_retentive = span["can_change_retentive"]
    return {
        "memory": memory,
        "number": number,
        "address": f"{memory}{number}",
        "datatype": datatype,
        "access": access,
        "listed_in": listed,
        "can_change_initial": can_initial,
        "can_change_retentive": can_retentive,
        "ladder": word is not None,
        "ladder_word": f"0x{word:04X}" if word is not None else "",
    }


def memories() -> list[str]:
    seen: list[str] = []
    for row in _load()["ranges"]:
        if row["memory"] not in seen:
            seen.append(row["memory"])
    return seen
