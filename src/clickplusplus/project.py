"""A clickPlusPlus project: a ladder, address rows, and a recorded CPU.

The file is a directory with ``project.json`` and a ladder file. It is not a
``.ckp``. Nicknames in the ladder are rewritten to addresses before encode.
System nicknames such as ``_PLC_Mode`` resolve to their ``SC`` or ``SD``
address and then fail encode until that address has a proven mnemonic word.
The CPU and option-slot rows are names from the module catalog. They are not
written to the PLC.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from .catalog import describe, parse_address, system_for
from .image import type1_image
from .ladder import format_ladder, parse_ladder
from .mnemonic import BOXES, FFFF, OP, Rungs
from .modules import ModuleError, require_cpu, require_option
from .programs import end_rungs

FORMAT = "clickplusplus.project"
VERSION = 1
ADDRESS_COLUMNS = (
    "AddrKey", "MemoryType", "Address", "DataType", "Nickname",
    "Use", "InitialValue", "Retentive", "Comment",
)
RESERVED = {
    "LOG", "SUM", "SIN", "ASIN", "RAD", "COS", "ACOS", "SQRT", "DEG",
    "TAN", "ATAN", "LN", "PI", "MOD", "AND", "OR", "XOR", "LSH", "RSH",
    "LRO", "RRO",
}
_NICKNAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,23}\Z")
_PRESET = {"TMR", "UCNT", "UCNT.D"}


class ProjectError(ValueError):
    pass


def init_project(directory: str | Path, cpu: str = "C2-01CPU") -> Path:
    root = Path(directory)
    if root.exists() and any(root.iterdir()):
        raise ProjectError(f"{root} is not an empty directory")
    try:
        chosen = require_cpu(cpu)
    except ModuleError as exc:
        raise ProjectError(str(exc)) from exc
    root.mkdir(parents=True, exist_ok=True)
    (root / "main.ladder").write_text(format_ladder(end_rungs(bare=True)), encoding="utf-8")
    document = {
        "format": FORMAT,
        "version": VERSION,
        "cpu": chosen["name"],
        "slots": [],
        "ladder": "main.ladder",
        "addresses": [],
    }
    _write(root, document)
    return root


def load_project(directory: str | Path) -> dict:
    root = Path(directory)
    path = root / "project.json"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProjectError(f"cannot read {path}: {exc}") from exc
    if document.get("format") != FORMAT or document.get("version") != VERSION:
        raise ProjectError("project.json is not a clickplusplus project version 1")
    if not isinstance(document.get("addresses"), list):
        raise ProjectError("project addresses must be a list")
    document.setdefault("slots", [])
    _validate_hardware(document)
    return document


def set_cpu(directory: str | Path, name: str) -> dict:
    """Record which C2 CPU this project targets. This does not write the CPU."""
    root = Path(directory)
    document = load_project(root)
    try:
        cpu = require_cpu(name)
    except ModuleError as exc:
        raise ProjectError(str(exc)) from exc
    for row in document["slots"]:
        if row["slot"] > cpu["option_slots"]:
            raise ProjectError(
                f"clear slot {row['slot']} before selecting {cpu['name']}, "
                f"which has {cpu['option_slots']} option slots"
            )
    document["cpu"] = cpu["name"]
    _write(root, document)
    return cpu


def set_slot(directory: str | Path, slot: int, name: str) -> dict:
    """Record an option module in a CPU slot. This does not write the CPU."""
    root = Path(directory)
    document = load_project(root)
    cpu = require_cpu(document["cpu"])
    if slot < 1 or slot > cpu["option_slots"]:
        raise ProjectError(f"{cpu['name']} has {cpu['option_slots']} option slots")
    try:
        module = require_option(name)
    except ModuleError as exc:
        raise ProjectError(str(exc)) from exc
    slots = [row for row in document["slots"] if row["slot"] != slot]
    record = {"slot": slot, "module": module["name"]}
    slots.append(record)
    slots.sort(key=lambda row: row["slot"])
    document["slots"] = slots
    _write(root, document)
    return record


def import_addresses(directory: str | Path, csv_path: str | Path) -> dict[str, int]:
    """Copy CLICK Address.csv rows into the project.

    ``Use`` 0 is a system nickname already in the address catalog, so those
    rows are counted and skipped. ``Use`` 1 is stored. ``AddrKey`` and
    ``DataType`` are not interpreted. A bad row stops the import and names
    its line.
    """
    path = Path(csv_path)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ProjectError(f"cannot read {path}: {exc}") from exc
    reader = csv.DictReader(text.splitlines())
    if list(reader.fieldnames or []) != list(ADDRESS_COLUMNS):
        raise ProjectError("address file header is not the CLICK Address.csv columns")
    imported = 0
    skipped = 0
    for index, row in enumerate(reader, start=2):
        use = (row.get("Use") or "").strip()
        if use == "0":
            skipped += 1
            continue
        if use != "1":
            raise ProjectError(f"line {index}: Use must be 0 or 1")
        memory = (row.get("MemoryType") or "").strip()
        address = (row.get("Address") or "").strip()
        if not address.isdigit():
            raise ProjectError(f"line {index}: Address is not a number")
        retentive = (row.get("Retentive") or "").strip()
        if retentive not in ("0", "1"):
            raise ProjectError(f"line {index}: Retentive must be 0 or 1")
        try:
            set_address(
                directory,
                memory,
                int(address),
                nickname=(row.get("Nickname") or "").strip(),
                comment=row.get("Comment") or "",
                initial=(row.get("InitialValue") or "").strip(),
                retentive=retentive == "1",
            )
        except ProjectError as exc:
            raise ProjectError(f"line {index}: {exc}") from exc
        imported += 1
    return {"imported": imported, "skipped_system": skipped}


def clear_slot(directory: str | Path, slot: int) -> None:
    root = Path(directory)
    document = load_project(root)
    kept = [row for row in document["slots"] if row["slot"] != slot]
    if len(kept) == len(document["slots"]):
        raise ProjectError(f"slot {slot} is empty")
    document["slots"] = kept
    _write(root, document)


def ladder_text(directory: str | Path) -> str:
    root = Path(directory)
    document = load_project(root)
    return _ladder_path(root, document).read_text(encoding="utf-8")


def set_address(
    directory: str | Path,
    memory: str,
    number: int,
    nickname: str = "",
    comment: str = "",
    initial: str = "",
    retentive: bool = False,
) -> dict:
    root = Path(directory)
    document = load_project(root)
    record = _validate_row(memory, number, nickname, comment, initial, retentive, document["addresses"])
    rows = [row for row in document["addresses"] if not _same(row, memory, number)]
    rows.append(record)
    rows.sort(key=lambda row: (row["memory"], row["number"]))
    document["addresses"] = rows
    _write(root, document)
    return record


def remove_address(directory: str | Path, memory: str, number: int) -> None:
    root = Path(directory)
    document = load_project(root)
    kept = [row for row in document["addresses"] if not _same(row, memory, number)]
    if len(kept) == len(document["addresses"]):
        raise ProjectError(f"{memory}{number} is not in the project")
    document["addresses"] = kept
    _write(root, document)


def resolved_rungs(directory: str | Path) -> Rungs:
    root = Path(directory)
    document = load_project(root)
    text = _ladder_path(root, document).read_text(encoding="utf-8")
    names = _nickname_map(document["addresses"])
    rungs = parse_ladder(text)
    return [_resolve_rung(rung, names) for rung in rungs]


def project_image(directory: str | Path) -> bytes:
    return type1_image(resolved_rungs(directory))


def used_addresses(directory: str | Path) -> list[dict[str, int | str]]:
    """Addresses the ladder names after nickname resolution, in first-use order."""
    found: list[dict[str, int | str]] = []
    seen: set[tuple[str, int]] = set()
    for rung in resolved_rungs(directory):
        for _mnemonic, operand in rung:
            for token in operand.split():
                parsed = parse_address(token)
                if parsed is None or parsed in seen:
                    continue
                seen.add(parsed)
                found.append({"memory": parsed[0], "number": parsed[1]})
    return found


def missing_addresses(directory: str | Path) -> list[str]:
    """Ladder addresses that have no project row. The ladder still encodes."""
    document = load_project(directory)
    listed = {(row["memory"], row["number"]) for row in document["addresses"]}
    return [
        f"{row['memory']}{row['number']}"
        for row in used_addresses(directory)
        if (row["memory"], row["number"]) not in listed
    ]


def _validate_row(
    memory: str,
    number: int,
    nickname: str,
    comment: str,
    initial: str,
    retentive: bool,
    existing: list[dict],
) -> dict:
    try:
        info = describe(f"{memory}{number}")
    except ValueError as exc:
        raise ProjectError(str(exc)) from exc
    if info["memory"] != memory or info["number"] != number:
        raise ProjectError(f"{memory}{number} is not a CLICK address")
    nickname = nickname.strip()
    if nickname:
        _check_nickname(nickname, existing, memory, number)
    system = info.get("system_nickname", "")
    if system and nickname and nickname != system:
        raise ProjectError(f"{memory}{number} is system nickname {system}")
    if initial and not info["can_change_initial"]:
        raise ProjectError(f"{memory}{number} does not take an initial value")
    if retentive and not info["can_change_retentive"]:
        raise ProjectError(f"{memory}{number} cannot be retentive")
    if info["datatype"] == "BIT" and initial not in ("", "0", "1"):
        raise ProjectError("a bit initial value is 0 or 1")
    return {
        "memory": memory,
        "number": number,
        "nickname": nickname,
        "comment": comment,
        "initial": initial,
        "retentive": bool(retentive),
    }


def _check_nickname(nickname: str, existing: list[dict], memory: str, number: int) -> None:
    if not _NICKNAME.fullmatch(nickname):
        raise ProjectError(
            "a nickname starts with a letter, then letters, digits, or underscore, at most 24 characters"
        )
    if nickname.upper() in RESERVED or nickname.upper() in OP or nickname.upper() in BOXES:
        raise ProjectError(f"{nickname} is a reserved word")
    if parse_address(nickname) is not None:
        raise ProjectError(f"{nickname} is an address, not a nickname")
    if system_for(nickname) is not None:
        raise ProjectError(f"{nickname} is a system nickname")
    for row in existing:
        if row.get("nickname", "").casefold() == nickname.casefold() and not _same(row, memory, number):
            raise ProjectError(f"nickname {nickname} is already used")


def _nickname_map(rows: list[dict]) -> dict[str, str]:
    names: dict[str, str] = {}
    for row in rows:
        nickname = row.get("nickname") or ""
        if nickname:
            names[nickname] = f"{row['memory']}{row['number']}"
    return names


def _resolve_rung(rung: list[tuple[str, str]], names: dict[str, str]) -> list[tuple[str, str]]:
    return [(mnemonic, _resolve_operand(mnemonic, operand, names)) for mnemonic, operand in rung]


def _resolve_operand(mnemonic: str, operand: str, names: dict[str, str]) -> str:
    if mnemonic in _PRESET:
        bit, _, preset = operand.partition(" ")
        if not preset:
            return operand
        return f"{_resolve_token(bit, names)} {preset}"
    if mnemonic in FFFF:
        return operand
    if not operand:
        return operand
    return " ".join(_resolve_token(token, names) for token in operand.split())


def _resolve_token(token: str, names: dict[str, str]) -> str:
    folded = token.casefold()
    for nickname, address in names.items():
        if nickname.casefold() == folded:
            return address
    named = system_for(token)
    if named is not None:
        return f"{named['memory']}{named['number']}"
    if parse_address(token) is None and not token.isdigit():
        raise ProjectError(f"unknown nickname {token}")
    return token


def _ladder_path(root: Path, document: dict) -> Path:
    name = document.get("ladder")
    if not isinstance(name, str) or not name:
        raise ProjectError("project ladder file is missing")
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ProjectError("ladder path must stay inside the project directory")
    if not path.is_file():
        raise ProjectError(f"ladder file {name} is missing")
    return path


def _validate_hardware(document: dict) -> None:
    cpu_name = document.get("cpu")
    if not isinstance(cpu_name, str) or not cpu_name:
        raise ProjectError("project cpu is missing")
    try:
        cpu = require_cpu(cpu_name)
    except ModuleError as exc:
        raise ProjectError(str(exc)) from exc
    slots = document["slots"]
    if not isinstance(slots, list):
        raise ProjectError("project slots must be a list")
    seen: set[int] = set()
    for row in slots:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("slot"), int)
            or isinstance(row.get("slot"), bool)
            or not isinstance(row.get("module"), str)
        ):
            raise ProjectError("a slot row is {slot, module}")
        number = row["slot"]
        if number in seen:
            raise ProjectError(f"slot {number} is repeated")
        seen.add(number)
        if number < 1 or number > cpu["option_slots"]:
            raise ProjectError(f"{cpu['name']} has {cpu['option_slots']} option slots")
        try:
            require_option(row["module"])
        except ModuleError as exc:
            raise ProjectError(str(exc)) from exc


def _same(row: dict, memory: str, number: int) -> bool:
    return row.get("memory") == memory and row.get("number") == number


def _write(root: Path, document: dict) -> None:
    (root / "project.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
