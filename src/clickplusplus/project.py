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
from .config import (
    IO_MODULE_ID_BY_NAME,
    ConfigError,
    build_config,
    parse_config,
    patch_serial_port,
)
from .image import decode_image, type1_image
from .ladder import format_ladder, instruction_count, parse_ladder
from .math_expr import resolve_math_identifiers
from .mnemonic import BOXES, FFFF, MATH_OPS, OP, Rungs, encode_words
from .modules import ModuleError, require_cpu, require_option
from .nodered import (
    NODERED_PORT,
    NodeRedError,
    load_flows,
    save_flows,
    scaffold_plc_dashboard,
    validate_flows,
)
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
        "io_slots": [],
        "ethernet": {
            "ip": "0.0.0.0",
            "subnet_mask": "255.255.255.0",
            "gateway": "0.0.0.0",
            "dhcp": False,
            "modbus_port": 502,
            "plc_name": "",
        },
        "serial_ports": {},
        "nodered": None,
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
    document.setdefault("io_slots", [])
    document.setdefault("ethernet", {})
    document.setdefault("serial_ports", {})
    document.setdefault("nodered", None)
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


def set_io_slot(directory: str | Path, slot: int, name: str) -> dict[str, int | str]:
    """Record a C0 expansion I/O module in slot 1..8 of the project."""
    root = Path(directory)
    document = load_project(root)
    if not 1 <= slot <= 8:
        raise ProjectError(f"expansion I/O slot {slot} is outside 1..8")
    key = name.strip().upper()
    if key not in IO_MODULE_ID_BY_NAME or key == "EMPTY":
        raise ProjectError(f"unknown expansion I/O module {name!r}")
    rows = [row for row in document["io_slots"] if row["slot"] != slot]
    record: dict[str, int | str] = {"slot": slot, "module": key}
    rows.append(record)
    rows.sort(key=lambda row: row["slot"])
    document["io_slots"] = rows
    _write(root, document)
    return record


def clear_io_slot(directory: str | Path, slot: int) -> None:
    root = Path(directory)
    document = load_project(root)
    kept = [row for row in document["io_slots"] if row["slot"] != slot]
    if len(kept) == len(document["io_slots"]):
        raise ProjectError(f"expansion I/O slot {slot} is empty")
    document["io_slots"] = kept
    _write(root, document)


def set_ethernet(
    directory: str | Path,
    *,
    ip: str | None = None,
    subnet_mask: str | None = None,
    gateway: str | None = None,
    dhcp: bool | None = None,
    modbus_port: int | None = None,
    plc_name: str | None = None,
) -> dict[str, object]:
    """Record Ethernet Port 1 settings in ``project.json`` for Type-2 config synthesis."""
    root = Path(directory)
    document = load_project(root)
    eth: dict[str, object] = dict(document.get("ethernet") or {})
    if ip is not None:
        eth["ip"] = ip
    if subnet_mask is not None:
        eth["subnet_mask"] = subnet_mask
    if gateway is not None:
        eth["gateway"] = gateway
    if dhcp is not None:
        eth["dhcp"] = dhcp
    if modbus_port is not None:
        eth["modbus_port"] = modbus_port
    if plc_name is not None:
        eth["plc_name"] = plc_name
    document["ethernet"] = eth
    # Validate immediately by building the config in memory.
    try:
        _build_project_config(document)
    except ConfigError as exc:
        raise ProjectError(str(exc)) from exc
    _write(root, document)
    return eth


def _build_project_config(document: dict) -> bytes:
    eth = document.get("ethernet") or {}
    opt_map: dict[int, str | int] = {
        int(row["slot"]): str(row["module"]) for row in document.get("slots") or []
    }
    io_map: dict[int, str | int] = {
        int(row["slot"]): str(row["module"]) for row in document.get("io_slots") or []
    }
    img = build_config(
        cpu=str(document["cpu"]),
        ip=str(eth.get("ip") or "0.0.0.0"),
        subnet_mask=str(eth.get("subnet_mask") or "255.255.255.0"),
        gateway=str(eth.get("gateway") or "0.0.0.0"),
        dhcp=bool(eth.get("dhcp", False)),
        modbus_port=int(eth.get("modbus_port", 502)),
        plc_name=str(eth.get("plc_name") or ""),
        option_slots=opt_map,
        io_slots=io_map,
    )
    serial_ports = document.get("serial_ports") or {}
    if isinstance(serial_ports, dict):
        for port_key, port_num in (("port2", 2), ("port3", 3)):
            cfg = serial_ports.get(port_key)
            if isinstance(cfg, dict) and cfg:
                img = patch_serial_port(
                    img,
                    port_num,
                    protocol=cfg.get("protocol"),
                    baud=cfg.get("baud"),
                    parity=cfg.get("parity"),
                    node_address=cfg.get("node_address"),
                    timeout_ms=cfg.get("timeout_ms"),
                    delay_code=cfg.get("delay_code"),
                )
    return img


def set_serial(
    directory: str | Path,
    port: int,
    *,
    protocol: str | int | None = None,
    baud: int | None = None,
    parity: str | None = None,
    node_address: int | None = None,
    timeout_ms: int | None = None,
    delay_code: int | None = None,
) -> dict[str, object]:
    """Record Serial Port 2 or Port 3 settings in ``project.json`` for Type-2 config synthesis."""
    if port not in (2, 3):
        raise ProjectError(f"serial port must be 2 or 3, got {port}")
    root = Path(directory)
    document = load_project(root)
    serial_ports: dict[str, dict[str, object]] = dict(document.get("serial_ports") or {})
    key = f"port{port}"
    entry: dict[str, object] = dict(serial_ports.get(key) or {})
    if protocol is not None:
        entry["protocol"] = protocol
    if baud is not None:
        entry["baud"] = baud
    if parity is not None:
        entry["parity"] = parity
    if node_address is not None:
        entry["node_address"] = node_address
    if timeout_ms is not None:
        entry["timeout_ms"] = timeout_ms
    if delay_code is not None:
        entry["delay_code"] = delay_code
    serial_ports[key] = entry
    document["serial_ports"] = serial_ports
    try:
        _build_project_config(document)
    except ConfigError as exc:
        raise ProjectError(str(exc)) from exc
    _write(root, document)
    return entry


def init_project_nodered(
    directory: str | Path,
    *,
    host: str = "",
    port: int = NODERED_PORT,
    tab: str | None = None,
    reads: list[tuple[str, int, str]] | None = None,
    writes: list[tuple[str, str]] | None = None,
    poll_s: float = 1.0,
    flows_file: str = "flows.json",
    overwrite: bool = False,
) -> dict[str, object]:
    """Scaffold a validated C2-NRED ``flows.json`` inside a project directory and link it."""
    root = Path(directory)
    document = load_project(root)
    target = (root / flows_file).resolve()
    if not target.is_relative_to(root.resolve()):
        raise ProjectError("Node-RED flows path must stay inside the project directory")
    if target.exists() and not overwrite:
        raise ProjectError(f"{flows_file} already exists in {root}; pass overwrite=True to replace it")
    # Infer safe C command bits from project addresses when caller omits explicit writes.
    inferred_writes = writes
    if inferred_writes is None:
        inferred_writes = [
            (f"{row['memory']}{row['number']}", row.get("nickname") or f"{row['memory']}{row['number']}")
            for row in document.get("addresses") or []
            if row.get("memory") == "C"
        ][:8]
    tab_label = tab or str((document.get("ethernet") or {}).get("plc_name") or f"{document['cpu']} Control")
    try:
        flows = scaffold_plc_dashboard(
            tab_name=tab_label,
            reads=reads,
            writes=inferred_writes or None,
            poll_seconds=poll_s,
        )
        report = validate_flows(flows)
    except NodeRedError as exc:
        raise ProjectError(str(exc)) from exc
    if not report["valid"]:
        raise ProjectError(f"generated Node-RED flow failed validation: {report['errors']}")
    save_flows(target, flows)
    nr_meta: dict[str, object] = {
        "host": host,
        "port": port,
        "flows": flows_file,
    }
    document["nodered"] = nr_meta
    _write(root, document)
    return {
        "nodered": nr_meta,
        "path": str(target),
        "nodes": len(flows),
        "validation": report,
    }


def project_nodered_flows(
    directory: str | Path,
    *,
    allow_y_writes: bool = False,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Load and validate the project's linked Node-RED ``flows.json``."""
    root = Path(directory)
    document = load_project(root)
    nr = document.get("nodered")
    if not isinstance(nr, dict) or not nr.get("flows"):
        raise ProjectError("project has no linked Node-RED flows; run 'project nodered-init' first")
    flows_rel = str(nr["flows"])
    path = (root / flows_rel).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ProjectError("Node-RED flows path must stay inside the project directory")
    if not path.is_file():
        raise ProjectError(f"Node-RED flows file {flows_rel} is missing")
    try:
        flows = load_flows(path)
        report = validate_flows(flows, allow_y_writes=allow_y_writes)
    except NodeRedError as exc:
        raise ProjectError(str(exc)) from exc
    if not report["valid"]:
        raise ProjectError(f"Node-RED flow validation failed: {'; '.join(str(e) for e in report['errors'])}")
    return flows, report


def check_project(directory: str | Path, *, allow_y_writes: bool = False) -> dict[str, object]:
    """Run a complete offline pre-flight check: ladder, Type-2 config, and optional Node-RED."""
    document = load_project(directory)
    rungs = resolved_rungs(directory)
    ladder_img = type1_image(rungs)
    if encode_words(decode_image(ladder_img)) != encode_words(rungs):
        raise ProjectError("ladder decode did not reproduce encoded words")
    cfg_img = project_config(directory)
    cfg_parsed = parse_config(cfg_img)
    missing = missing_addresses(directory)
    result: dict[str, object] = {
        "cpu": document["cpu"],
        "instructions": instruction_count(rungs),
        "ladder_bytes": len(ladder_img),
        "config_bytes": len(cfg_img),
        "config_crc32": cfg_parsed["crc32"],
        "missing_addresses": missing,
    }
    nr = document.get("nodered")
    if isinstance(nr, dict) and nr.get("flows"):
        flows, report = project_nodered_flows(directory, allow_y_writes=allow_y_writes)
        result["nodered"] = {
            "host": nr.get("host", ""),
            "port": nr.get("port", NODERED_PORT),
            "flows": nr["flows"],
            "nodes": len(flows),
            "valid": report["valid"],
            "warnings": report["warnings"],
        }
    return result


def project_config(directory: str | Path) -> bytes:
    """Synthesize a complete 120,144-byte Type-2 system config from ``project.json``."""
    document = load_project(directory)
    try:
        return _build_project_config(document)
    except ConfigError as exc:
        raise ProjectError(str(exc)) from exc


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


_OPERAND_TOKEN_RE = re.compile(r'"[^"]*"|\S+')
_NUMERIC_LITERAL_RE = re.compile(
    r"^(?:[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|0[xX][0-9A-Fa-f]+|[HW][+-]?\d+|U[HW][0-9A-Fa-f]+|F[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)$"
)


def used_addresses(directory: str | Path) -> list[dict[str, int | str]]:
    """Addresses the ladder names after nickname resolution, in first-use order."""
    found: list[dict[str, int | str]] = []
    seen: set[tuple[str, int]] = set()
    for rung in resolved_rungs(directory):
        for mnemonic, operand in rung:
            if mnemonic in MATH_OPS:
                tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", operand)
            else:
                tokens = _OPERAND_TOKEN_RE.findall(operand)
            for token in tokens:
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
    if mnemonic in FFFF or not operand:
        return operand
    if mnemonic in MATH_OPS:
        if "=" in operand:
            left, right = operand.split("=", 1)
            dst = _resolve_token(left.strip(), names)
            expr = resolve_math_identifiers(right.strip(), lambda tok: _resolve_token(tok, names))
            return f"{dst} = {expr}"
        parts = operand.split(None, 1)
        if len(parts) == 2:
            dst = _resolve_token(parts[0], names)
            expr = resolve_math_identifiers(parts[1], lambda tok: _resolve_token(tok, names))
            return f"{dst} {expr}"
        return operand
    return " ".join(_resolve_token(token, names) for token in _OPERAND_TOKEN_RE.findall(operand))


def _resolve_token(token: str, names: dict[str, str]) -> str:
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return token
    if token.upper() == "CONT":
        return "CONT"
    folded = token.casefold()
    for nickname, address in names.items():
        if nickname.casefold() == folded:
            return address
    named = system_for(token)
    if named is not None:
        return f"{named['memory']}{named['number']}"
    if parse_address(token) is None and not _NUMERIC_LITERAL_RE.fullmatch(token):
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
