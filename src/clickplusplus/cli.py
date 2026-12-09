"""Agent-facing command line. Pass ``--json`` for one object on stdout.

Exit 0 is success. Exit 1 is an error. Exit 2 is a CPU write that was
refused because ``--commit`` was not passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import __version__
from .catalog import CatalogError, describe, memories, ranges, system_names
from .client import AlreadyInTransfer, Client, ProtocolError, wait_for_transfer
from .coverage import coverage
from .image import ImageError, decode_image, require_type1, type1_image
from .ladder import LadderError, format_ladder, instruction_count, load_ladder
from .menu import MenuError, families
from .mnemonic import MnemonicError, encode_words, instruction_catalog
from .modules import ModuleError, find_module, list_modules
from .programs import bench_rungs, end_rungs, machine1_rungs
from .setup import SetupError, setup_keys
from .project import (
    ProjectError,
    clear_slot,
    init_project,
    load_project,
    missing_addresses,
    project_image,
    remove_address,
    resolved_rungs,
    import_addresses,
    set_address,
    set_cpu,
    set_slot,
)
from .transport import SerialTransport, TransportError, default_port, list_ports

REFUSED = 2
EXAMPLES = {
    "end": end_rungs,
    "end-bare": lambda: end_rungs(bare=True),
    "bench": bench_rungs,
    "machine1": machine1_rungs,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clickplusplus",
        description="Author CLICK C2 ladder and download the type-1 file over USB.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    common = argparse.ArgumentParser(add_help=False)
    # SUPPRESS keeps ``--json`` before the subcommand from being reset to false.
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="print one JSON object on stdout",
    )
    parser.add_argument("--json", action="store_true", help="print one JSON object on stdout")
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser("check", parents=[common], help="encode a ladder and decode it back")
    check_p.add_argument("ladder")
    check_p.set_defaults(func=cmd_check)

    encode_p = sub.add_parser("encode", parents=[common], help="write a type-1 image")
    encode_p.add_argument("ladder")
    encode_p.add_argument("--out", type=Path)
    encode_p.set_defaults(func=cmd_encode)

    decode_p = sub.add_parser("decode", parents=[common], help="decode a type-1 image or mnemonic file")
    decode_p.add_argument("image")
    decode_p.set_defaults(func=cmd_decode)

    inst_p = sub.add_parser("instructions", parents=[common], help="list mnemonics this encoder emits")
    inst_p.set_defaults(func=cmd_instructions)

    family_p = sub.add_parser("families", parents=[common], help="list the CLICK editor instruction menu")
    family_p.add_argument("--group", choices=("contact", "coil", "box"))
    family_p.set_defaults(func=cmd_families)

    setup_p = sub.add_parser("setup", parents=[common], help="list software-setup template key names")
    setup_p.add_argument("section", nargs="?")
    setup_p.set_defaults(func=cmd_setup)

    example_p = sub.add_parser("example", parents=[common], help="print a ladder that round-tripped")
    example_p.add_argument("name", choices=sorted(EXAMPLES))
    example_p.set_defaults(func=cmd_example)

    port_parent = argparse.ArgumentParser(add_help=False)
    port_parent.add_argument(
        "--port",
        default=default_port(),
        help="serial port (default /dev/ttyACM0 on Linux; e.g. COM3 on Windows)",
    )

    ports_p = sub.add_parser("ports", parents=[common], help="list available USB serial ports")
    ports_p.set_defaults(func=cmd_ports)

    ident_p = sub.add_parser("identity", parents=[common, port_parent], help="read CPU identity")
    ident_p.set_defaults(func=cmd_identity)

    read_p = sub.add_parser("read", parents=[common, port_parent], help="read the type-1 file")
    read_p.add_argument("--out", type=Path)
    read_p.add_argument("--length", type=int, help="exact byte count; default scans until padding")
    read_p.set_defaults(func=cmd_read)

    write_p = sub.add_parser("write", parents=[common, port_parent], help="download a ladder or a type-1 image")
    write_p.add_argument("ladder", nargs="?")
    write_p.add_argument("--image", type=Path, help="type-1 file to send unchanged")
    write_p.add_argument("--commit", action="store_true", help="actually write the CPU")
    write_p.set_defaults(func=cmd_write)

    transfer_p = sub.add_parser(
        "transfer",
        parents=[common, port_parent],
        help="enter transfer mode if identity byte 5 is not already 0x7D",
    )
    transfer_p.add_argument("--commit", action="store_true", help="allow the USB reset")
    transfer_p.set_defaults(func=cmd_transfer)

    map_p = sub.add_parser("addresses", parents=[common], help="list memory spans from the CLICK map")
    map_p.add_argument("--memory", choices=memories())
    map_p.add_argument("--system", action="store_true", help="list system nicknames")
    map_p.set_defaults(func=cmd_addresses)

    one_p = sub.add_parser("address", parents=[common], help="explain one address or system nickname")
    one_p.add_argument("name")
    one_p.set_defaults(func=cmd_address)

    cover_p = sub.add_parser("coverage", parents=[common], help="what this tool can and cannot do")
    cover_p.set_defaults(func=cmd_coverage)

    modules_p = sub.add_parser("modules", parents=[common], help="list C2 CPUs and option modules")
    modules_p.add_argument("--kind", choices=("cpu", "option"))
    modules_p.set_defaults(func=cmd_modules)

    module_p = sub.add_parser("module", parents=[common], help="explain one C2 module")
    module_p.add_argument("name")
    module_p.set_defaults(func=cmd_module)

    project_p = sub.add_parser("project", parents=[common], help="ladder plus address nicknames")
    project_sub = project_p.add_subparsers(dest="project_cmd", required=True)
    init_p = project_sub.add_parser("init", parents=[common], help="create an empty project")
    init_p.add_argument("directory")
    init_p.add_argument("--cpu", default="C2-01CPU", help="C2 CPU part number")
    init_p.set_defaults(func=cmd_project_init)
    cpu_p = project_sub.add_parser("cpu", parents=[common], help="record the C2 CPU; does not download it")
    cpu_p.add_argument("directory")
    cpu_p.add_argument("name")
    cpu_p.set_defaults(func=cmd_project_cpu)
    slot_p = project_sub.add_parser("slot", parents=[common], help="record an option module; does not download it")
    slot_p.add_argument("directory")
    slot_p.add_argument("slot", type=int)
    slot_p.add_argument("name", nargs="?")
    slot_p.add_argument("--clear", action="store_true")
    slot_p.set_defaults(func=cmd_project_slot)
    show_p = project_sub.add_parser("show", parents=[common], help="show project address rows")
    show_p.add_argument("directory")
    show_p.set_defaults(func=cmd_project_show)
    set_p = project_sub.add_parser("address", parents=[common], help="add or replace an address row")
    set_p.add_argument("directory")
    set_p.add_argument("address", help="C321, Y301, DS1, ...")
    set_p.add_argument("--nickname", default="")
    set_p.add_argument("--comment", default="")
    set_p.add_argument("--initial", default="")
    set_p.add_argument("--retentive", action="store_true")
    set_p.add_argument("--remove", action="store_true")
    set_p.set_defaults(func=cmd_project_address)
    import_p = project_sub.add_parser(
        "import-addresses", parents=[common], help="copy Use=1 rows from a CLICK Address.csv",
    )
    import_p.add_argument("directory")
    import_p.add_argument("csv")
    import_p.set_defaults(func=cmd_project_import)
    check_project = project_sub.add_parser("check", parents=[common], help="resolve nicknames and encode")
    check_project.add_argument("directory")
    check_project.set_defaults(func=cmd_project_check)
    encode_project = project_sub.add_parser("encode", parents=[common], help="write the type-1 image")
    encode_project.add_argument("directory")
    encode_project.add_argument("--out", type=Path)
    encode_project.set_defaults(func=cmd_project_encode)
    write_project = project_sub.add_parser(
        "write", parents=[common, port_parent], help="download the project",
    )
    write_project.add_argument("directory")
    write_project.add_argument("--commit", action="store_true")
    write_project.set_defaults(func=cmd_project_write)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (
        MnemonicError, ImageError, LadderError, ProtocolError, TransportError,
        TimeoutError, ProjectError, CatalogError, ModuleError, MenuError, SetupError,
    ) as exc:
        return fail(args, str(exc))
    except BrokenPipeError:
        return 0


def cmd_check(args: argparse.Namespace) -> int:
    rungs = load_ladder(args.ladder)
    image = type1_image(rungs)
    again = encode_words(decode_image(image))
    if again != encode_words(rungs):
        raise MnemonicError("decode did not reproduce the encoded words")
    return ok(args, "check", {
        "instructions": instruction_count(rungs),
        "bytes": len(image),
        "sha256": _sha(image),
    }, f"{instruction_count(rungs)} instructions, {len(image)} bytes, {_sha(image)}")


def cmd_encode(args: argparse.Namespace) -> int:
    rungs = load_ladder(args.ladder)
    image = type1_image(rungs)
    if args.out:
        _write_bytes(args.out, image)
    payload = {
        "instructions": instruction_count(rungs),
        "bytes": len(image),
        "sha256": _sha(image),
        "path": str(args.out) if args.out else "",
    }
    if args.json and not args.out:
        payload["image_hex"] = image.hex()
    text = f"{len(image)} bytes {_sha(image)}"
    if not args.json and not args.out:
        text = image.hex()
    return ok(args, "encode", payload, text)


def cmd_decode(args: argparse.Namespace) -> int:
    data = Path(args.image).read_bytes()
    rungs = decode_image(data)
    ladder = format_ladder(rungs)
    if args.json:
        return ok(args, "decode", {
            "instructions": instruction_count(rungs),
            "bytes": len(data),
            "ladder": ladder,
        })
    sys.stdout.write(ladder)
    return 0


def cmd_instructions(args: argparse.Namespace) -> int:
    rows = instruction_catalog()
    if args.json:
        return ok(args, "instructions", {"instructions": rows})
    for row in rows:
        operand = row["operand"] or "(none)"
        print(f"{row['mnemonic']:<8} {row['opcode']}  {row['words']} words  {operand}")
    return 0


def cmd_families(args: argparse.Namespace) -> int:
    rows = families(args.group)
    if args.json:
        return ok(args, "families", {"families": rows, "count": len(rows)})
    for row in rows:
        print(f"{row['group']:<8} {row['id']:>5}  {row['name']}")
        print(f"         {row['description']}")
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    rows = setup_keys(args.section)
    if args.section:
        section = rows[0]
        if args.json:
            return ok(args, "setup", section)
        print(section["name"])
        for key in section["keys"]:
            print(f"  {key}")
        return 0
    if args.json:
        return ok(args, "setup", {
            "sections": [{"name": row["name"], "keys": len(row["keys"])} for row in rows],
            "count": len(rows),
        })
    for row in rows:
        print(f"{row['name']:<22} {len(row['keys'])} keys")
    return 0


def cmd_addresses(args: argparse.Namespace) -> int:
    if args.system:
        rows = system_names()
        if args.memory:
            rows = [row for row in rows if row["memory"] == args.memory]
        if args.json:
            return ok(args, "addresses", {"system": rows, "count": len(rows)})
        for row in rows:
            print(f"{row['memory']}{row['number']:<6} {row['nickname']}")
        return 0
    rows = ranges()
    if args.memory:
        rows = [row for row in rows if row["memory"] == args.memory]
    if args.json:
        return ok(args, "addresses", {"ranges": rows, "count": len(rows)})
    for row in rows:
        print(
            f"{row['memory']:<4} {row['min']:>5}-{row['max']:<5} "
            f"{row['datatype']:<6} {row['access']}"
        )
    return 0


def cmd_address(args: argparse.Namespace) -> int:
    record = describe(args.name)
    if args.json:
        return ok(args, "address", record)
    nickname = record.get("system_nickname", "")
    ladder = "ladder" if record["ladder"] else "not encoded"
    print(
        f"{record['address']} {nickname} {record['datatype']} {record['access']} "
        f"{record['listed_in']} {ladder} {record['ladder_word']}".rstrip()
    )
    return 0


def cmd_coverage(args: argparse.Namespace) -> int:
    rows = coverage()
    if args.json:
        return ok(args, "coverage", {"areas": rows})
    for row in rows:
        print(f"{row['status']:<8} {row['id']}")
        print(f"         {row['detail']}")
    return 0


def cmd_modules(args: argparse.Namespace) -> int:
    rows = list_modules(args.kind)
    if args.json:
        return ok(args, "modules", {"modules": rows, "count": len(rows)})
    for row in rows:
        print(f"{row['kind']:<6} {row['name']:<14} {row['current_ma']} mA  {row['description']}")
    return 0


def cmd_module(args: argparse.Namespace) -> int:
    record = find_module(args.name)
    if args.json:
        return ok(args, "module", record)
    print(f"{record['name']} {record['kind']} slots={record['option_slots']} {record['current_ma']} mA")
    print(record["description"])
    return 0


def cmd_project_init(args: argparse.Namespace) -> int:
    root = init_project(args.directory, cpu=args.cpu)
    document = load_project(root)
    return ok(args, "project-init", {"path": str(root), "cpu": document["cpu"]}, f"created {root}")


def cmd_project_cpu(args: argparse.Namespace) -> int:
    cpu = set_cpu(args.directory, args.name)
    return ok(args, "project-cpu", {"cpu": cpu["name"], "option_slots": cpu["option_slots"]}, cpu["name"])


def cmd_project_slot(args: argparse.Namespace) -> int:
    if args.clear:
        clear_slot(args.directory, args.slot)
        return ok(args, "project-slot", {"slot": args.slot, "cleared": True}, f"cleared slot {args.slot}")
    if not args.name:
        return fail(args, "slot needs a module name, or --clear")
    record = set_slot(args.directory, args.slot, args.name)
    return ok(args, "project-slot", record, f"slot {record['slot']} {record['module']}")


def cmd_project_show(args: argparse.Namespace) -> int:
    document = load_project(args.directory)
    if args.json:
        return ok(args, "project-show", {"project": document})
    slots = document.get("slots") or []
    fitted = ", ".join(f"{row['slot']}={row['module']}" for row in slots) or "none"
    print(f"{document['cpu']} option modules {fitted}")
    print(f"{document['ladder']} {len(document['addresses'])} addresses")
    for row in document["addresses"]:
        nickname = row["nickname"] or "-"
        print(f"{row['memory']}{row['number']:<6} {nickname} {row['comment']}")
    return 0


def cmd_project_address(args: argparse.Namespace) -> int:
    parsed = describe(args.address)
    if args.remove:
        remove_address(args.directory, parsed["memory"], parsed["number"])
        return ok(args, "project-address", {"removed": parsed["address"]}, f"removed {parsed['address']}")
    record = set_address(
        args.directory,
        parsed["memory"],
        parsed["number"],
        nickname=args.nickname,
        comment=args.comment,
        initial=args.initial,
        retentive=args.retentive,
    )
    return ok(args, "project-address", {"address": record}, f"set {record['memory']}{record['number']}")


def cmd_project_import(args: argparse.Namespace) -> int:
    result = import_addresses(args.directory, args.csv)
    text = f"imported {result['imported']}, skipped {result['skipped_system']} system rows"
    return ok(args, "project-import-addresses", result, text)


def cmd_project_check(args: argparse.Namespace) -> int:
    rungs = resolved_rungs(args.directory)
    image = project_image(args.directory)
    missing = missing_addresses(args.directory)
    text = f"{instruction_count(rungs)} instructions, {len(image)} bytes, {_sha(image)}"
    if missing:
        text += f", {len(missing)} ladder addresses have no project row"
    return ok(args, "project-check", {
        "instructions": instruction_count(rungs),
        "bytes": len(image),
        "sha256": _sha(image),
        "missing_addresses": missing,
    }, text)


def cmd_project_encode(args: argparse.Namespace) -> int:
    image = project_image(args.directory)
    if args.out:
        _write_bytes(args.out, image)
    payload = {"bytes": len(image), "sha256": _sha(image), "path": str(args.out) if args.out else ""}
    if args.json and not args.out:
        payload["image_hex"] = image.hex()
    text = image.hex() if not args.json and not args.out else f"{len(image)} bytes {_sha(image)}"
    return ok(args, "project-encode", payload, text)


def cmd_project_write(args: argparse.Namespace) -> int:
    image = project_image(args.directory)
    summary = {
        "port": args.port,
        "bytes": len(image),
        "sha256": _sha(image),
        "instructions": instruction_count(resolved_rungs(args.directory)),
    }
    if not args.commit:
        summary["error"] = "refusing to write the CPU without --commit"
        return finish(args, "project-write", summary, False, REFUSED, summary["error"])
    with SerialTransport(args.port) as transport:
        Client(transport).write_image(image)
    summary["match"] = True
    return ok(args, "project-write", summary, f"wrote {len(image)} bytes, readback matched")


def cmd_example(args: argparse.Namespace) -> int:
    rungs = EXAMPLES[args.name]()
    ladder = format_ladder(rungs)
    if args.json:
        return ok(args, "example", {"name": args.name, "ladder": ladder})
    sys.stdout.write(ladder)
    return 0


def cmd_ports(args: argparse.Namespace) -> int:
    rows = list_ports()
    if args.json:
        return ok(args, "ports", {"ports": rows, "count": len(rows)})
    for row in rows:
        if row["device"] and row["device"] != row["port"]:
            print(f"{row['port']:<8} {row['device']}")
        else:
            print(row["port"])
    return 0


def cmd_identity(args: argparse.Namespace) -> int:
    with SerialTransport(args.port) as transport:
        ident = Client(transport).identity()
    ident["port"] = args.port
    mode = ident["mode"]
    text = (
        f"{args.port} type 0x{ident['type_byte']:02X} "
        f"byte5 0x{mode:02X} transfer {ident['transfer']}"
    )
    return ok(args, "identity", ident, text)


def cmd_read(args: argparse.Namespace) -> int:
    with SerialTransport(args.port) as transport:
        client = Client(transport)
        client.require_transfer()
        if args.length is None:
            image = client.read_scan()
        else:
            image = client.read_exact(args.length)
    if args.out:
        _write_bytes(args.out, image)
    payload = {
        "port": args.port,
        "bytes": len(image),
        "sha256": _sha(image),
        "path": str(args.out) if args.out else "",
    }
    try:
        payload["instructions"] = instruction_count(decode_image(image))
    except (ImageError, MnemonicError):
        payload["instructions"] = None
    if args.json and not args.out:
        payload["image_hex"] = image.hex()
    text = f"{len(image)} bytes {_sha(image)}"
    if not args.json and not args.out:
        text = image.hex()
    return ok(args, "read", payload, text)


def cmd_write(args: argparse.Namespace) -> int:
    if bool(args.ladder) == bool(args.image):
        raise LadderError("pass a ladder file or --image, not both")
    if args.image:
        image = Path(args.image).read_bytes()
        require_type1(image)
        instructions = None
        try:
            instructions = instruction_count(decode_image(image))
        except (ImageError, MnemonicError):
            instructions = None
    else:
        rungs = load_ladder(args.ladder)
        image = type1_image(rungs)
        instructions = instruction_count(rungs)
    summary = {
        "port": args.port,
        "bytes": len(image),
        "sha256": _sha(image),
        "instructions": instructions,
    }
    if not args.commit:
        summary["error"] = "refusing to write the CPU without --commit"
        return finish(args, "write", summary, False, REFUSED, summary["error"])
    with SerialTransport(args.port) as transport:
        Client(transport).write_image(image)
    summary["match"] = True
    return ok(args, "write", summary, f"wrote {len(image)} bytes, readback matched")


def cmd_transfer(args: argparse.Namespace) -> int:
    if not args.commit:
        return fail(args, "refusing to enter transfer mode without --commit", REFUSED)
    sent = True
    ident: dict[str, object] | None = None
    with SerialTransport(args.port) as transport:
        client = Client(transport)
        try:
            client.enter_transfer()
        except AlreadyInTransfer:
            sent = False
            ident = client.identity()
    if sent:
        ident = wait_for_transfer(args.port)
    assert ident is not None
    payload = {
        "port": args.port,
        "sent": sent,
        "transfer": True,
        "mode": ident["mode"],
    }
    text = "already in transfer mode" if not sent else "entered transfer mode"
    return ok(args, "transfer", payload, text)


def ok(args: argparse.Namespace, action: str, payload: dict, text: str = "") -> int:
    return finish(args, action, payload, True, 0, text)


def fail(args: argparse.Namespace, message: str, code: int = 1) -> int:
    return finish(args, getattr(args, "command", "") or "", {"error": message}, False, code, message)


def finish(
    args: argparse.Namespace,
    action: str,
    payload: dict,
    succeeded: bool,
    code: int,
    text: str,
) -> int:
    body = {"ok": succeeded, "action": action, **payload}
    if args.json:
        json.dump(body, sys.stdout)
        sys.stdout.write("\n")
    elif text:
        stream = sys.stdout if succeeded else sys.stderr
        print(text, file=stream)
    return code


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_bytes(path: Path, data: bytes) -> None:
    path.write_bytes(data)
