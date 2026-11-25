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
from .client import AlreadyInTransfer, Client, ProtocolError, wait_for_transfer
from .image import ImageError, decode_image, require_type1, type1_image
from .ladder import LadderError, format_ladder, instruction_count, load_ladder
from .mnemonic import MnemonicError, encode_words, instruction_catalog
from .programs import bench_rungs, end_rungs, machine1_rungs
from .transport import SerialTransport, TransportError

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

    example_p = sub.add_parser("example", parents=[common], help="print a ladder that round-tripped")
    example_p.add_argument("name", choices=sorted(EXAMPLES))
    example_p.set_defaults(func=cmd_example)

    port_parent = argparse.ArgumentParser(add_help=False)
    port_parent.add_argument("--port", default="/dev/ttyACM0")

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

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (MnemonicError, ImageError, LadderError, ProtocolError, TransportError, TimeoutError) as exc:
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


def cmd_example(args: argparse.Namespace) -> int:
    rungs = EXAMPLES[args.name]()
    ladder = format_ladder(rungs)
    if args.json:
        return ok(args, "example", {"name": args.name, "ladder": ladder})
    sys.stdout.write(ladder)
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
    with SerialTransport(args.port) as transport:
        client = Client(transport)
        try:
            client.enter_transfer()
        except AlreadyInTransfer:
            sent = False
            ident = client.identity()
        else:
            ident = None
    if sent:
        ident = wait_for_transfer(args.port)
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
