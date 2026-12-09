"""Agent-facing command line. Pass ``--json`` for one object on stdout.

Exit 0 is success. Exit 1 is an error. Exit 2 is a CPU write that was
refused because ``--commit`` was not passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .catalog import CatalogError, describe, memories, ranges, system_names
from .client import (
    CONFIG_FILE_TYPE,
    MODE_NAMES,
    AlreadyInTransfer,
    Client,
    ProtocolError,
    wait_for_transfer,
)
from .config import (
    CONFIG_HEADER_KIND,
    ConfigError,
    build_config,
    parse_config,
    patch_cpu,
    patch_ethernet,
    patch_io_slots,
    patch_option_slots,
    patch_serial_port,
    validate_config,
)
from .coverage import coverage
from .crc import crc16
from .diagnostics import read_rtc, read_status, write_rtc
from .ethernet import (
    KOP_PORT,
    MODBUS_TCP_PORT,
    EthernetError,
    KopEthernetTransport,
    ModbusError,
    ModbusTcpClient,
    discover_plcs,
    read_option_slots,
)
from .image import ImageError, decode_image, require_type1, type1_header, type1_image
from .ladder import LadderError, format_ladder, instruction_count, load_ladder
from .menu import MenuError, families
from .mnemonic import MnemonicError, encode_words, instruction_catalog
from .modules import ModuleError, find_module, list_modules
from .nodered import (
    NODERED_PORT,
    NodeRedClient,
    NodeRedError,
    diff_flows,
    inspect_flows,
    load_flows,
    save_flows,
    scaffold_plc_dashboard,
    validate_flows,
)
from .programs import bench_rungs, end_rungs, machine1_rungs
from .project import (
    ProjectError,
    check_project,
    clear_io_slot,
    clear_slot,
    import_addresses,
    init_project,
    init_project_nodered,
    load_project,
    project_config,
    project_image,
    project_nodered_flows,
    remove_address,
    resolved_rungs,
    set_address,
    set_cpu,
    set_ethernet,
    set_io_slot,
    set_serial,
    set_slot,
)
from .setup import SetupError, setup_keys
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
        help="serial port (default /dev/ttyACM0 on Linux; e.g. COM4 on Windows)",
    )
    port_parent.add_argument(
        "--host",
        default="",
        help="PLC IPv4 address for KOP UDP 25425 Ethernet transport (overrides --port)",
    )
    port_parent.add_argument(
        "--bind",
        default="",
        help="local interface IPv4 to bind when using --host",
    )
    port_parent.add_argument(
        "--kop-port",
        type=int,
        default=KOP_PORT,
        help=f"KOP UDP port (default {KOP_PORT})",
    )

    ports_p = sub.add_parser("ports", parents=[common], help="list available USB serial ports")
    ports_p.set_defaults(func=cmd_ports)

    discover_p = sub.add_parser(
        "discover", parents=[common], help="discover CLICK PLUS PLCs on Ethernet (KOP UDP 25425)",
    )
    discover_p.add_argument("--bind", default="", help="local interface IPv4 to bind")
    discover_p.add_argument("--timeout", type=float, default=1.5)
    discover_p.set_defaults(func=cmd_discover)

    config_p = sub.add_parser("config", parents=[common], help="read, inspect, patch, or write type-2 system config")
    config_sub = config_p.add_subparsers(dest="config_cmd", required=True)
    cfg_read = config_sub.add_parser("read", parents=[common, port_parent], help="read type-2 system config from CPU")
    cfg_read.add_argument("--out", type=Path, required=True)
    cfg_read.add_argument("--user", default="", help="CPU username for RUN-mode read (no transfer mode)")
    cfg_read.add_argument("--password", default="", help="CPU password for RUN-mode read")
    cfg_read.set_defaults(func=cmd_config_read)
    cfg_inspect = config_sub.add_parser("inspect", parents=[common], help="inspect a type-2 config file")
    cfg_inspect.add_argument("image", type=Path)
    cfg_inspect.set_defaults(func=cmd_config_inspect)
    cfg_eth = config_sub.add_parser("set-ethernet", parents=[common], help="patch Ethernet settings in a type-2 config file")
    cfg_eth.add_argument("image", type=Path)
    cfg_eth.add_argument("--out", type=Path, required=True)
    cfg_eth.add_argument("--ip")
    cfg_eth.add_argument("--mask")
    cfg_eth.add_argument("--gateway")
    cfg_eth.add_argument("--dhcp", action="store_true", default=None)
    cfg_eth.add_argument("--static", dest="dhcp", action="store_false")
    cfg_eth.add_argument("--modbus-port", type=int)
    cfg_eth.add_argument("--name")
    cfg_eth.set_defaults(func=cmd_config_set_ethernet)
    cfg_build = config_sub.add_parser("build", parents=[common], help="synthesize a clean type-2 config file from scratch")
    cfg_build.add_argument("--out", type=Path, required=True)
    cfg_build.add_argument("--cpu", default="C2-01CPU")
    cfg_build.add_argument("--ip", default="0.0.0.0")
    cfg_build.add_argument("--mask", default="255.255.255.0")
    cfg_build.add_argument("--gateway", default="0.0.0.0")
    cfg_build.add_argument("--dhcp", action="store_true")
    cfg_build.add_argument("--modbus-port", type=int, default=502)
    cfg_build.add_argument("--name", default="")
    cfg_build.add_argument("--option-slot", action="append", default=[], help="option slot as SLOT=MODULE (e.g. 1=C2-14D1)")
    cfg_build.add_argument("--io-slot", action="append", default=[], help="expansion I/O slot as SLOT=MODULE (e.g. 1=C0-16NE3)")
    cfg_build.set_defaults(func=cmd_config_build)
    cfg_slots = config_sub.add_parser("set-slots", parents=[common], help="patch CPU, option slots, or expansion I/O slots in a type-2 config")
    cfg_slots.add_argument("image", type=Path)
    cfg_slots.add_argument("--out", type=Path, required=True)
    cfg_slots.add_argument("--cpu")
    cfg_slots.add_argument("--option-slot", action="append", default=[], help="SLOT=MODULE (1..2, or empty)")
    cfg_slots.add_argument("--io-slot", action="append", default=[], help="SLOT=MODULE (1..8, or empty)")
    cfg_slots.set_defaults(func=cmd_config_set_slots)
    cfg_serial = config_sub.add_parser("set-serial", parents=[common], help="patch Serial Port 2 or 3 fields in a type-2 config")
    cfg_serial.add_argument("image", type=Path)
    cfg_serial.add_argument("--out", type=Path, required=True)
    cfg_serial.add_argument("--port-num", type=int, choices=(2, 3), required=True)
    cfg_serial.add_argument("--node", type=int)
    cfg_serial.add_argument("--timeout-ms", type=int)
    cfg_serial.add_argument("--protocol", help="modbus, ascii, or raw byte 0..255")
    cfg_serial.add_argument("--baud", type=int, choices=(4800, 9600, 19200, 38400, 57600, 115200))
    cfg_serial.add_argument("--baud-code", type=int)
    cfg_serial.add_argument("--parity", choices=("none", "even", "odd"))
    cfg_serial.add_argument("--parity-code", type=int)
    cfg_serial.set_defaults(func=cmd_config_set_serial)
    cfg_write = config_sub.add_parser("write", parents=[common, port_parent], help="write a validated type-2 config to CPU")
    cfg_write.add_argument("image", type=Path)
    cfg_write.add_argument("--commit", action="store_true", help="actually write the CPU")
    cfg_write.set_defaults(func=cmd_config_write)

    modbus_p = sub.add_parser("modbus", parents=[common], help="read or write runtime PLC addresses over Modbus TCP")
    modbus_sub = modbus_p.add_subparsers(dest="modbus_cmd", required=True)
    mb_read = modbus_sub.add_parser("read", parents=[common], help="read runtime values over Modbus TCP")
    mb_read.add_argument("--host", required=True, help="PLC IPv4 address")
    mb_read.add_argument("--tcp-port", type=int, default=MODBUS_TCP_PORT)
    mb_read.add_argument("--unit", type=int, default=1)
    mb_read.add_argument("address", help="CLICK address (e.g. C301, DS401, X201, CTD1)")
    mb_read.add_argument("--count", type=int, default=1)
    mb_read.set_defaults(func=cmd_modbus_read)
    mb_write = modbus_sub.add_parser("write", parents=[common], help="write runtime values over Modbus TCP")
    mb_write.add_argument("--host", required=True, help="PLC IPv4 address")
    mb_write.add_argument("--tcp-port", type=int, default=MODBUS_TCP_PORT)
    mb_write.add_argument("--unit", type=int, default=1)
    mb_write.add_argument("address", help="CLICK address (e.g. C301, DS401)")
    mb_write.add_argument("values", nargs="+", help="value(s) to write")
    mb_write.add_argument("--commit", action="store_true", help="actually write the PLC")
    mb_write.set_defaults(func=cmd_modbus_write)

    ident_p = sub.add_parser("identity", parents=[common, port_parent], help="read CPU identity")
    ident_p.set_defaults(func=cmd_identity)

    slots_p = sub.add_parser(
        "slots",
        parents=[common],
        help="read live installed option-slot modules in RUN mode over Ethernet (0x43 0x0C30)",
    )
    slots_p.add_argument("--host", required=True, help="PLC IPv4 address")
    slots_p.add_argument("--bind", default="")
    slots_p.add_argument("--kop-port", type=int, default=KOP_PORT)
    slots_p.set_defaults(func=cmd_slots)

    read_p = sub.add_parser("read", parents=[common, port_parent], help="read the type-1 file")
    read_p.add_argument("--out", type=Path)
    read_p.add_argument("--length", type=int, help="exact byte count; default scans until padding")
    read_p.add_argument("--user", default="", help="CPU username for RUN-mode read (no transfer mode)")
    read_p.add_argument("--password", default="", help="CPU password for RUN-mode read")
    read_p.set_defaults(func=cmd_read)

    write_p = sub.add_parser("write", parents=[common, port_parent], help="download a ladder or a type-1 image")
    write_p.add_argument("ladder", nargs="?")
    write_p.add_argument("--image", type=Path, help="type-1 file to send unchanged")
    write_p.add_argument(
        "--header-hex",
        default="",
        help="4-byte flash header prefix in hex (e.g. 00000400); default preserves the CPU's existing header",
    )
    write_p.add_argument("--commit", action="store_true", help="actually write the CPU")
    write_p.set_defaults(func=cmd_write)

    transfer_p = sub.add_parser(
        "transfer",
        parents=[common, port_parent],
        help="enter transfer mode if identity byte 5 is not already 0x7D",
    )
    transfer_p.add_argument("--commit", action="store_true", help="allow the USB reset")
    transfer_p.set_defaults(func=cmd_transfer)

    reset_p = sub.add_parser(
        "reset",
        parents=[common, port_parent],
        help="reboot the PLC out of transfer mode back to normal RUN/STOP mode (0x0F 0x00)",
    )
    reset_p.add_argument("--commit", action="store_true", help="allow the PLC reboot")
    reset_p.set_defaults(func=cmd_reset)

    mode_p = sub.add_parser(
        "mode",
        parents=[common, port_parent],
        help="switch PLC operating mode between RUN and STOP (0x65 0x10)",
    )
    mode_p.add_argument("target_mode", choices=("run", "stop"))
    mode_p.add_argument("--commit", action="store_true", help="actually change PLC operating mode")
    mode_p.set_defaults(func=cmd_mode)

    status_p = sub.add_parser("status", parents=[common], help="read live PLC diagnostics (mode, errors, scan, RTC, IP, slots)")
    status_p.add_argument("--host", required=True, help="PLC IPv4 address")
    status_p.add_argument("--tcp-port", type=int, default=MODBUS_TCP_PORT)
    status_p.add_argument("--kop-port", type=int, default=KOP_PORT)
    status_p.add_argument("--bind", default="")
    status_p.add_argument("--unit", type=int, default=1)
    status_p.set_defaults(func=cmd_status)

    rtc_p = sub.add_parser("rtc", parents=[common], help="read or set the PLC Real-Time Clock over Modbus TCP")
    rtc_sub = rtc_p.add_subparsers(dest="rtc_cmd", required=True)
    rtc_get = rtc_sub.add_parser("get", parents=[common], help="read current PLC date and time")
    rtc_get.add_argument("--host", required=True)
    rtc_get.add_argument("--tcp-port", type=int, default=MODBUS_TCP_PORT)
    rtc_get.add_argument("--unit", type=int, default=1)
    rtc_get.set_defaults(func=cmd_rtc_get)
    rtc_set = rtc_sub.add_parser("set", parents=[common], help="set PLC date and time")
    rtc_set.add_argument("--host", required=True)
    rtc_set.add_argument("--tcp-port", type=int, default=MODBUS_TCP_PORT)
    rtc_set.add_argument("--unit", type=int, default=1)
    rtc_set.add_argument("--now", action="store_true", help="use local machine date/time")
    rtc_set.add_argument("--datetime", dest="iso_dt", default="", help="ISO datetime YYYY-MM-DDTHH:MM:SS")
    rtc_set.add_argument("--commit", action="store_true", help="actually update PLC clock")
    rtc_set.set_defaults(func=cmd_rtc_set)

    nr_p = sub.add_parser("nodered", parents=[common], help="author, validate, inspect, diff, back up, or deploy C2-NRED Node-RED flows")
    nr_sub = nr_p.add_subparsers(dest="nodered_cmd", required=True)
    nr_status = nr_sub.add_parser("status", parents=[common], help="query C2-NRED runtime status and installed CLICK nodes")
    nr_status.add_argument("--host", required=True)
    nr_status.add_argument("--port", type=int, default=NODERED_PORT)
    nr_status.add_argument("--timeout", type=float, default=5.0)
    nr_status.set_defaults(func=cmd_nodered_status)
    nr_pull = nr_sub.add_parser("pull", parents=[common], help="download live flows JSON from C2-NRED")
    nr_pull.add_argument("--host", required=True, help="C2-NRED IPv4 address (e.g. 192.168.1.11 or 169.254.23.46)")
    nr_pull.add_argument("--port", type=int, default=NODERED_PORT)
    nr_pull.add_argument("--out", type=Path, required=True)
    nr_pull.add_argument("--timeout", type=float, default=5.0)
    nr_pull.set_defaults(func=cmd_nodered_pull)
    nr_inspect = nr_sub.add_parser("inspect", parents=[common], help="summarize tabs, CLICK reads/writes, HTTP, and MQTT in a flows JSON")
    nr_inspect.add_argument("flows", type=Path)
    nr_inspect.set_defaults(func=cmd_nodered_inspect)
    nr_val = nr_sub.add_parser("validate", parents=[common], help="validate wiring, CLICK addresses, and Y-output safety of a flows JSON")
    nr_val.add_argument("flows", type=Path)
    nr_val.add_argument("--allow-y-writes", action="store_true", help="treat direct Y writes as warnings instead of errors")
    nr_val.set_defaults(func=cmd_nodered_validate)
    nr_diff = nr_sub.add_parser("diff", parents=[common], help="compare a local flows JSON against the live C2-NRED module")
    nr_diff.add_argument("flows", type=Path)
    nr_diff.add_argument("--host", required=True)
    nr_diff.add_argument("--port", type=int, default=NODERED_PORT)
    nr_diff.add_argument("--timeout", type=float, default=5.0)
    nr_diff.set_defaults(func=cmd_nodered_diff)
    nr_scaf = nr_sub.add_parser("scaffold", parents=[common], help="generate a validated C2-NRED dashboard + HTTP API starter flow")
    nr_scaf.add_argument("--out", type=Path, required=True)
    nr_scaf.add_argument("--tab", default="PLC Control")
    nr_scaf.add_argument("--read", action="append", default=[], help="ADDRESS[:SIZE[:LABEL]] e.g. X101:8:Inputs")
    nr_scaf.add_argument("--write", action="append", default=[], help="ADDRESS[:LABEL] e.g. C301:Start (Y refused)")
    nr_scaf.add_argument("--poll", type=float, default=1.0)
    nr_scaf.set_defaults(func=cmd_nodered_scaffold)
    nr_push = nr_sub.add_parser("push", parents=[common], help="validate and deploy a flows JSON to C2-NRED with readback match")
    nr_push.add_argument("flows", type=Path)
    nr_push.add_argument("--host", required=True)
    nr_push.add_argument("--port", type=int, default=NODERED_PORT)
    nr_push.add_argument("--timeout", type=float, default=5.0)
    nr_push.add_argument("--backup", type=Path, help="save existing live flows to this file before deploying")
    nr_push.add_argument("--allow-y-writes", action="store_true")
    nr_push.add_argument("--commit", action="store_true", help="actually deploy to C2-NRED")
    nr_push.set_defaults(func=cmd_nodered_push)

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
    slot_p = project_sub.add_parser("slot", parents=[common], help="record a C2 option module in slot 1..2")
    slot_p.add_argument("directory")
    slot_p.add_argument("slot", type=int)
    slot_p.add_argument("name", nargs="?")
    slot_p.add_argument("--clear", action="store_true")
    slot_p.set_defaults(func=cmd_project_slot)
    io_slot_p = project_sub.add_parser("io-slot", parents=[common], help="record a C0 expansion I/O module in slot 1..8")
    io_slot_p.add_argument("directory")
    io_slot_p.add_argument("slot", type=int)
    io_slot_p.add_argument("name", nargs="?")
    io_slot_p.add_argument("--clear", action="store_true")
    io_slot_p.set_defaults(func=cmd_project_io_slot)
    proj_eth_p = project_sub.add_parser("ethernet", parents=[common], help="configure Ethernet Port 1 settings in project.json")
    proj_eth_p.add_argument("directory")
    proj_eth_p.add_argument("--ip")
    proj_eth_p.add_argument("--mask")
    proj_eth_p.add_argument("--gateway")
    proj_eth_p.add_argument("--dhcp", action="store_true", default=None)
    proj_eth_p.add_argument("--static", dest="dhcp", action="store_false")
    proj_eth_p.add_argument("--modbus-port", type=int)
    proj_eth_p.add_argument("--name")
    proj_eth_p.set_defaults(func=cmd_project_ethernet)
    proj_ser_p = project_sub.add_parser("serial", parents=[common], help="configure serial Port 2 or Port 3 in project.json")
    proj_ser_p.add_argument("directory")
    proj_ser_p.add_argument("--port-num", type=int, choices=(2, 3), required=True)
    proj_ser_p.add_argument("--protocol", help="modbus | ascii | 0..255")
    proj_ser_p.add_argument("--baud", type=int, help="1200..115200")
    proj_ser_p.add_argument("--parity", help="odd | even | none")
    proj_ser_p.add_argument("--node", type=int)
    proj_ser_p.add_argument("--timeout-ms", type=int)
    proj_ser_p.add_argument("--delay-code", type=int)
    proj_ser_p.set_defaults(func=cmd_project_serial)
    proj_nr_p = project_sub.add_parser("nodered-init", parents=[common], help="scaffold and link a validated C2-NRED flows.json inside the project")
    proj_nr_p.add_argument("directory")
    proj_nr_p.add_argument("--host", default="", help="C2-NRED IPv4 address (e.g. 192.168.1.11)")
    proj_nr_p.add_argument("--port", type=int, default=NODERED_PORT)
    proj_nr_p.add_argument("--tab", default="")
    proj_nr_p.add_argument("--read", action="append", default=[], help="ADDRESS[:SIZE[:LABEL]]")
    proj_nr_p.add_argument("--write", action="append", default=[], help="ADDRESS[:LABEL]")
    proj_nr_p.add_argument("--poll", type=float, default=1.0)
    proj_nr_p.add_argument("--flows-file", default="flows.json")
    proj_nr_p.add_argument("--overwrite", action="store_true")
    proj_nr_p.set_defaults(func=cmd_project_nodered_init)
    proj_cfg_p = project_sub.add_parser("build-config", parents=[common], help="synthesize a type-2 system config from project.json")
    proj_cfg_p.add_argument("directory")
    proj_cfg_p.add_argument("--out", type=Path, required=True)
    proj_cfg_p.set_defaults(func=cmd_project_build_config)
    proj_wcfg_p = project_sub.add_parser("write-config", parents=[common, port_parent], help="build and write type-2 system config from project.json")
    proj_wcfg_p.add_argument("directory")
    proj_wcfg_p.add_argument("--commit", action="store_true")
    proj_wcfg_p.set_defaults(func=cmd_project_write_config)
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
    deploy_project = project_sub.add_parser(
        "deploy",
        parents=[common, port_parent],
        help="validate and deploy ladder (+ optional Type-2 config and C2-NRED flows) end-to-end",
    )
    deploy_project.add_argument("directory")
    deploy_project.add_argument("--with-config", action="store_true", help="also write synthesized Type-2 system config")
    deploy_project.add_argument("--with-nodered", action="store_true", help="also deploy linked flows.json to C2-NRED")
    deploy_project.add_argument("--nodered-host", default="", help="override C2-NRED host from project.json")
    deploy_project.add_argument("--nodered-port", type=int, default=0, help="override C2-NRED port from project.json")
    deploy_project.add_argument("--nodered-backup", type=Path, help="save live C2-NRED flows before deploying")
    deploy_project.add_argument("--no-reset", action="store_true", help="leave PLC in transfer mode after writing")
    deploy_project.add_argument("--commit", action="store_true", help="actually perform hardware deployment")
    deploy_project.set_defaults(func=cmd_project_deploy)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (
        MnemonicError, ImageError, LadderError, ProtocolError, TransportError,
        TimeoutError, ProjectError, CatalogError, ModuleError, MenuError, SetupError,
        ConfigError, EthernetError, ModbusError, NodeRedError,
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


def cmd_project_io_slot(args: argparse.Namespace) -> int:
    if args.clear:
        clear_io_slot(args.directory, args.slot)
        return ok(args, "project-io-slot", {"slot": args.slot, "cleared": True}, f"cleared io-slot {args.slot}")
    if not args.name:
        return fail(args, "io-slot needs a module name, or --clear")
    record = set_io_slot(args.directory, args.slot, args.name)
    return ok(args, "project-io-slot", record, f"io-slot {record['slot']} {record['module']}")


def cmd_project_ethernet(args: argparse.Namespace) -> int:
    eth = set_ethernet(
        args.directory,
        ip=args.ip,
        subnet_mask=args.mask,
        gateway=args.gateway,
        dhcp=args.dhcp,
        modbus_port=args.modbus_port,
        plc_name=args.name,
    )
    return ok(
        args,
        "project-ethernet",
        {"ethernet": eth},
        f"ethernet {eth.get('ip', '0.0.0.0')} / {eth.get('subnet_mask', '255.255.255.0')} name={eth.get('plc_name', '')}",
    )


def cmd_project_build_config(args: argparse.Namespace) -> int:
    image = project_config(args.directory)
    _write_bytes(args.out, image)
    parsed = parse_config(image)
    return ok(
        args,
        "project-build-config",
        {"path": str(args.out), "bytes": len(image), "sha256": _sha(image), "config": parsed},
        f"built {len(image)} bytes type-2 config ({parsed['cpu_name']} CRC32={parsed['crc32']}) -> {args.out}",
    )


def cmd_project_write_config(args: argparse.Namespace) -> int:
    image = project_config(args.directory)
    parsed = parse_config(image)
    summary: dict[str, object] = {
        "port": _target_label(args),
        "bytes": len(image),
        "sha256": _sha(image),
        "crc32": parsed["crc32"],
        "cpu": parsed["cpu_name"],
    }
    if not args.commit:
        summary["error"] = "refusing to write type-2 config to the CPU without --commit"
        return finish(args, "project-write-config", summary, False, REFUSED, str(summary["error"]))
    with _open_transport(args) as transport:
        Client(transport).write_image(image, file_type=CONFIG_FILE_TYPE)
    summary["match"] = True
    return ok(args, "project-write-config", summary, f"wrote {len(image)} bytes type-2 config, readback matched")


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


def cmd_project_serial(args: argparse.Namespace) -> int:
    proto: str | int | None = args.protocol
    if isinstance(proto, str) and proto.isdigit():
        proto = int(proto, 10)
    entry = set_serial(
        args.directory,
        args.port_num,
        protocol=proto,
        baud=args.baud,
        parity=args.parity,
        node_address=args.node,
        timeout_ms=args.timeout_ms,
        delay_code=args.delay_code,
    )
    return ok(
        args,
        "project-serial",
        {"port": args.port_num, "serial": entry},
        f"set project port{args.port_num} serial {entry}",
    )


def cmd_project_nodered_init(args: argparse.Namespace) -> int:
    reads: list[tuple[str, int, str]] = []
    for item in args.read:
        parts = item.split(":")
        addr = parts[0].strip()
        size = int(parts[1]) if len(parts) > 1 and parts[1].strip() else 1
        label = parts[2].strip() if len(parts) > 2 and parts[2].strip() else f"Read {addr}"
        reads.append((addr, size, label))
    writes: list[tuple[str, str]] = []
    for item in args.write:
        parts = item.split(":", 1)
        addr = parts[0].strip()
        label = parts[1].strip() if len(parts) > 1 and parts[1].strip() else f"Write {addr}"
        writes.append((addr, label))
    res = init_project_nodered(
        args.directory,
        host=args.host,
        port=args.port,
        tab=args.tab or None,
        reads=reads or None,
        writes=writes or None,
        poll_s=args.poll,
        flows_file=args.flows_file,
        overwrite=args.overwrite,
    )
    return ok(
        args,
        "project-nodered-init",
        res,
        f"scaffolded {res['nodes']} nodes -> {res['path']}",
    )


def cmd_project_check(args: argparse.Namespace) -> int:
    res = check_project(args.directory)
    image = project_image(args.directory)
    res["bytes"] = len(image)
    res["sha256"] = _sha(image)
    text = (
        f"{res['instructions']} instructions, {res['ladder_bytes']} B ladder, "
        f"{res['config_bytes']} B config ({res['config_crc32']})"
    )
    missing = res["missing_addresses"]
    if isinstance(missing, list) and missing:
        text += f", {len(missing)} ladder addresses have no project row"
    if "nodered" in res:
        nr = res["nodered"]
        assert isinstance(nr, dict)
        text += f", Node-RED {nr['nodes']} nodes valid"
    return ok(args, "project-check", res, text)


def cmd_project_deploy(args: argparse.Namespace) -> int:
    doc = load_project(args.directory)
    preflight = check_project(args.directory)
    ladder_img = project_image(args.directory)
    cfg_img = project_config(args.directory) if args.with_config else None
    nr_flows: list[dict[str, object]] | None = None
    nr_host = ""
    nr_port = NODERED_PORT
    if args.with_nodered:
        nr_flows, _ = project_nodered_flows(args.directory)
        nr_meta = doc.get("nodered") or {}
        nr_host = args.nodered_host or str(nr_meta.get("host") or "")
        nr_port = args.nodered_port or int(nr_meta.get("port") or NODERED_PORT)
        if not nr_host:
            raise ProjectError("pass --nodered-host or set nodered.host in project.json")
    target = _target_label(args)
    summary: dict[str, object] = {
        "port": target,
        "cpu": preflight["cpu"],
        "ladder_bytes": len(ladder_img),
        "ladder_sha256": _sha(ladder_img),
        "instructions": preflight["instructions"],
        "with_config": bool(args.with_config),
        "with_nodered": bool(args.with_nodered),
    }
    if cfg_img is not None:
        summary["config_bytes"] = len(cfg_img)
        summary["config_sha256"] = _sha(cfg_img)
        summary["config_crc32"] = preflight["config_crc32"]
    if nr_flows is not None:
        summary["nodered_host"] = nr_host
        summary["nodered_port"] = nr_port
        summary["nodered_nodes"] = len(nr_flows)
    if not args.commit:
        summary["error"] = "refusing to deploy project to hardware without --commit"
        return finish(args, "project-deploy", summary, False, REFUSED, str(summary["error"]))

    # 1. Enter transfer mode (auto-stopping RUN if needed)
    sent_transfer = True
    with _open_transport(args) as transport:
        client = Client(transport)
        try:
            client.enter_transfer()
        except AlreadyInTransfer:
            sent_transfer = False
    if sent_transfer:
        wait_for_transfer(args.port, transport_factory=lambda: _open_transport(args))

    # 2. Write Type-1 ladder (+ optional Type-2 config), then reset unless --no-reset
    with _open_transport(args) as transport:
        client = Client(transport)
        client.require_transfer()
        existing_hdr = client.read_exact(16)
        if int.from_bytes(existing_hdr[14:16], "little") == crc16(existing_hdr[:14]):
            ladder_img = existing_hdr + ladder_img[16:]
            summary["ladder_sha256"] = _sha(ladder_img)
        client.write_image(ladder_img)
        summary["ladder_match"] = True
        if cfg_img is not None:
            client.write_image(cfg_img, file_type=CONFIG_FILE_TYPE)
            summary["config_match"] = True
        if not args.no_reset:
            client.reset_plc()
            summary["reset_sent"] = True

    # 3. Optional C2-NRED deployment with readback match
    if nr_flows is not None:
        nr_res = NodeRedClient(nr_host, port=nr_port).deploy_flows(
            nr_flows,
            backup_path=args.nodered_backup,
        )
        summary["nodered_deploy"] = nr_res

    return ok(args, "project-deploy", summary, f"deployed project {args.directory} to {target}")


def cmd_project_encode(args: argparse.Namespace) -> int:
    image = project_image(args.directory)
    if args.out:
        _write_bytes(args.out, image)
    payload = {"bytes": len(image), "sha256": _sha(image), "path": str(args.out) if args.out else ""}
    if args.json and not args.out:
        payload["image_hex"] = image.hex()
    text = image.hex() if not args.json and not args.out else f"{len(image)} bytes {_sha(image)}"
    return ok(args, "project-encode", payload, text)


def _open_transport(args: argparse.Namespace):
    if getattr(args, "host", ""):
        return KopEthernetTransport(
            args.host,
            port=getattr(args, "kop_port", KOP_PORT),
            bind_ip=getattr(args, "bind", ""),
        )
    return SerialTransport(args.port)


def _target_label(args: argparse.Namespace) -> str:
    if getattr(args, "host", ""):
        return f"{args.host}:{getattr(args, 'kop_port', KOP_PORT)}"
    return str(args.port)


def cmd_project_write(args: argparse.Namespace) -> int:
    image = project_image(args.directory)
    target = _target_label(args)
    summary = {
        "port": target,
        "bytes": len(image),
        "sha256": _sha(image),
        "instructions": instruction_count(resolved_rungs(args.directory)),
    }
    if not args.commit:
        summary["error"] = "refusing to write the CPU without --commit"
        return finish(args, "project-write", summary, False, REFUSED, str(summary["error"]))
    with _open_transport(args) as transport:
        client = Client(transport)
        client.require_transfer()
        existing_hdr = client.read_exact(16)
        if int.from_bytes(existing_hdr[14:16], "little") == crc16(existing_hdr[:14]):
            image = existing_hdr + image[16:]
            summary["sha256"] = _sha(image)
        client.write_image(image)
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


def cmd_discover(args: argparse.Namespace) -> int:
    rows = discover_plcs(timeout=args.timeout, bind_ip=args.bind)
    if args.json:
        return ok(args, "discover", {"plcs": rows, "count": len(rows)})
    for row in rows:
        print(f"{row['kind']:<7} {row['ip']:<16} {row['mac']}  {row['cpu_name']:<12} {row['name']}")
    return 0


def cmd_slots(args: argparse.Namespace) -> int:
    rows = read_option_slots(args.host, port=args.kop_port, bind_ip=args.bind)
    if args.json:
        return ok(args, "slots", {"host": args.host, "slots": rows, "count": len(rows)})
    for row in rows:
        fw = f" fw {row['firmware']}" if "firmware" in row else ""
        print(f"slot {row['slot']}: {row['module']:<12} in={row['inputs']} out={row['outputs']}{fw}")
    return 0


def _config_header() -> bytes:
    head = CONFIG_HEADER_KIND + bytes(10)
    return head + crc16(head).to_bytes(2, "little")


def cmd_config_read(args: argparse.Namespace) -> int:
    with _open_transport(args) as transport:
        client = Client(transport)
        if args.user or args.password:
            image = _config_header() + client.read_run_file(
                CONFIG_FILE_TYPE, username=args.user, password=args.password,
            )
        else:
            image = client.read_file(CONFIG_FILE_TYPE)
    _write_bytes(args.out, image)
    parsed = parse_config(image)
    payload = {
        "port": _target_label(args),
        "path": str(args.out),
        "sha256": _sha(image),
        "config": parsed,
    }
    eth = parsed["ethernet"]
    assert isinstance(eth, dict)
    text = f"read {len(image)} bytes ({eth['ip']} {eth['plc_name']}) -> {args.out}"
    return ok(args, "config-read", payload, text)


def cmd_config_inspect(args: argparse.Namespace) -> int:
    image = Path(args.image).read_bytes()
    parsed = parse_config(image)
    if args.json:
        return ok(args, "config-inspect", {"path": str(args.image), "sha256": _sha(image), "config": parsed})
    eth = parsed["ethernet"]
    assert isinstance(eth, dict)
    opt_slots = parsed["option_slots"]
    assert isinstance(opt_slots, list)
    io_slots = parsed["io_slots"]
    assert isinstance(io_slots, list)
    opt_str = ", ".join(f"{r['slot']}={r['module_name']}" for r in opt_slots if not r["empty"]) or "none"
    io_str = ", ".join(f"{r['slot']}={r['module_name']}" for r in io_slots if not r["empty"]) or "none"
    print(f"{parsed['cpu_name']}  v{parsed['version']}  {parsed['bytes']} bytes  CRC32 {parsed['crc32']} (valid={parsed['crc32_valid']})")
    print(f"Ethernet: {eth['ip']} / {eth['subnet_mask']}  gw {eth['gateway']}  dhcp={eth['dhcp']}  modbus:{eth['modbus_port']}  name={eth['plc_name']}")
    print(f"Option slots: {opt_str}  |  Expansion I/O: {io_str}")
    return 0


def _parse_slot_assignments(items: list[str], label: str) -> dict[int, str | int]:
    result: dict[int, str | int] = {}
    for item in items:
        if "=" not in item:
            raise ConfigError(f"{label} {item!r} must be SLOT=MODULE")
        s_raw, mod = item.split("=", 1)
        if not s_raw.strip().isdigit():
            raise ConfigError(f"invalid slot number in {item!r}")
        result[int(s_raw.strip())] = mod.strip()
    return result


def cmd_config_build(args: argparse.Namespace) -> int:
    opt_map = _parse_slot_assignments(args.option_slot, "--option-slot")
    io_map = _parse_slot_assignments(args.io_slot, "--io-slot")
    image = build_config(
        cpu=args.cpu,
        ip=args.ip,
        subnet_mask=args.mask,
        gateway=args.gateway,
        dhcp=args.dhcp,
        modbus_port=args.modbus_port,
        plc_name=args.name,
        option_slots=opt_map or None,
        io_slots=io_map or None,
    )
    _write_bytes(args.out, image)
    parsed = parse_config(image)
    eth = parsed["ethernet"]
    assert isinstance(eth, dict)
    return ok(
        args,
        "config-build",
        {"path": str(args.out), "bytes": len(image), "sha256": _sha(image), "config": parsed},
        f"built {args.out} ({parsed['cpu_name']} {eth['ip']} CRC32={parsed['crc32']})",
    )


def cmd_config_set_slots(args: argparse.Namespace) -> int:
    image = Path(args.image).read_bytes()
    if args.cpu:
        image = patch_cpu(image, args.cpu)
    if args.option_slot:
        image = patch_option_slots(image, _parse_slot_assignments(args.option_slot, "--option-slot"))
    if args.io_slot:
        image = patch_io_slots(image, _parse_slot_assignments(args.io_slot, "--io-slot"))
    _write_bytes(args.out, image)
    parsed = parse_config(image)
    return ok(
        args,
        "config-set-slots",
        {"path": str(args.out), "sha256": _sha(image), "config": parsed},
        f"wrote {args.out} ({parsed['cpu_name']} CRC32={parsed['crc32']})",
    )


def cmd_config_set_serial(args: argparse.Namespace) -> int:
    image = Path(args.image).read_bytes()
    proto: int | str | None = args.protocol
    if isinstance(proto, str) and proto.isdigit():
        proto = int(proto)
    updated = patch_serial_port(
        image,
        args.port_num,
        node_address=args.node,
        timeout_ms=args.timeout_ms,
        protocol=proto,
        baud=args.baud,
        baud_code=args.baud_code,
        parity=args.parity,
        parity_code=args.parity_code,
    )
    _write_bytes(args.out, updated)
    parsed = parse_config(updated)
    return ok(
        args,
        "config-set-serial",
        {"path": str(args.out), "sha256": _sha(updated), "config": parsed},
        f"wrote {args.out} (Port {args.port_num} CRC32={parsed['crc32']})",
    )


def cmd_config_set_ethernet(args: argparse.Namespace) -> int:
    image = Path(args.image).read_bytes()
    updated = patch_ethernet(
        image,
        ip=args.ip,
        subnet_mask=args.mask,
        gateway=args.gateway,
        dhcp=args.dhcp,
        modbus_port=args.modbus_port,
        plc_name=args.name,
    )
    _write_bytes(args.out, updated)
    parsed = parse_config(updated)
    eth = parsed["ethernet"]
    assert isinstance(eth, dict)
    return ok(
        args,
        "config-set-ethernet",
        {"path": str(args.out), "sha256": _sha(updated), "config": parsed},
        f"wrote {args.out} ({eth['ip']} / {eth['subnet_mask']} name={eth['plc_name']} CRC32={parsed['crc32']})",
    )


def cmd_config_write(args: argparse.Namespace) -> int:
    image = Path(args.image).read_bytes()
    validate_config(image)
    parsed = parse_config(image)
    if not parsed["crc32_valid"]:
        raise ConfigError("refusing to write type-2 config with invalid CRC-32")
    summary: dict[str, object] = {
        "port": _target_label(args),
        "bytes": len(image),
        "sha256": _sha(image),
        "crc32": parsed["crc32"],
    }
    if not args.commit:
        summary["error"] = "refusing to write type-2 config to the CPU without --commit"
        return finish(args, "config-write", summary, False, REFUSED, str(summary["error"]))
    with _open_transport(args) as transport:
        Client(transport).write_image(image, file_type=CONFIG_FILE_TYPE)
    summary["match"] = True
    return ok(args, "config-write", summary, f"wrote {len(image)} bytes type-2 config, readback matched")


def _parse_modbus_value(raw: str) -> int | float | bool:
    low = raw.lower()
    if low in ("true", "on"):
        return True
    if low in ("false", "off"):
        return False
    if low.startswith("0x"):
        return int(low, 16)
    if "." in raw:
        return float(raw)
    return int(raw)


def cmd_modbus_read(args: argparse.Namespace) -> int:
    with ModbusTcpClient(args.host, port=args.tcp_port, unit=args.unit) as mb:
        values = mb.read(args.address, count=args.count)
    payload = {
        "host": args.host,
        "port": args.tcp_port,
        "address": args.address,
        "count": args.count,
        "values": values,
    }
    return ok(args, "modbus-read", payload, f"{args.address}: {values}")


def cmd_modbus_write(args: argparse.Namespace) -> int:
    parsed_vals = [_parse_modbus_value(v) for v in args.values]
    summary: dict[str, object] = {
        "host": args.host,
        "port": args.tcp_port,
        "address": args.address,
        "values": parsed_vals,
    }
    if not args.commit:
        summary["error"] = "refusing to write PLC runtime memory without --commit"
        return finish(args, "modbus-write", summary, False, REFUSED, str(summary["error"]))
    with ModbusTcpClient(args.host, port=args.tcp_port, unit=args.unit) as mb:
        mb.write(args.address, parsed_vals)
    return ok(args, "modbus-write", summary, f"wrote {args.address} = {parsed_vals}")


def cmd_identity(args: argparse.Namespace) -> int:
    target = _target_label(args)
    with _open_transport(args) as transport:
        ident = Client(transport).identity()
    ident["port"] = target
    mode = ident["mode"]
    text = (
        f"{target} type 0x{ident['type_byte']:02X} "
        f"byte5 0x{mode:02X} transfer {ident['transfer']}"
    )
    return ok(args, "identity", ident, text)


def cmd_read(args: argparse.Namespace) -> int:
    target = _target_label(args)
    with _open_transport(args) as transport:
        client = Client(transport)
        if args.user or args.password:
            image = type1_header() + client.read_run_file(
                username=args.user, password=args.password,
            )
        else:
            client.require_transfer()
            if args.length is None:
                image = client.read_scan()
            else:
                image = client.read_exact(args.length)
    if args.out:
        _write_bytes(args.out, image)
    payload = {
        "port": target,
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
        hdr_kind = bytes.fromhex(args.header_hex) if args.header_hex else None
        image = type1_image(rungs, hdr_kind) if hdr_kind is not None else type1_image(rungs)
        instructions = instruction_count(rungs)
    target = _target_label(args)
    summary = {
        "port": target,
        "bytes": len(image),
        "sha256": _sha(image),
        "instructions": instructions,
    }
    if not args.commit:
        summary["error"] = "refusing to write the CPU without --commit"
        return finish(args, "write", summary, False, REFUSED, str(summary["error"]))
    with _open_transport(args) as transport:
        client = Client(transport)
        # When authoring from ladder without explicit --header-hex, preserve the CPU's
        # existing valid 16-byte flash bank header (e.g. 00000400 on C2-01CPU-2).
        if not args.image and not args.header_hex:
            client.require_transfer()
            existing_hdr = client.read_exact(16)
            if int.from_bytes(existing_hdr[14:16], "little") == crc16(existing_hdr[:14]):
                image = existing_hdr + image[16:]
                summary["sha256"] = _sha(image)
        client.write_image(image)
    summary["match"] = True
    return ok(args, "write", summary, f"wrote {len(image)} bytes, readback matched")


def cmd_transfer(args: argparse.Namespace) -> int:
    if not args.commit:
        return fail(args, "refusing to enter transfer mode without --commit", REFUSED)
    sent = True
    ident: dict[str, object] | None = None
    with _open_transport(args) as transport:
        client = Client(transport)
        try:
            client.enter_transfer()
        except AlreadyInTransfer:
            sent = False
            ident = client.identity()
    if sent:
        ident = wait_for_transfer(args.port, transport_factory=lambda: _open_transport(args))
    assert ident is not None
    payload = {
        "port": _target_label(args),
        "sent": sent,
        "transfer": True,
        "mode": ident["mode"],
    }
    text = "already in transfer mode" if not sent else "entered transfer mode"
    return ok(args, "transfer", payload, text)


def cmd_reset(args: argparse.Namespace) -> int:
    if not args.commit:
        return fail(args, "refusing to reset the PLC without --commit", REFUSED)
    with _open_transport(args) as transport:
        Client(transport).reset_plc()
    return ok(args, "reset", {"port": _target_label(args), "sent": True}, "sent ResetPLC (0x0F 0x00)")


def cmd_mode(args: argparse.Namespace) -> int:
    if not args.commit:
        return fail(args, f"refusing to change PLC mode to {args.target_mode} without --commit", REFUSED)
    with _open_transport(args) as transport:
        status = Client(transport).set_mode(args.target_mode)
    return ok(
        args,
        "mode",
        {
            "port": _target_label(args),
            "target_mode": args.target_mode,
            "reply_status": status,
            "mode_name": MODE_NAMES.get(status, f"0x{status:02X}"),
        },
        f"mode {args.target_mode} -> status 0x{status:02X}",
    )


def cmd_status(args: argparse.Namespace) -> int:
    info = read_status(
        args.host,
        tcp_port=args.tcp_port,
        kop_port=args.kop_port,
        bind_ip=args.bind,
        unit=args.unit,
    )
    if args.json:
        return ok(args, "status", info)
    rtc = info["rtc"]
    eth = info["ethernet_port1"]
    scan = info["scan"]
    assert isinstance(rtc, dict) and isinstance(eth, dict) and isinstance(scan, dict)
    print(f"PLC {args.host}  mode={info['mode']} (switch_run={info['mode_switch_run']})  fw={info['firmware']}")
    print(f"Error: SD1={info['error_code']} ({info['error_detail']})")
    active_errors = info["active_errors"]
    if isinstance(active_errors, list) and active_errors:
        errs = ", ".join(f"{e['address']}:{e['name']}" for e in active_errors)
        print(f"Active error flags: {errs}")
    print(f"Scan: cur={scan['current_ms']}ms min={scan['min_ms']}ms max={scan['max_ms']}ms count={scan['counter']}")
    print(f"RTC: {rtc['iso']}  |  Port1: {eth['ip']}/{eth['subnet_mask']} MAC {eth['mac']} link={eth['link_up']}")
    slots = info["option_slots"]
    if isinstance(slots, list) and slots:
        slot_txt = ", ".join(f"{s['slot']}={s['module']}" for s in slots)
        print(f"Option slots: {slot_txt}")
    return 0


def cmd_rtc_get(args: argparse.Namespace) -> int:
    rtc = read_rtc(args.host, tcp_port=args.tcp_port, unit=args.unit)
    return ok(args, "rtc-get", {"host": args.host, "rtc": rtc}, f"{args.host} RTC {rtc['iso']}")


def cmd_rtc_set(args: argparse.Namespace) -> int:
    if args.now:
        target_dt = datetime.now()
    elif args.iso_dt:
        try:
            target_dt = datetime.fromisoformat(args.iso_dt)
        except ValueError as exc:
            raise ModbusError(f"invalid ISO datetime {args.iso_dt!r}") from exc
    else:
        raise ModbusError("pass --now or --datetime YYYY-MM-DDTHH:MM:SS")
    summary: dict[str, object] = {"host": args.host, "target": target_dt.strftime("%Y-%m-%dT%H:%M:%S")}
    if not args.commit:
        summary["error"] = "refusing to update PLC RTC without --commit"
        return finish(args, "rtc-set", summary, False, REFUSED, str(summary["error"]))
    rtc = write_rtc(args.host, target_dt, tcp_port=args.tcp_port, unit=args.unit)
    summary["rtc"] = rtc
    return ok(args, "rtc-set", summary, f"set {args.host} RTC -> {rtc['iso']}")


def cmd_nodered_status(args: argparse.Namespace) -> int:
    info = NodeRedClient(args.host, port=args.port, timeout=args.timeout).status()
    return ok(
        args,
        "nodered-status",
        info,
        f"Node-RED {info['version']} @ {info['url']} state={info['flow_state']} click_nodes={info['click_nodes']}",
    )


def cmd_nodered_pull(args: argparse.Namespace) -> int:
    client = NodeRedClient(args.host, port=args.port, timeout=args.timeout)
    flows = client.get_flows()
    raw = save_flows(args.out, flows)
    return ok(
        args,
        "nodered-pull",
        {"url": f"{client.base_url}/flows", "path": str(args.out), "nodes": len(flows), "bytes": len(raw), "sha256": _sha(raw)},
        f"saved {len(flows)} Node-RED items ({len(raw)} bytes) -> {args.out}",
    )


def cmd_nodered_inspect(args: argparse.Namespace) -> int:
    flows = load_flows(args.flows)
    summary = inspect_flows(flows)
    if args.json:
        return ok(args, "nodered-inspect", {"path": str(args.flows), **summary})
    tabs = ", ".join(t["label"] or t["id"] for t in summary["tabs"]) or "none"
    print(f"{args.flows}: {summary['nodes']} items  tabs=[{tabs}]")
    print(f"CLICK reads={len(summary['click_reads'])}  writes={len(summary['click_writes'])}  http={len(summary['http_endpoints'])}  mqtt={len(summary['mqtt_topics'])}")
    if summary["y_write_warnings"]:
        for warn in summary["y_write_warnings"]:
            print(f"WARNING: {warn}")
    return 0


def cmd_nodered_validate(args: argparse.Namespace) -> int:
    flows = load_flows(args.flows)
    report = validate_flows(flows, allow_y_writes=args.allow_y_writes)
    if not report["valid"]:
        return finish(
            args,
            "nodered-validate",
            {"path": str(args.flows), **report},
            False,
            1,
            "invalid flow: " + "; ".join(report["errors"]),
        )
    return ok(
        args,
        "nodered-validate",
        {"path": str(args.flows), **report},
        f"valid ({report['nodes']} nodes, {report['tabs']} tabs, {report['click_reads']} reads, {report['click_writes']} writes)",
    )


def cmd_nodered_diff(args: argparse.Namespace) -> int:
    local = load_flows(args.flows)
    remote = NodeRedClient(args.host, port=args.port, timeout=args.timeout).get_flows()
    diff = diff_flows(local, remote)
    text = (
        "identical"
        if diff["identical"]
        else f"+{len(diff['added'])} -{len(diff['removed'])} ~{len(diff['modified'])} ={diff['unchanged']}"
    )
    return ok(args, "nodered-diff", {"path": str(args.flows), "host": args.host, **diff}, text)


def cmd_nodered_scaffold(args: argparse.Namespace) -> int:
    reads: list[tuple[str, int, str]] = []
    for item in args.read:
        parts = item.split(":")
        addr = parts[0].strip()
        size = int(parts[1]) if len(parts) > 1 and parts[1].strip() else 1
        label = parts[2].strip() if len(parts) > 2 and parts[2].strip() else f"Read {addr}"
        reads.append((addr, size, label))
    writes: list[tuple[str, str]] = []
    for item in args.write:
        parts = item.split(":", 1)
        addr = parts[0].strip()
        label = parts[1].strip() if len(parts) > 1 and parts[1].strip() else f"Write {addr}"
        writes.append((addr, label))
    flows = scaffold_plc_dashboard(
        tab_name=args.tab,
        reads=reads or None,
        writes=writes or None,
        poll_seconds=args.poll,
    )
    raw = save_flows(args.out, flows)
    return ok(
        args,
        "nodered-scaffold",
        {"path": str(args.out), "nodes": len(flows), "bytes": len(raw), "sha256": _sha(raw)},
        f"wrote starter C2-NRED flow ({len(flows)} nodes) -> {args.out}",
    )


def cmd_nodered_push(args: argparse.Namespace) -> int:
    flows = load_flows(args.flows)
    report = validate_flows(flows, allow_y_writes=args.allow_y_writes)
    if not report["valid"]:
        raise NodeRedError("refusing to deploy invalid flow: " + "; ".join(report["errors"]))
    summary: dict[str, object] = {
        "path": str(args.flows),
        "host": args.host,
        "port": args.port,
        "nodes": len(flows),
        "warnings": report["warnings"],
    }
    if not args.commit:
        summary["error"] = "refusing to deploy flows to C2-NRED without --commit"
        return finish(args, "nodered-push", summary, False, REFUSED, str(summary["error"]))
    result = NodeRedClient(args.host, port=args.port, timeout=args.timeout).deploy_flows(
        flows,
        backup_path=args.backup,
        allow_y_writes=args.allow_y_writes,
    )
    summary.update(result)
    return ok(
        args,
        "nodered-push",
        summary,
        f"deployed {len(flows)} nodes to {result['url']}, readback matched",
    )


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
