"""Type-2 system configuration file parser, validator, synthesizer, and patcher.

Transfer-mode layout for C2 CPUs (file type ``0x02``, 120,144 bytes):

- ``[0x00000:0x00010]`` 16-byte file header (``00 00 02 00`` + 10 zeros + LE CRC-16)
- ``[0x00010:0x00030]`` 32-byte preamble:
  - ``[0x00010:0x00012]`` uint16 BE file type (``0x0002``)
  - ``[0x00012:0x00014]`` uint16 BE version (``0x035A``)
  - ``[0x00014:0x00018]`` uint32 BE IEEE CRC-32 (``zlib.crc32(image[24:])``)
  - ``[0x00018:0x0001C]`` uint32 BE payload byte length (``0x0001D520`` = 120,096)
  - ``[0x0001C:0x00020]`` uint32 BE preamble size (``0x00000020`` = 32)
  - ``[0x00028]``         CPU type byte (``0xC4``..``0xC9``, mirrored at ``0x00091``)
- ``[0x00030:0x00040]`` 8 × uint16 LE expansion I/O slot IDs (``0x000D`` = empty;
  mirrored at ``0x0C010`` and ``0x0C050``)
- ``[0x000C0:0x000CA]`` Memory table sizes (uint16 LE: DS=4500, DD_words=2000, DH=500, 0, DF_words=1000)
- ``[0x000D0:0x000E0]`` Serial Port 2 configuration (RS-232)
- ``[0x000E0:0x000F0]`` Serial Port 3 configuration (RS-485)
- ``[0x07010:0x0704E]`` Ethernet Port 1 configuration (IP, mask, gateway, flags, timeouts, Modbus TCP port, PLC name)
- ``[0x0C210:0x0C212]`` 2 × uint8 C2 option-slot module IDs (``0x00`` = empty, ``0x01`` = ``C2-14D1``, ``0x21`` = ``C2-NRED``, ...)
"""

from __future__ import annotations

import base64
import ipaddress
import struct
import zlib

from .crc import crc16

CONFIG_HEADER_KIND = bytes.fromhex("00000200")
CONFIG_FILE_TYPE = 0x0002
EMPTY_SLOT_ID = 0x000D
EMPTY_OPTION_ID = 0x00

# All 6 CLICK PLUS C2 CPUs (verified against CLICK 3.92 SCFS.dll & live C2-01CPU / C2-01CPU-2).
CPU_TYPE_NAMES: dict[int, str] = {
    0xC4: "C2-01CPU",
    0xC5: "C2-02CPU",
    0xC6: "C2-03CPU",
    0xC7: "C2-01CPU-2",
    0xC8: "C2-02CPU-2",
    0xC9: "C2-03CPU-2",
}
CPU_ID_BY_NAME: dict[str, int] = {name.upper(): code for code, name in CPU_TYPE_NAMES.items()}

# All 20 C2 option-slot module byte IDs at offset 0x0C210 (verified against SCFS.dll & live 0x0C30).
OPTION_MODULE_NAMES: dict[int, str] = {
    0x00: "empty",
    0x01: "C2-14D1",
    0x02: "C2-14D2",
    0x03: "C2-14DR",
    0x04: "C2-14AR",
    0x05: "C2-14TTL",
    0x10: "C2-08D1-4VC",
    0x11: "C2-08D2-4VC",
    0x12: "C2-08DR-4VC",
    0x13: "C2-08AR-4VC",
    0x14: "C2-08D1-6C",
    0x15: "C2-08D2-6C",
    0x16: "C2-08DR-6C",
    0x17: "C2-08AR-6C",
    0x18: "C2-08D1-6V",
    0x19: "C2-08D2-6V",
    0x1A: "C2-08DR-6V",
    0x1B: "C2-08AR-6V",
    0x20: "C2-DCM",
    0x21: "C2-NRED",
    0x22: "C2-OPCUA",
}
OPTION_MODULE_ID_BY_NAME: dict[str, int] = {
    name.upper(): code for code, name in OPTION_MODULE_NAMES.items()
}

# All 38 C0 expansion I/O module uint16 IDs at offset 0x0030 (verified against SCFS.dll).
IO_MODULE_NAMES: dict[int, str] = {
    0x0008: "C0-08ND3",
    0x0009: "C0-08ND3-1",
    0x000A: "C0-08NA",
    0x000B: "C0-08NE3",
    0x000C: "C0-08SIM",
    0x000D: "empty",
    0x0010: "C0-16ND3",
    0x0013: "C0-16NE3",
    0x0025: "C0-04TRS",
    0x0026: "C0-04TRS-10",
    0x0028: "C0-08TD1",
    0x0029: "C0-08TD1-1",
    0x002A: "C0-08TD2",
    0x002C: "C0-08TA",
    0x002D: "C0-08TR",
    0x002E: "C0-08TR-3",
    0x0030: "C0-16TD1",
    0x0032: "C0-16TD2",
    0x0042: "C0-08CDR",
    0x0048: "C0-16CDD1",
    0x0049: "C0-16CDD2",
    0x00A0: "C0-04AD",
    0x00A1: "C0-04AD-1",
    0x00A2: "C0-04AD-2",
    0x00A3: "C0-04DA-1",
    0x00A4: "C0-04DA-2",
    0x00A5: "C0-4AD2DA-1",
    0x00A6: "C0-4AD2DA-2",
    0x00A7: "C0-04THM",
    0x00A8: "C0-04RTD",
    0x00A9: "C0-08AD-1",
    0x00AA: "C0-08AD-2",
    0x00AB: "C0-08DA-1",
    0x00AC: "C0-08DA-2",
    0x00AD: "C0-16ADH-1",
    0x00AE: "C0-16ADH-2",
    0x00AF: "C0-16DAH-1",
    0x00B0: "C0-16DAH-2",
    0x00B1: "C0-04POT",
}
IO_MODULE_ID_BY_NAME: dict[str, int] = {
    name.upper(): code for code, name in IO_MODULE_NAMES.items()
}

INTELLIGENT_MODULE_NAMES: dict[int, str] = {
    0x03: "C2-NRED",
}

SERIAL_PROTOCOLS: dict[str, int] = {
    "modbus": 0,
    "ascii": 1,
}
SERIAL_PROTOCOL_NAMES: dict[int, str] = {v: k for k, v in SERIAL_PROTOCOLS.items()}

SERIAL_PARITY_CODES: dict[str, int] = {
    "none": 0,
    "even": 1,
    "odd": 2,
}
SERIAL_PARITY_NAMES: dict[int, str] = {v: k for k, v in SERIAL_PARITY_CODES.items()}

SERIAL_BAUD_CODES: dict[int, int] = {
    4800: 0,
    9600: 1,
    19200: 2,
    38400: 3,
    57600: 4,
    115200: 5,
}
SERIAL_BAUD_BY_CODE: dict[int, int] = {v: k for k, v in SERIAL_BAUD_CODES.items()}

_CPU_OFFSET_PRIMARY = 0x00028
_CPU_OFFSET_MIRROR = 0x00091
_CPU_VARIANT_FLAG_OFFSET = 0x00095
_SLOTS_OFFSETS = (0x00030, 0x0C010, 0x0C050)
_MEM_SIZES_OFFSET = 0x000C0
_SERIAL_PORT2_OFFSET = 0x000D0
_SERIAL_PORT3_OFFSET = 0x000E0
_ETH_OFFSET = 0x07010
_ETH_NAME_OFFSET = 0x07030
_ETH_NAME_MAX = 30
_OPTION_SLOTS_OFFSET = 0x0C210
_MIN_CONFIG_LEN = _ETH_NAME_OFFSET + _ETH_NAME_MAX

# Sanitized 120,128-byte clean Type-2 body (no site IP/name/slots, zero heap garbage).
_BASELINE_BODY_ZLIB_B64 = (
    "eNrt3b9O20AcB/Df2UhMDBVizzN0ZmOqyIBUUKXuRUKq6NAX6EP0gTowdGThGeABoorNddLmH3JC"
    "lSbYnD8fK1FiJ85xX9/FyTkmivJjjKW7QX1dX77F+HKTJnPj4Mn01N7CtJGbw8O3zz3mx8/Zze9v"
    "bvdHddkeyumcsoiURlGsug/sSvWf1CAAAAAAAAAAAAAAAAAAAABAs6QKAAAAIBsVAAAAAAAAWfk7"
    "BvRnMKgoH+I4/Yrj5eU5jx4ZAQTj3AAA0JPP/yoBAAAA8v/8bxgPAAAAevANgDoAAAAAAAAAgNft"
    "IJanl35+2/ZiPrXx/LY5+gMAAKAfIi3/vH585WzhzNTbx37G3xGsPNHE4/rl8wc6pwXk0f7r+9N3"
    "wIUlxeR+eb95e5+9WrX1fsQardEarTGTNdL2/q866Xf+/kvY9qVIVZTDD+ft/nlHJ8N3J6eDs+HF"
    "+8HV18GXy8vPV9efWq3k6axUdWkbUBZlURZl6UNZmvcH5u9csf57i9bKujxywb/VXMhTnvLscp76"
    "X+1VnvKUp/5Xvtor8tT/yld7lac85fki/S9N29QWR93VdGMlz+d2qXjKoizKoix9KMuq48M6/85l"
    "f2/D/Xd5ylOeXf88Jl/tVZ7ylKf+V77aK/LU/8pXe5WnPOW5ozzXjWL6fTG8yna9vSMZyiJSGkXR"
    "/Cq7Xo7zPwAAAAAAAAAAAAC94xjIWirUQcRpJrWQHNgMAAAAAAA9tjhUMBkMA7R/IP/2DwAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAt+A03pmXZ"
)


class ConfigError(ValueError):
    pass


def _transfer_header() -> bytes:
    head = CONFIG_HEADER_KIND + bytes(10)
    return head + crc16(head).to_bytes(2, "little")


def _format_ipv4(raw: bytes) -> str:
    return str(ipaddress.IPv4Address(raw))


def _parse_ipv4(text: str, label: str) -> bytes:
    try:
        return ipaddress.IPv4Address(text).packed
    except ValueError as exc:
        raise ConfigError(f"invalid {label}: {text!r}") from exc


def _resolve_cpu(cpu: str | int) -> int:
    if isinstance(cpu, int):
        if cpu not in CPU_TYPE_NAMES:
            raise ConfigError(f"unknown C2 CPU type byte 0x{cpu:02X}")
        return cpu
    code = CPU_ID_BY_NAME.get(cpu.strip().upper())
    if code is None:
        known = ", ".join(CPU_TYPE_NAMES.values())
        raise ConfigError(f"unknown C2 CPU {cpu!r}; expected one of {known}")
    return code


def _resolve_option_module(module: str | int) -> int:
    if isinstance(module, int):
        if module not in OPTION_MODULE_NAMES:
            raise ConfigError(f"unknown C2 option module ID 0x{module:02X}")
        return module
    key = module.strip().upper()
    if key in ("", "NONE", "EMPTY", "CLEAR"):
        return EMPTY_OPTION_ID
    code = OPTION_MODULE_ID_BY_NAME.get(key)
    if code is None:
        raise ConfigError(f"unknown C2 option module {module!r}")
    return code


def _resolve_io_module(module: str | int) -> int:
    if isinstance(module, int):
        if module not in IO_MODULE_NAMES:
            raise ConfigError(f"unknown expansion I/O module ID 0x{module:04X}")
        return module
    key = module.strip().upper()
    if key in ("", "NONE", "EMPTY", "CLEAR"):
        return EMPTY_SLOT_ID
    code = IO_MODULE_ID_BY_NAME.get(key)
    if code is None:
        raise ConfigError(f"unknown expansion I/O module {module!r}")
    return code


def _recompute_crc(buf: bytearray) -> bytes:
    new_crc = compute_config_crc32(bytes(buf))
    buf[20:24] = new_crc.to_bytes(4, "big")
    return bytes(buf)


def validate_config(image: bytes) -> None:
    if len(image) < _MIN_CONFIG_LEN:
        raise ConfigError(f"type-2 config image is too short ({len(image)} bytes)")
    if image[:4] != CONFIG_HEADER_KIND:
        raise ConfigError(f"unexpected type-2 header kind {image[:4].hex()}")
    stored_hdr_crc = int.from_bytes(image[14:16], "little")
    calc_hdr_crc = crc16(image[:14])
    if stored_hdr_crc != calc_hdr_crc:
        raise ConfigError(
            f"type-2 header CRC-16 mismatch (stored 0x{stored_hdr_crc:04X}, computed 0x{calc_hdr_crc:04X})"
        )
    ftype = int.from_bytes(image[16:18], "big")
    if ftype != CONFIG_FILE_TYPE:
        raise ConfigError(f"unexpected preamble file type 0x{ftype:04X}")
    declared_len = int.from_bytes(image[24:28], "big")
    hdr_len = int.from_bytes(image[28:32], "big")
    expected_total = 16 + hdr_len + declared_len
    if len(image) != expected_total:
        raise ConfigError(
            f"type-2 image length {len(image)} does not match preamble total {expected_total}"
        )


def compute_config_crc32(image: bytes) -> int:
    return zlib.crc32(image[24:]) & 0xFFFFFFFF


def _parse_serial_block(raw: bytes) -> dict[str, int | str]:
    protocol, data_bits_code, baud_code, parity_code = raw[0], raw[1], raw[2], raw[3]
    node_addr, timeout_ms, delay_code = struct.unpack_from(">3H", raw, 4)
    return {
        "protocol": protocol,
        "protocol_name": SERIAL_PROTOCOL_NAMES.get(protocol, f"0x{protocol:02X}"),
        "data_bits_code": data_bits_code,
        "baud_code": baud_code,
        "baud": SERIAL_BAUD_BY_CODE.get(baud_code, baud_code),
        "parity_code": parity_code,
        "parity": SERIAL_PARITY_NAMES.get(parity_code, f"0x{parity_code:02X}"),
        "node_address": node_addr,
        "timeout_ms": timeout_ms,
        "delay_code": delay_code,
    }


def parse_config(image: bytes) -> dict[str, object]:
    """Parse a validated type-2 system configuration binary into structured fields."""
    validate_config(image)
    stored_crc = int.from_bytes(image[20:24], "big")
    computed_crc = compute_config_crc32(image)
    version = int.from_bytes(image[18:20], "big")
    declared_len = int.from_bytes(image[24:28], "big")
    cpu_byte = image[_CPU_OFFSET_PRIMARY]

    slots_raw = list(struct.unpack_from("<8H", image, _SLOTS_OFFSETS[0]))
    slots = [
        {
            "slot": idx + 1,
            "module_id": f"0x{val:04X}",
            "module_name": IO_MODULE_NAMES.get(val, f"unknown-0x{val:04X}"),
            "empty": val == EMPTY_SLOT_ID,
        }
        for idx, val in enumerate(slots_raw)
    ]

    if len(image) >= _OPTION_SLOTS_OFFSET + 2:
        opt_raw = [image[_OPTION_SLOTS_OFFSET], image[_OPTION_SLOTS_OFFSET + 1]]
    else:
        opt_raw = [EMPTY_OPTION_ID, EMPTY_OPTION_ID]
    option_slots = [
        {
            "slot": idx + 1,
            "module_id": f"0x{val:02X}",
            "module_name": OPTION_MODULE_NAMES.get(val, f"unknown-0x{val:02X}"),
            "empty": val == EMPTY_OPTION_ID,
        }
        for idx, val in enumerate(opt_raw)
    ]

    ds_count, dd_words, dh_count, _pad, df_words = struct.unpack_from("<5H", image, _MEM_SIZES_OFFSET)
    eth_ip = _format_ipv4(image[_ETH_OFFSET : _ETH_OFFSET + 4])
    eth_mask = _format_ipv4(image[_ETH_OFFSET + 4 : _ETH_OFFSET + 8])
    eth_gw = _format_ipv4(image[_ETH_OFFSET + 8 : _ETH_OFFSET + 12])
    dhcp_flags = image[_ETH_OFFSET + 12]
    ping_flags = image[_ETH_OFFSET + 13]
    eth_timeout_ms, keepalive_s, modbus_port, modbus_timeout_s = struct.unpack_from(
        ">4H", image, _ETH_OFFSET + 14
    )
    name_raw = image[_ETH_NAME_OFFSET : _ETH_NAME_OFFSET + _ETH_NAME_MAX]
    plc_name = name_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")

    return {
        "file_type": CONFIG_FILE_TYPE,
        "version": f"0x{version:04X}",
        "bytes": len(image),
        "payload_bytes": declared_len,
        "crc32": f"0x{stored_crc:08X}",
        "crc32_valid": stored_crc == computed_crc,
        "cpu_type_byte": cpu_byte,
        "cpu_name": CPU_TYPE_NAMES.get(cpu_byte, f"unknown-0x{cpu_byte:02X}"),
        "option_slots": option_slots,
        "io_slots": slots,
        "memory_sizes": {
            "DS": ds_count,
            "DD": dd_words // 2,
            "DH": dh_count,
            "DF": df_words // 2,
        },
        "serial_ports": {
            "port2": _parse_serial_block(image[_SERIAL_PORT2_OFFSET : _SERIAL_PORT2_OFFSET + 16]),
            "port3": _parse_serial_block(image[_SERIAL_PORT3_OFFSET : _SERIAL_PORT3_OFFSET + 16]),
        },
        "ethernet": {
            "ip": eth_ip,
            "subnet_mask": eth_mask,
            "gateway": eth_gw,
            "dhcp": bool(dhcp_flags & 0x01),
            "dhcp_flags": dhcp_flags,
            "ping_flags": ping_flags,
            "timeout_ms": eth_timeout_ms,
            "keepalive_s": keepalive_s,
            "modbus_port": modbus_port,
            "modbus_timeout_s": modbus_timeout_s,
            "plc_name": plc_name,
        },
    }


def build_config(
    *,
    cpu: str | int = "C2-01CPU",
    ip: str = "0.0.0.0",
    subnet_mask: str = "255.255.255.0",
    gateway: str = "0.0.0.0",
    dhcp: bool = False,
    timeout_ms: int = 1000,
    keepalive_s: int = 60,
    modbus_port: int = 502,
    modbus_timeout_s: int = 60,
    plc_name: str = "",
    option_slots: dict[int, str | int] | None = None,
    io_slots: dict[int, str | int] | None = None,
) -> bytes:
    """Synthesize a clean 120,144-byte transfer-mode Type-2 config from scratch."""
    body = zlib.decompress(base64.b64decode(_BASELINE_BODY_ZLIB_B64))
    image = _transfer_header() + body
    image = patch_cpu(image, cpu)
    image = patch_ethernet(
        image,
        ip=ip,
        subnet_mask=subnet_mask,
        gateway=gateway,
        dhcp=dhcp,
        timeout_ms=timeout_ms,
        keepalive_s=keepalive_s,
        modbus_port=modbus_port,
        modbus_timeout_s=modbus_timeout_s,
        plc_name=plc_name,
    )
    if option_slots:
        image = patch_option_slots(image, option_slots)
    if io_slots:
        image = patch_io_slots(image, io_slots)
    return image


def patch_cpu(image: bytes, cpu: str | int) -> bytes:
    """Return a copy of a type-2 config image with updated CPU type byte and CRC-32."""
    validate_config(image)
    cpu_byte = _resolve_cpu(cpu)
    buf = bytearray(image)
    buf[_CPU_OFFSET_PRIMARY] = cpu_byte
    buf[_CPU_OFFSET_MIRROR] = cpu_byte
    # Original C2-0xCPU (0xC4..0xC6) sets 0x32 at 0x0095; C2-0xCPU-2 (0xC7..0xC9) leaves 0x00.
    buf[_CPU_VARIANT_FLAG_OFFSET] = 0x32 if cpu_byte <= 0xC6 else 0x00
    return _recompute_crc(buf)


def patch_option_slots(image: bytes, slots: dict[int, str | int]) -> bytes:
    """Return a copy of a type-2 config image with updated C2 option-slot module IDs."""
    validate_config(image)
    if len(image) < _OPTION_SLOTS_OFFSET + 2:
        raise ConfigError(f"type-2 config image ({len(image)} bytes) has no option-slot table at 0x{_OPTION_SLOTS_OFFSET:05X}")
    buf = bytearray(image)
    for slot, module in slots.items():
        if slot not in (1, 2):
            raise ConfigError(f"option slot {slot} is outside 1..2")
        buf[_OPTION_SLOTS_OFFSET + (slot - 1)] = _resolve_option_module(module)
    return _recompute_crc(buf)


def patch_io_slots(image: bytes, slots: dict[int, str | int]) -> bytes:
    """Return a copy of a type-2 config image with updated C0 expansion I/O slot IDs."""
    validate_config(image)
    buf = bytearray(image)
    for slot, module in slots.items():
        if not 1 <= slot <= 8:
            raise ConfigError(f"expansion I/O slot {slot} is outside 1..8")
        mod_id = _resolve_io_module(module)
        raw = mod_id.to_bytes(2, "little")
        for base in _SLOTS_OFFSETS:
            off = base + (slot - 1) * 2
            if off + 2 <= len(buf):
                buf[off : off + 2] = raw
    return _recompute_crc(buf)


def patch_serial_port(
    image: bytes,
    port: int,
    *,
    node_address: int | None = None,
    timeout_ms: int | None = None,
    protocol: int | str | None = None,
    baud: int | None = None,
    baud_code: int | None = None,
    parity: str | None = None,
    parity_code: int | None = None,
    delay_code: int | None = None,
) -> bytes:
    """Return a copy of a type-2 config image with updated Serial Port 2 or 3 fields."""
    validate_config(image)
    if port == 2:
        base = _SERIAL_PORT2_OFFSET
    elif port == 3:
        base = _SERIAL_PORT3_OFFSET
    else:
        raise ConfigError(f"serial port {port} must be 2 (RS-232) or 3 (RS-485)")
    buf = bytearray(image)
    if protocol is not None:
        if isinstance(protocol, str):
            pcode = SERIAL_PROTOCOLS.get(protocol.strip().lower())
            if pcode is None:
                raise ConfigError(f"unknown serial protocol {protocol!r}; expected modbus or ascii")
        else:
            pcode = protocol
        if not 0 <= pcode <= 255:
            raise ConfigError("protocol must be 0..255")
        buf[base] = pcode
    if baud is not None:
        if baud not in SERIAL_BAUD_CODES:
            raise ConfigError(f"unsupported baud {baud}; expected one of {sorted(SERIAL_BAUD_CODES)}")
        baud_code = SERIAL_BAUD_CODES[baud]
    if baud_code is not None:
        if not 0 <= baud_code <= 255:
            raise ConfigError("baud_code must be 0..255")
        buf[base + 2] = baud_code
    if parity is not None:
        pcode_p = SERIAL_PARITY_CODES.get(parity.strip().lower())
        if pcode_p is None:
            raise ConfigError(f"unknown parity {parity!r}; expected none, even, or odd")
        parity_code = pcode_p
    if parity_code is not None:
        if not 0 <= parity_code <= 255:
            raise ConfigError("parity_code must be 0..255")
        buf[base + 3] = parity_code
    if node_address is not None:
        if not 1 <= node_address <= 247:
            raise ConfigError(f"node_address {node_address} is outside 1..247")
        buf[base + 4 : base + 6] = node_address.to_bytes(2, "big")
    if timeout_ms is not None:
        if not 10 <= timeout_ms <= 65535:
            raise ConfigError(f"timeout_ms {timeout_ms} is outside 10..65535")
        buf[base + 6 : base + 8] = timeout_ms.to_bytes(2, "big")
    if delay_code is not None:
        if not 0 <= delay_code <= 65535:
            raise ConfigError(f"delay_code {delay_code} is outside 0..65535")
        buf[base + 8 : base + 10] = delay_code.to_bytes(2, "big")
    return _recompute_crc(buf)


def patch_ethernet(
    image: bytes,
    *,
    ip: str | None = None,
    subnet_mask: str | None = None,
    gateway: str | None = None,
    dhcp: bool | None = None,
    timeout_ms: int | None = None,
    keepalive_s: int | None = None,
    modbus_port: int | None = None,
    modbus_timeout_s: int | None = None,
    plc_name: str | None = None,
) -> bytes:
    """Return a copy of a type-2 config image with updated Ethernet fields and CRC-32."""
    validate_config(image)
    buf = bytearray(image)
    if ip is not None:
        buf[_ETH_OFFSET : _ETH_OFFSET + 4] = _parse_ipv4(ip, "ip")
    if subnet_mask is not None:
        buf[_ETH_OFFSET + 4 : _ETH_OFFSET + 8] = _parse_ipv4(subnet_mask, "subnet_mask")
    if gateway is not None:
        buf[_ETH_OFFSET + 8 : _ETH_OFFSET + 12] = _parse_ipv4(gateway, "gateway")
    if dhcp is not None:
        if dhcp:
            buf[_ETH_OFFSET + 12] |= 0x01
        else:
            buf[_ETH_OFFSET + 12] &= ~0x01
    if timeout_ms is not None:
        if not 1 <= timeout_ms <= 65535:
            raise ConfigError(f"timeout_ms {timeout_ms} is outside 1..65535")
        buf[_ETH_OFFSET + 14 : _ETH_OFFSET + 16] = timeout_ms.to_bytes(2, "big")
    if keepalive_s is not None:
        if not 0 <= keepalive_s <= 65535:
            raise ConfigError(f"keepalive_s {keepalive_s} is outside 0..65535")
        buf[_ETH_OFFSET + 16 : _ETH_OFFSET + 18] = keepalive_s.to_bytes(2, "big")
    if modbus_port is not None:
        if not 1 <= modbus_port <= 65535:
            raise ConfigError(f"modbus_port {modbus_port} is outside 1..65535")
        buf[_ETH_OFFSET + 18 : _ETH_OFFSET + 20] = modbus_port.to_bytes(2, "big")
    if modbus_timeout_s is not None:
        if not 0 <= modbus_timeout_s <= 65535:
            raise ConfigError(f"modbus_timeout_s {modbus_timeout_s} is outside 0..65535")
        buf[_ETH_OFFSET + 20 : _ETH_OFFSET + 22] = modbus_timeout_s.to_bytes(2, "big")
    if plc_name is not None:
        encoded = plc_name.encode("ascii")
        if len(encoded) > _ETH_NAME_MAX - 1:
            raise ConfigError(f"plc_name must be at most {_ETH_NAME_MAX - 1} ASCII bytes")
        buf[_ETH_NAME_OFFSET : _ETH_NAME_OFFSET + _ETH_NAME_MAX] = encoded.ljust(
            _ETH_NAME_MAX, b"\x00"
        )
    return _recompute_crc(buf)
