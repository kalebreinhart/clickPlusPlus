"""Type-2 system configuration file parser, validator, and Ethernet patcher.

Observed on the bench C2-01CPU (file type ``0x02``, 120,144 bytes):

- ``[0:16]``   16-byte file header (``00 00 02 00`` + 10 zeros + LE CRC-16)
- ``[16:48]``  32-byte preamble:
  - ``[16:18]`` uint16 BE file type (``0x0002``)
  - ``[18:20]`` uint16 BE version (``0x035A``)
  - ``[20:24]`` uint32 BE IEEE CRC-32 (``zlib.crc32(image[24:])``)
  - ``[24:28]`` uint32 BE payload byte length (``0x0001D520`` = 120,096)
  - ``[28:32]`` uint32 BE preamble size (``0x00000020`` = 32)
  - ``[40]``    CPU type byte (``0xC4`` = ``C2-01CPU``)
- ``[0x0030:0x0040]`` 8 × uint16 LE I/O slot IDs (``0x000D`` = empty)
- ``[0x00C0:0x00CC]`` Memory table sizes (uint16 LE: DS=4500, DD_words=2000, DH=500, 0, DF_words=1000)
- ``[0x07010:0x0704E]`` Ethernet Port 1 configuration:
  - ``[0x07010:0x07014]`` IPv4 address
  - ``[0x07014:0x07018]`` Subnet mask
  - ``[0x07018:0x0701C]`` Default gateway
  - ``[0x0701C]``         DHCP / mode flags
  - ``[0x0701D]``         Ping / reply flags
  - ``[0x0701E:0x07020]`` uint16 BE Ethernet timeout (ms)
  - ``[0x07020:0x07022]`` uint16 BE Keepalive / inactivity timeout (s)
  - ``[0x07022:0x07024]`` uint16 BE Modbus TCP port (502)
  - ``[0x07024:0x07026]`` uint16 BE Modbus TCP timeout (s)
  - ``[0x07030:0x0704E]`` PLC name (30 bytes, null-padded ASCII)
"""

from __future__ import annotations

import ipaddress
import struct
import zlib

from .crc import crc16

CONFIG_HEADER_KIND = bytes.fromhex("00000200")
CONFIG_FILE_TYPE = 0x0002
EMPTY_SLOT_ID = 0x000D

CPU_TYPE_NAMES: dict[int, str] = {
    0xC4: "C2-01CPU",
    0xC7: "C2-01CPU-2",
}

INTELLIGENT_MODULE_NAMES: dict[int, str] = {
    0x03: "C2-NRED",
}

_ETH_OFFSET = 0x07010
_ETH_NAME_OFFSET = 0x07030
_ETH_NAME_MAX = 30
_SLOTS_OFFSET = 0x0030
_MEM_SIZES_OFFSET = 0x00C0
_MIN_CONFIG_LEN = _ETH_NAME_OFFSET + _ETH_NAME_MAX


class ConfigError(ValueError):
    pass


def _format_ipv4(raw: bytes) -> str:
    return str(ipaddress.IPv4Address(raw))


def _parse_ipv4(text: str, label: str) -> bytes:
    try:
        return ipaddress.IPv4Address(text).packed
    except ValueError as exc:
        raise ConfigError(f"invalid {label}: {text!r}") from exc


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


def parse_config(image: bytes) -> dict[str, object]:
    """Parse a validated type-2 system configuration binary into structured fields."""
    validate_config(image)
    stored_crc = int.from_bytes(image[20:24], "big")
    computed_crc = compute_config_crc32(image)
    version = int.from_bytes(image[18:20], "big")
    declared_len = int.from_bytes(image[24:28], "big")
    cpu_byte = image[40]

    slots_raw = list(struct.unpack_from("<8H", image, _SLOTS_OFFSET))
    slots = [
        {
            "slot": idx + 1,
            "module_id": f"0x{val:04X}",
            "empty": val == EMPTY_SLOT_ID,
        }
        for idx, val in enumerate(slots_raw)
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
        "io_slots": slots,
        "memory_sizes": {
            "DS": ds_count,
            "DD": dd_words // 2,
            "DH": dh_count,
            "DF": df_words // 2,
        },
        "ethernet": {
            "ip": eth_ip,
            "subnet_mask": eth_mask,
            "gateway": eth_gw,
            "dhcp_flags": dhcp_flags,
            "ping_flags": ping_flags,
            "timeout_ms": eth_timeout_ms,
            "keepalive_s": keepalive_s,
            "modbus_port": modbus_port,
            "modbus_timeout_s": modbus_timeout_s,
            "plc_name": plc_name,
        },
    }


def patch_ethernet(
    image: bytes,
    *,
    ip: str | None = None,
    subnet_mask: str | None = None,
    gateway: str | None = None,
    modbus_port: int | None = None,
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
    if modbus_port is not None:
        if not 1 <= modbus_port <= 65535:
            raise ConfigError(f"modbus_port {modbus_port} is outside 1..65535")
        buf[_ETH_OFFSET + 18 : _ETH_OFFSET + 20] = modbus_port.to_bytes(2, "big")
    if plc_name is not None:
        encoded = plc_name.encode("ascii")
        if len(encoded) > _ETH_NAME_MAX - 1:
            raise ConfigError(f"plc_name must be at most {_ETH_NAME_MAX - 1} ASCII bytes")
        buf[_ETH_NAME_OFFSET : _ETH_NAME_OFFSET + _ETH_NAME_MAX] = encoded.ljust(
            _ETH_NAME_MAX, b"\x00"
        )
    new_crc = compute_config_crc32(bytes(buf))
    buf[20:24] = new_crc.to_bytes(4, "big")
    return bytes(buf)
