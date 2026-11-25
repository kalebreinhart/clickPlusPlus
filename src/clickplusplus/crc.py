"""Modbus CRC-16 used on CLICK programming frames.

Reflected, init 0xFFFF, polynomial 0xA001. The CRC is appended
little-endian. These match the frames the C2-CPU answered:
identity ``0165000011c7`` and a 922-byte announce ``016503010000039a09a9``.
"""

from __future__ import annotations


def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def frame(body: bytes) -> bytes:
    checksum = crc16(body)
    return body + bytes((checksum & 0xFF, checksum >> 8))


def longest_crc_prefix(buffer: bytes) -> bytes | None:
    """Longest prefix of ``buffer`` whose last two bytes are a valid CRC."""
    found: bytes | None = None
    for size in range(4, len(buffer) + 1):
        candidate = buffer[:size]
        body, tail = candidate[:-2], candidate[-2:]
        if crc16(body) == tail[0] | (tail[1] << 8):
            found = candidate
    return found
