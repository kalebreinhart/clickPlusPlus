"""Type-1 file wrapped around a mnemonic image.

On this CPU the file is a 16-byte header, a 32-byte preamble, then the
mnemonic. The header kind word is 0x0017. Its CRC-16 covers the first 14
bytes only.

The 32-byte preamble (bytes 16..48) has the layout:
- [0:2]   uint16 BE: file type (0x0001)
- [2:4]   uint16 BE: format/firmware version (0x035A)
- [4:8]   uint32 BE: IEEE CRC-32 (zlib.crc32) over preamble[8:] + canonical mnemonic
- [8:12]  uint32 BE: canonical mnemonic byte length (includes trailing FFFF for bare EOP)
- [12:16] uint32 BE: preamble length (0x00000020 = 32)
- [16:18] uint16 LE: step count = (canonical mnemonic byte length - HEAD) // 4
- [18:32] 14 zero bytes
"""

from __future__ import annotations

import zlib

from .crc import crc16
from .mnemonic import HEAD, MnemonicError, Rungs, decode_words, encode_file, words_of

# Reference bench preamble (bytes [16:48] of bench CPU type-1 file, kept for compatibility).
PREAMBLE = bytes.fromhex(
    "0001035ae284459d0000036c000000209b00"
    "0000000000000000000000000000"
)
PREAMBLE_PREFIX = bytes.fromhex("0001035a")
PREAMBLE_SIZE = 32
HEADER_KIND = bytes.fromhex("12001700")
_BARE_EOP = bytes.fromhex("5d01")


class ImageError(ValueError):
    pass


def type1_header(kind: bytes = HEADER_KIND) -> bytes:
    if len(kind) != 4:
        raise ImageError(f"header kind must be 4 bytes, got {len(kind)}")
    head = kind + bytes(10)
    return head + crc16(head).to_bytes(2, "little")


def is_type1_header(image: bytes) -> bool:
    """Return True if ``image`` starts with a valid 16-byte flash header + type-1 preamble."""
    if len(image) < 48 + HEAD:
        return False
    stored = int.from_bytes(image[14:16], "little")
    if stored != crc16(image[:14]):
        return False
    return image[16:18] == b"\x00\x01"


def _canonical_mnemonic(mnemonic: bytes) -> bytes:
    """Restore the trailing 0xFFFF word when a bare EOP ends on an odd word count."""
    body_len = len(mnemonic) - HEAD
    if body_len >= 2 and body_len % 4 == 2 and mnemonic[-2:] == _BARE_EOP:
        return mnemonic + b"\xff\xff"
    return mnemonic


def type1_preamble(mnemonic: bytes) -> bytes:
    """Compute the 32-byte type-1 preamble (CRC-32, byte length, step count)."""
    if len(mnemonic) < HEAD or (len(mnemonic) - HEAD) % 2:
        raise ImageError("mnemonic image is shorter than a 256-byte head plus words")
    canonical = _canonical_mnemonic(mnemonic)
    steps = (len(canonical) - HEAD) // 4
    extra = steps.to_bytes(2, "little") + bytes(14)
    tail = (
        len(canonical).to_bytes(4, "big")
        + PREAMBLE_SIZE.to_bytes(4, "big")
        + extra
    )
    checksum = zlib.crc32(tail + canonical) & 0xFFFFFFFF
    return PREAMBLE_PREFIX + checksum.to_bytes(4, "big") + tail


def type1_image(rungs: Rungs, header_kind: bytes = HEADER_KIND) -> bytes:
    mnemonic = encode_file(rungs)
    return type1_header(header_kind) + type1_preamble(mnemonic) + mnemonic


def require_type1(image: bytes) -> bytes:
    """Reject a bare mnemonic. A CPU write sends the wrapped file."""
    if not is_type1_header(image):
        raise ImageError("image is not a valid type-1 file (16-byte CRC-16 header + 00 01 preamble)")
    return mnemonic_of(image)


def mnemonic_of(image: bytes) -> bytes:
    """Return the mnemonic half of a type-1 file, or the bytes if they already are one."""
    if len(image) >= 48 + HEAD and int.from_bytes(image[14:16], "little") == crc16(image[:14]) and image[16:18] == b"\x00\x01":
        return image[48:]
    if len(image) >= 4 and image[:4] == HEADER_KIND:
        if len(image) < 48 + HEAD:
            raise ImageError("type-1 image is shorter than a header plus mnemonic head")
        stored = int.from_bytes(image[14:16], "little")
        if stored != crc16(image[:14]):
            raise ImageError("type-1 header CRC does not match the first 14 bytes")
        return image[48:]
    if len(image) >= HEAD and image[1] == 0x01:
        return image
    raise ImageError("not a type-1 file or a mnemonic image")


def decode_image(image: bytes) -> Rungs:
    try:
        return decode_words(words_of(mnemonic_of(image)))
    except MnemonicError as exc:
        raise ImageError(str(exc)) from exc
