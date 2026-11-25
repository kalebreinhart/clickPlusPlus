"""Type-1 file wrapped around a mnemonic image.

On this CPU the file is a 16-byte header, a 32-byte preamble, then the
mnemonic. The header kind word is 0x0017. Its CRC covers the first 14
bytes only. The preamble is the prefix the bench CPU stored and accepted
again on write; it is not recomputed.
"""

from __future__ import annotations

from .crc import crc16
from .mnemonic import HEAD, MnemonicError, decode_words, encode_file, words_of
from .mnemonic import Rungs

# Bytes [16:48] of captures/plc-usb/type1-cpu-before-end.bin.
PREAMBLE = bytes.fromhex(
    "0001035ae284459d0000036c000000209b00"
    "0000000000000000000000000000"
)
HEADER_KIND = bytes.fromhex("12001700")


class ImageError(ValueError):
    pass


def type1_header() -> bytes:
    head = HEADER_KIND + bytes(10)
    return head + crc16(head).to_bytes(2, "little")


def type1_image(rungs: Rungs) -> bytes:
    return type1_header() + PREAMBLE + encode_file(rungs)


def require_type1(image: bytes) -> bytes:
    """Reject a bare mnemonic. A CPU write sends the wrapped file."""
    if len(image) < 4 or image[:4] != HEADER_KIND:
        raise ImageError("image is not a type-1 file (header 12 00 17 00)")
    return mnemonic_of(image)


def mnemonic_of(image: bytes) -> bytes:
    """Return the mnemonic half of a type-1 file, or the bytes if they already are one."""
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
