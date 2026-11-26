"""Encode and decode the mnemonic word image this C2-CPU stores.

The image is a 256-byte head (byte 1 is 0x01) and then little-endian
opcode words. Opcode numbers are the Compile_real.dll column stored at
record+2 and loaded with index 1. That column matches the captured files.

``TMR`` is the exception. The compiler table's TMR word is 0x0050, and
both timers in the CPU image are stored as 0x0051. ``UCNT.D`` is stored
as 0x0081. Those are the words the CPU accepted.

Address classes that this image uses:

- ``C1``..``C2000``: ``0xD000 | (n - 1)``
- ``T1``..``T500``: ``0xC800 + (n - 1)``
- ``CT1``..``CT250``: ``0xCC00 + (n - 1)``
- ``X69``..``X1187`` and ``X1320``..``X2000``: ``0xC000 | (n - 69)``
- ``Y1``..``Y16``, ``Y21``..``Y36``, ``Y101``..``Y116``, ``Y201``..``Y216``,
  and ``Y801``..``Y816``: ``0xC400 + (k // 100) * 32 + (k % 100)``,
  where ``k = n - 1`` and ``k -= 4`` when ``20 <= k <= 35``.
  ``Y1`` is ``0xC400``. This is the compiler's Y word at VA ``0x1001deb2``.
- ``Y300``..``Y332``: ``0xC400 | (n - 205)``
- ``Y401``..``Y499``: ``0xC480 + (n - 401)``

``X1``..``X68`` do not follow that X formula. ``X1188``..``X1319`` and
``Y333``..``Y399`` encode to the same words as Y coils, so they are rejected.
"""

from __future__ import annotations

import struct

HEAD = 256

OP = {
    "LD": 0x0000,
    "LD.X": 0x0001,
    "LDI": 0x0002,
    "LDI.X": 0x0003,
    "LDP": 0x0004,
    "LDF": 0x0005,
    "AND": 0x0010,
    "AND.X": 0x0011,
    "ANDI": 0x0012,
    "ANDI.X": 0x0013,
    "ANDP": 0x0014,
    "ANDF": 0x0015,
    "OR": 0x0020,
    "OR.X": 0x0021,
    "ORI": 0x0022,
    "ORI.X": 0x0023,
    "ORP": 0x0024,
    "ORF": 0x0025,
    "OUT": 0x0030,
    "OUT.Y": 0x0031,
    "PLS": 0x0032,
    "PLS.Y": 0x0033,
    "SET": 0x0038,
    "SET.Y": 0x0039,
    "SETP": 0x003A,
    "SETP.Y": 0x003B,
    "RST": 0x0040,
    "RST.Y": 0x0041,
    "RSTP": 0x0042,
    "RSTP.Y": 0x0043,
    "ANDB": 0x0142,
    "ORB": 0x0143,
    "LDFP": 0x0147,
    "END": 0x0150,
    "EOP": 0x015D,
}
BIT = {
    "LD", "LD.X", "LDI", "LDI.X", "LDP", "LDF",
    "AND", "AND.X", "ANDI", "ANDI.X", "ANDP", "ANDF",
    "OR", "OR.X", "ORI", "ORI.X", "ORP", "ORF",
    "OUT", "OUT.Y", "PLS", "PLS.Y",
    "SET", "SET.Y", "SETP", "SETP.Y",
    "RST", "RST.Y", "RSTP", "RSTP.Y",
}
FFFF = {"LDFP", "END", "EOP", "ORB", "ANDB"}
BOXES = {"TMR", "UCNT", "UCNT.D", "COPY", "BCPY", "SR"}
NAMES = {value: name for name, value in OP.items()}

Rungs = list[list[tuple[str, str]]]


class MnemonicError(ValueError):
    pass


def c_word(address: int) -> int:
    if not 1 <= address <= 2000:
        raise MnemonicError(f"C{address} is outside C1-C2000")
    return 0xD000 | (address - 1)


def t_word(address: int) -> int:
    if not 1 <= address <= 500:
        raise MnemonicError(f"T{address} is outside T1-T500")
    return 0xC800 + (address - 1)


def ct_word(address: int) -> int:
    if not 1 <= address <= 250:
        raise MnemonicError(f"CT{address} is outside CT1-CT250")
    return 0xCC00 + (address - 1)


def ds_word(address: int) -> int:
    """DS word is ``n - 1``. Parser stores it at VA ``0x1001d8e3``."""
    if not 1 <= address <= 4500:
        raise MnemonicError(f"DS{address} is outside DS1-DS4500")
    return address - 1


def sd_word(address: int) -> int:
    """SD word is ``0x5000 + n - 1``. Stored at VA ``0x1001d02c``."""
    if not 1 <= address <= 1000:
        raise MnemonicError(f"SD{address} is outside SD1-SD1000")
    return 0x5000 + (address - 1)


def sc_word(address: int) -> int:
    """SC word is ``0xF000 + n - 1``. Stored at VA ``0x1001d0fe``."""
    if not 1 <= address <= 1000:
        raise MnemonicError(f"SC{address} is outside SC1-SC1000")
    return 0xF000 + (address - 1)


def td_word(address: int) -> int:
    """TD word is ``0x6000 + n - 1``. Stored at VA ``0x1001d243``."""
    if not 1 <= address <= 500:
        raise MnemonicError(f"TD{address} is outside TD1-TD500")
    return 0x6000 + (address - 1)


def ctd_word(address: int) -> int:
    """CTD word is ``0x6800 + 2 * (n - 1)``. Stored at VA ``0x1001d62b``."""
    if not 1 <= address <= 250:
        raise MnemonicError(f"CTD{address} is outside CTD1-CTD250")
    return 0x6800 + 2 * (address - 1)


def txt_word(address: int) -> int:
    """TXT word is ``0x7000 + n - 1``. Stored at VA ``0x1001d3aa``."""
    if not 1 <= address <= 1000:
        raise MnemonicError(f"TXT{address} is outside TXT1-TXT1000")
    return 0x7000 + (address - 1)


def x_word(address: int) -> int:
    if 69 <= address <= 1187 or 1320 <= address <= 2000:
        return 0xC000 | (address - 69)
    raise MnemonicError(
        f"X{address} is outside X69-X1187 and X1320-X2000 "
        "(X1188-X1319 alias Y coils)"
    )


# PLCType output banks whose compiler words do not collide with Y300-Y332
# or Y401-Y499. Y21-Y36 uses the k -= 4 adjustment at VA 0x1001de29.
_Y_BANKS = ((1, 16), (21, 36), (101, 116), (201, 216), (801, 816))


def _y_dll(address: int) -> int:
    """Y mnemonic word from Compile_real.dll VA 0x1001de1e."""
    k = address - 1
    if 0x14 <= k <= 0x23:
        k -= 4
    return 0xC400 + (k // 100) * 32 + (k % 100)


def y_word(address: int) -> int:
    if 300 <= address <= 332:
        return 0xC400 | (address - 205)
    if 401 <= address <= 499:
        return 0xC480 + (address - 401)
    if any(start <= address <= end for start, end in _Y_BANKS):
        return _y_dll(address)
    if 333 <= address <= 399:
        raise MnemonicError(
            f"Y{address} aliases a Y401-Y499 coil; use Y300-Y332 or Y401-Y499"
        )
    raise MnemonicError(
        f"Y{address} is outside Y1-Y16, Y21-Y36, Y101-Y116, Y201-Y216, "
        "Y300-Y332, Y401-Y499, and Y801-Y816"
    )


def address_text(word: int) -> str:
    """Invert an address word. Y401-Y499 wins over the overlapping Y300 formula."""
    if 0 <= word <= 4499:
        return f"DS{word + 1}"
    if 0x5000 <= word <= 0x5000 + 999:
        return f"SD{word - 0x5000 + 1}"
    if 0x6000 <= word <= 0x6000 + 499:
        return f"TD{word - 0x6000 + 1}"
    if 0x6800 <= word <= 0x6800 + 2 * 249 and (word - 0x6800) % 2 == 0:
        return f"CTD{(word - 0x6800) // 2 + 1}"
    if 0x7000 <= word <= 0x7000 + 999:
        return f"TXT{word - 0x7000 + 1}"
    if 0xF000 <= word <= 0xF000 + 999:
        return f"SC{word - 0xF000 + 1}"
    if 0xD000 <= word <= 0xD000 + 1999:
        return f"C{word - 0xD000 + 1}"
    if 0xCC00 <= word <= 0xCC00 + 249:
        return f"CT{word - 0xCC00 + 1}"
    if 0xC800 <= word <= 0xC800 + 499:
        return f"T{word - 0xC800 + 1}"
    if 0xC480 <= word <= 0xC480 + 98:
        return f"Y{word - 0xC480 + 401}"
    if 0xC45F <= word <= 0xC47F:
        return f"Y{word - 0xC400 + 205}"
    for start, end in _Y_BANKS:
        for number in range(start, end + 1):
            if _y_dll(number) == word:
                return f"Y{number}"
    if 0xC000 <= word <= 0xC78B:
        number = word - 0xC000 + 69
        if x_word(number) == word:
            return f"X{number}"
    raise MnemonicError(
        f"address 0x{word:04X} is not a C, T, CT, X, Y, DS, SD, SC, TD, CTD, or TXT word"
    )


def _operand(text: str) -> int:
    try:
        if text.startswith("CTD"):
            return ctd_word(int(text[3:]))
        if text.startswith("TXT"):
            return txt_word(int(text[3:]))
        if text.startswith("CT"):
            return ct_word(int(text[2:]))
        if text.startswith("TD"):
            return td_word(int(text[2:]))
        if text.startswith("SD"):
            return sd_word(int(text[2:]))
        if text.startswith("SC"):
            return sc_word(int(text[2:]))
        if text.startswith("DS"):
            return ds_word(int(text[2:]))
        kind, number = text[0], int(text[1:])
    except (ValueError, IndexError) as exc:
        raise MnemonicError(f"bad address {text!r}") from exc
    if kind == "C":
        return c_word(number)
    if kind == "T":
        return t_word(number)
    if kind == "X":
        return x_word(number)
    if kind == "Y":
        return y_word(number)
    raise MnemonicError(f"bad address {text!r}")


def _preset(text: str, bits: int) -> tuple[str, int]:
    try:
        bit, raw = text.split()
        value = int(raw)
    except ValueError as exc:
        raise MnemonicError(f"bad preset {text!r}") from exc
    if not 0 <= value <= (1 << bits) - 1:
        raise MnemonicError(f"preset {text!r} does not fit in {bits} bits")
    return bit, value


def _copy_block(opcode: int, flag: int, addresses: list[int]) -> list[int]:
    """COPY and BCPY are stored as an LDFP word followed by the box words."""
    words = [
        OP["LDFP"], 0xFFFF, opcode, flag, 0xFFFF,
        addresses[0], 0xFFFF, 0xFFFF, 0xFFFF, addresses[1],
    ]
    if len(addresses) == 3:
        words.extend([0xFFFF, addresses[2]])
    return words


def encode_words(rungs: Rungs) -> list[int]:
    """Encode rungs of ``(mnemonic, operand)`` pairs.

    ``BCPY`` is one rung, operand ``'Y C C'``. ``COPY`` is one rung, operand
    ``'src dst'``. ``TMR`` takes ``'T1 250'``. ``UCNT`` takes ``'CT1 400'``.
    ``UCNT.D`` takes ``'CT2 32000'``. ``EOP`` with operand ``bare`` is the
    single word this CPU's file ended with. Any other ``EOP`` stores
    opcode plus ``0xFFFF``.
    """
    out: list[int] = []
    for rung in rungs:
        if not rung:
            continue
        if rung[0][0] == "BCPY":
            if len(rung) != 1 or len(rung[0][1].split()) != 3:
                raise MnemonicError("BCPY must be the only instruction, operand 'src dst1 dst2'")
            first, second, third = rung[0][1].split()
            out.extend(_copy_block(0x00C2, 0x1111, [
                _operand(first), _operand(second), _operand(third),
            ]))
            continue
        if rung[0][0] == "COPY":
            if len(rung) != 1 or len(rung[0][1].split()) != 2:
                raise MnemonicError("COPY must be the only instruction, operand 'src dst'")
            src, dst = rung[0][1].split()
            out.extend(_copy_block(0x00C0, 0x0011, [_operand(src), _operand(dst)]))
            continue
        for mnemonic, operand in rung:
            if mnemonic == "TMR":
                bit, preset = _preset(operand, 16)
                out.extend([0x0051, _operand(bit), 0xFFFF, preset])
                continue
            if mnemonic == "UCNT":
                bit, preset = _preset(operand, 16)
                out.extend([0x0080, _operand(bit), 0xFFFF, preset])
                continue
            if mnemonic == "UCNT.D":
                bit, preset = _preset(operand, 32)
                out.extend([0x0081, _operand(bit), preset & 0xFFFF, preset >> 16])
                continue
            if mnemonic == "SR":
                parts = operand.split()
                if len(parts) != 2:
                    raise MnemonicError("SR operand is 'start end'")
                out.extend([0x00B0, _operand(parts[0]), 0xFFFF, _operand(parts[1])])
                continue
            if mnemonic not in OP:
                raise MnemonicError(f"unknown mnemonic {mnemonic}")
            if mnemonic == "EOP" and operand == "bare":
                out.append(OP["EOP"])
                continue
            if mnemonic in FFFF:
                if operand != "":
                    raise MnemonicError(f"{mnemonic} takes no operand")
                out.extend([OP[mnemonic], 0xFFFF])
                continue
            if mnemonic in BIT:
                if not operand:
                    raise MnemonicError(f"{mnemonic} needs an address")
                out.extend([OP[mnemonic], _operand(operand)])
                continue
            raise MnemonicError(mnemonic)
    return out


def encode_file(rungs: Rungs) -> bytes:
    """Mnemonic half of a type-1 file: 256-byte head plus the words."""
    head = bytearray(HEAD)
    head[1] = 0x01
    body = b"".join(struct.pack("<H", word) for word in encode_words(rungs))
    return bytes(head) + body


def words_of(mnemonic: bytes) -> list[int]:
    if len(mnemonic) < HEAD or (len(mnemonic) - HEAD) % 2:
        raise MnemonicError("mnemonic image is not a 256-byte head plus words")
    if mnemonic[1] != 0x01 or any(mnemonic[i] for i in range(HEAD) if i != 1):
        raise MnemonicError("mnemonic head is not 00 01 followed by zeros")
    return list(struct.unpack("<" + "H" * ((len(mnemonic) - HEAD) // 2), mnemonic[HEAD:]))


def _take(words: list[int], index: int, count: int) -> list[int]:
    if index + count > len(words):
        raise MnemonicError(f"instruction at word {index} runs past the image")
    return words[index:index + count]


def decode_words(words: list[int]) -> Rungs:
    """One instruction per rung. The word stream does not depend on grouping,
    except that COPY and BCPY stay alone, which this decoder preserves.
    """
    rungs: Rungs = []
    index = 0
    while index < len(words):
        opcode = words[index]
        if (
            opcode == OP["LDFP"]
            and index + 12 <= len(words)
            and words[index + 1] == 0xFFFF
            and words[index + 2] == 0x00C2
            and words[index + 3] == 0x1111
            and words[index + 4] == words[index + 6] == words[index + 7] == words[index + 8] == words[index + 10] == 0xFFFF
        ):
            block = _take(words, index, 12)
            text = " ".join(address_text(block[n]) for n in (5, 9, 11))
            rungs.append([("BCPY", text)])
            index += 12
            continue
        if (
            opcode == OP["LDFP"]
            and index + 10 <= len(words)
            and words[index + 1] == 0xFFFF
            and words[index + 2] == 0x00C0
            and words[index + 3] == 0x0011
            and words[index + 4] == words[index + 6] == words[index + 7] == words[index + 8] == 0xFFFF
        ):
            block = _take(words, index, 10)
            text = " ".join(address_text(block[n]) for n in (5, 9))
            rungs.append([("COPY", text)])
            index += 10
            continue
        if opcode == 0x0051 and index + 4 <= len(words) and words[index + 2] == 0xFFFF:
            block = _take(words, index, 4)
            rungs.append([("TMR", f"{address_text(block[1])} {block[3]}")])
            index += 4
            continue
        if opcode == 0x0080 and index + 4 <= len(words) and words[index + 2] == 0xFFFF:
            block = _take(words, index, 4)
            rungs.append([("UCNT", f"{address_text(block[1])} {block[3]}")])
            index += 4
            continue
        if opcode == 0x00B0 and index + 4 <= len(words) and words[index + 2] == 0xFFFF:
            block = _take(words, index, 4)
            rungs.append([("SR", f"{address_text(block[1])} {address_text(block[3])}")])
            index += 4
            continue
        if opcode == 0x0081 and index + 4 <= len(words):
            block = _take(words, index, 4)
            preset = block[2] | (block[3] << 16)
            rungs.append([("UCNT.D", f"{address_text(block[1])} {preset}")])
            index += 4
            continue
        if opcode == OP["EOP"] and (index + 1 == len(words) or words[index + 1] != 0xFFFF):
            rungs.append([("EOP", "bare")])
            index += 1
            continue
        if opcode in NAMES and NAMES[opcode] in FFFF and index + 1 < len(words) and words[index + 1] == 0xFFFF:
            rungs.append([(NAMES[opcode], "")])
            index += 2
            continue
        if opcode in NAMES and NAMES[opcode] in BIT and index + 1 < len(words):
            rungs.append([(NAMES[opcode], address_text(words[index + 1]))])
            index += 2
            continue
        raise MnemonicError(f"word {index} opcode 0x{opcode:04X} is not a known instruction")
    return rungs


def instruction_catalog() -> list[dict[str, str | int]]:
    """Operand shapes an agent can emit. Opcodes are the stored words."""
    rows: list[dict[str, str | int]] = []
    for name in (
        "LD", "LD.X", "LDI", "LDI.X", "LDP", "LDF",
        "AND", "AND.X", "ANDI", "ANDI.X", "ANDP", "ANDF",
        "OR", "OR.X", "ORI", "ORI.X", "ORP", "ORF",
        "OUT", "OUT.Y", "PLS", "PLS.Y",
        "SET", "SET.Y", "SETP", "SETP.Y",
        "RST", "RST.Y", "RSTP", "RSTP.Y",
    ):
        rows.append({
            "mnemonic": name,
            "operand": "address",
            "words": 2,
            "opcode": f"0x{OP[name]:04X}",
        })
    rows.extend([
        {"mnemonic": "ANDB", "operand": "", "words": 2, "opcode": "0x0142"},
        {"mnemonic": "ORB", "operand": "", "words": 2, "opcode": "0x0143"},
        {"mnemonic": "LDFP", "operand": "", "words": 2, "opcode": "0x0147"},
        {"mnemonic": "END", "operand": "", "words": 2, "opcode": "0x0150"},
        {"mnemonic": "EOP", "operand": "bare (1 word), or empty (opcode + FFFF)", "words": "1 or 2", "opcode": "0x015D"},
        {"mnemonic": "TMR", "operand": "T<n> <preset 0-65535>", "words": 4, "opcode": "0x0051"},
        {"mnemonic": "UCNT", "operand": "CT<n> <preset 0-65535>", "words": 4, "opcode": "0x0080"},
        {"mnemonic": "UCNT.D", "operand": "CT<n> <preset 0-4294967295>", "words": 4, "opcode": "0x0081"},
        {"mnemonic": "SR", "operand": "start end", "words": 4, "opcode": "0x00B0"},
        {"mnemonic": "COPY", "operand": "src dst", "words": 10, "opcode": "0x00C0"},
        {"mnemonic": "BCPY", "operand": "src dst1 dst2", "words": 12, "opcode": "0x00C2"},
    ])
    return rows
