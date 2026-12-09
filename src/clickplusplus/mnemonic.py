"""Encode and decode the mnemonic word image this C2-CPU stores.

The image is a 256-byte head (byte 1 is 0x01) and then little-endian
opcode words. Opcode numbers and address formulas match CLICK 3.92
``Compile.dll``.

Memory address words (bijective across the 16-bit space):

- ``DS1``..``DS4500``: ``n - 1`` (``0x0000``..``0x1193``)
- ``DD1``..``DD1000``: ``4500 + 2 * (n - 1)`` (``0x1194``..``0x1962``)
- ``DH1``..``DH500``: ``6500 + (n - 1)`` (``0x1964``..``0x1B57``)
- ``DF1``..``DF500``: ``7000 + 2 * (n - 1)`` (``0x1B58``..``0x1F3E``)
- ``SD1``..``SD1000``: ``0x5000 + (n - 1)``
- ``TD1``..``TD500``: ``0x6000 + (n - 1)``
- ``CTD1``..``CTD250``: ``0x6800 + 2 * (n - 1)``
- ``TXT1``..``TXT1000``: ``0x7000 + (n - 1)``
- ``XD0``..``XD8`` (+ ``u`` upper): ``0x7C00 + 2 * slot + (1 if u else 0)``
- ``YD0``..``YD8`` (+ ``u`` upper): ``0x7C40 + 2 * slot + (1 if u else 0)``
- ``X`` banks (``1..16``, ``21..36``, ``101..116``..``801..816``):
  ``0xC000 + (k // 100) * 32 + (k % 100)`` (``k = n - 1``; ``k -= 4`` for ``20 <= k <= 35``)
- ``Y`` banks (``1..16``, ``21..36``, ``101..116``..``801..816``):
  ``0xC400 + (k // 100) * 32 + (k % 100)`` (``k = n - 1``; ``k -= 4`` for ``20 <= k <= 35``)
- ``T1``..``T500``: ``0xC800 + (n - 1)``
- ``CT1``..``CT250``: ``0xCC00 + (n - 1)``
- ``C1``..``C2000``: ``0xD000 | (n - 1)``
- ``SC1``..``SC1000``: ``0xF000 + (n - 1)``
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
    "BOUT": 0x0034,
    "BOUT.Y": 0x0035,
    "BPLS": 0x0036,
    "BPLS.Y": 0x0037,
    "SET": 0x0038,
    "SET.Y": 0x0039,
    "SETP": 0x003A,
    "SETP.Y": 0x003B,
    "BSET": 0x003C,
    "BSET.Y": 0x003D,
    "BSETP": 0x003E,
    "BSETP.Y": 0x003F,
    "RST": 0x0040,
    "RST.Y": 0x0041,
    "RSTP": 0x0042,
    "RSTP.Y": 0x0043,
    "BRST": 0x0044,
    "BRST.Y": 0x0045,
    "BRSTP": 0x0046,
    "BRSTP.Y": 0x0047,
    "SR": 0x00B0,
    "SRET": 0x00E3,
    "IRET": 0x00E4,
    "NEXT": 0x00F2,
    "NOP": 0x0140,
    "INV": 0x0141,
    "ANDB": 0x0142,
    "ORB": 0x0143,
    "MPS": 0x0144,
    "MRD": 0x0145,
    "MPP": 0x0146,
    "LDFP": 0x0147,
    "MLS": 0x0148,
    "MLR": 0x0149,
    "END": 0x0150,
    "ENDS": 0x0151,
    "ENDI": 0x0152,
    "EOP": 0x015D,
}

# Timers: even opcode = register setpoint, odd (+1) = 16-bit constant setpoint.
TIMER_BASE = {
    "TMR": 0x0050,
    "TMRI": 0x0052,
    "ATMR": 0x0054,
    "ATMRI": 0x0056,
    "TMR.S": 0x0058,
    "TMRI.S": 0x005A,
    "ATMR.S": 0x005C,
    "ATMRI.S": 0x005E,
    "TMR.M": 0x0060,
    "TMRI.M": 0x0062,
    "ATMR.M": 0x0064,
    "ATMRI.M": 0x0066,
    "TMR.H": 0x0068,
    "TMRI.H": 0x006A,
    "ATMR.H": 0x006C,
    "ATMRI.H": 0x006E,
    "TMR.D": 0x0070,
    "TMRI.D": 0x0072,
    "ATMR.D": 0x0074,
    "ATMRI.D": 0x0076,
}
TIMER_BY_OPCODE = {op: (name, False) for name, op in TIMER_BASE.items()} | {
    op | 1: (name, True) for name, op in TIMER_BASE.items()
}

# Counters: even opcode = register setpoint, odd (+1) = 32-bit constant setpoint.
COUNTER_BASE = {
    "UCNT": 0x0080,
    "DCNT": 0x0082,
    "UDCNT": 0x0084,
}
COUNTER_BY_OPCODE = {op: (name, False) for name, op in COUNTER_BASE.items()} | {
    op | 1: (name, True) for name, op in COUNTER_BASE.items()
}

BIT = {
    "LD", "LD.X", "LDI", "LDI.X", "LDP", "LDF",
    "AND", "AND.X", "ANDI", "ANDI.X", "ANDP", "ANDF",
    "OR", "OR.X", "ORI", "ORI.X", "ORP", "ORF",
    "OUT", "OUT.Y", "PLS", "PLS.Y",
    "SET", "SET.Y", "SETP", "SETP.Y",
    "RST", "RST.Y", "RSTP", "RSTP.Y",
}
RANGE_COIL = {
    "BOUT", "BOUT.Y", "BPLS", "BPLS.Y",
    "BSET", "BSET.Y", "BSETP", "BSETP.Y",
    "BRST", "BRST.Y", "BRSTP", "BRSTP.Y",
    "SR",
}
FFFF = {
    "NOP", "INV", "ANDB", "ORB", "MPS", "MRD", "MPP", "LDFP",
    "MLS", "MLR", "SRET", "IRET", "NEXT", "END", "ENDS", "ENDI", "EOP",
}
BOXES = (
    set(TIMER_BASE)
    | set(COUNTER_BASE)
    | {"UCNT.D", "DCNT.D", "UDCNT.D", "COPY", "COPYP", "BCPY", "BCPYP"}
    | RANGE_COIL
)
NAMES = {value: name for name, value in OP.items()}

Rungs = list[list[tuple[str, str]]]

_XY_BANKS = (
    (1, 16),
    (21, 36),
    (101, 116),
    (201, 216),
    (301, 316),
    (401, 416),
    (501, 516),
    (601, 616),
    (701, 716),
    (801, 816),
)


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


def dd_word(address: int) -> int:
    """DD word is ``4500 + 2 * (n - 1)``. Stored at VA ``0x1001d91e``."""
    if not 1 <= address <= 1000:
        raise MnemonicError(f"DD{address} is outside DD1-DD1000")
    return 4500 + 2 * (address - 1)


def dh_word(address: int) -> int:
    """DH word is ``6500 + (n - 1)``. Stored at VA ``0x1001d96b``."""
    if not 1 <= address <= 500:
        raise MnemonicError(f"DH{address} is outside DH1-DH500")
    return 6500 + (address - 1)


def df_word(address: int) -> int:
    """DF word is ``7000 + 2 * (n - 1)``. Stored at VA ``0x1001d9df``."""
    if not 1 <= address <= 500:
        raise MnemonicError(f"DF{address} is outside DF1-DF500")
    return 7000 + 2 * (address - 1)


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


def xd_word(slot: int, upper: bool = False) -> int:
    """XD word is ``0x7C00 + 2 * slot + (1 if upper else 0)``. VA ``0x1001db4a``."""
    if not 0 <= slot <= 8:
        raise MnemonicError(f"XD{slot}{'u' if upper else ''} is outside XD0-XD8")
    return 0x7C00 + 2 * slot + (1 if upper else 0)


def yd_word(slot: int, upper: bool = False) -> int:
    """YD word is ``0x7C40 + 2 * slot + (1 if upper else 0)``. VA ``0x1001ddba``."""
    if not 0 <= slot <= 8:
        raise MnemonicError(f"YD{slot}{'u' if upper else ''} is outside YD0-YD8")
    return 0x7C40 + 2 * slot + (1 if upper else 0)


def _xy_dll(base: int, address: int) -> int:
    """X/Y mnemonic word from Compile.dll VA 0x1001dbb0 (X) and 0x1001de20 (Y)."""
    k = address - 1
    if 0x14 <= k <= 0x23:
        k -= 4
    return base + (k // 100) * 32 + (k % 100)


def _in_xy_banks(address: int) -> bool:
    return any(start <= address <= end for start, end in _XY_BANKS)


def x_word(address: int) -> int:
    if _in_xy_banks(address):
        return _xy_dll(0xC000, address)
    raise MnemonicError(
        f"X{address} is outside X1-X16, X21-X36, and X101-X816 slot banks"
    )


def y_word(address: int) -> int:
    if _in_xy_banks(address):
        return _xy_dll(0xC400, address)
    raise MnemonicError(
        f"Y{address} is outside Y1-Y16, Y21-Y36, and Y101-Y816 slot banks"
    )


def _invert_xy(word: int, base: int, prefix: str) -> str | None:
    if not base <= word < base + 9 * 32:
        return None
    offset = word - base
    slot = offset // 32
    rem = offset % 32
    if slot == 0:
        if rem < 16:
            return f"{prefix}{rem + 1}"
        return f"{prefix}{rem + 5}"
    if rem < 16:
        return f"{prefix}{slot * 100 + rem + 1}"
    return None


def address_text(word: int) -> str:
    """Invert a 16-bit CLICK mnemonic address word to its canonical address name."""
    if 0 <= word <= 4499:
        return f"DS{word + 1}"
    if 4500 <= word <= 4500 + 2 * 999 and (word - 4500) % 2 == 0:
        return f"DD{(word - 4500) // 2 + 1}"
    if 6500 <= word <= 6999:
        return f"DH{word - 6500 + 1}"
    if 7000 <= word <= 7000 + 2 * 499 and (word - 7000) % 2 == 0:
        return f"DF{(word - 7000) // 2 + 1}"
    if 0x5000 <= word <= 0x5000 + 999:
        return f"SD{word - 0x5000 + 1}"
    if 0x6000 <= word <= 0x6000 + 499:
        return f"TD{word - 0x6000 + 1}"
    if 0x6800 <= word <= 0x6800 + 2 * 249 and (word - 0x6800) % 2 == 0:
        return f"CTD{(word - 0x6800) // 2 + 1}"
    if 0x7000 <= word <= 0x7000 + 999:
        return f"TXT{word - 0x7000 + 1}"
    if 0x7C00 <= word <= 0x7C00 + 17:
        delta = word - 0x7C00
        return f"XD{delta // 2}{'u' if delta % 2 else ''}"
    if 0x7C40 <= word <= 0x7C40 + 17:
        delta = word - 0x7C40
        return f"YD{delta // 2}{'u' if delta % 2 else ''}"
    if 0xF000 <= word <= 0xF000 + 999:
        return f"SC{word - 0xF000 + 1}"
    if 0xD000 <= word <= 0xD000 + 1999:
        return f"C{word - 0xD000 + 1}"
    if 0xCC00 <= word <= 0xCC00 + 249:
        return f"CT{word - 0xCC00 + 1}"
    if 0xC800 <= word <= 0xC800 + 499:
        return f"T{word - 0xC800 + 1}"
    y_name = _invert_xy(word, 0xC400, "Y")
    if y_name is not None:
        return y_name
    x_name = _invert_xy(word, 0xC000, "X")
    if x_name is not None:
        return x_name
    raise MnemonicError(f"address 0x{word:04X} is not a known CLICK memory word")


def _parse_xd_yd(text: str, prefix: str) -> tuple[int, bool]:
    rest = text[len(prefix) :]
    upper = rest.endswith(("u", "U"))
    if upper:
        rest = rest[:-1]
    return int(rest), upper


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
        if text.startswith("DD"):
            return dd_word(int(text[2:]))
        if text.startswith("DH"):
            return dh_word(int(text[2:]))
        if text.startswith("DF"):
            return df_word(int(text[2:]))
        if text.startswith("XD"):
            slot, upper = _parse_xd_yd(text, "XD")
            return xd_word(slot, upper)
        if text.startswith("YD"):
            slot, upper = _parse_xd_yd(text, "YD")
            return yd_word(slot, upper)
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


def _split_two(text: str, label: str) -> tuple[str, str]:
    parts = text.split()
    if len(parts) != 2:
        raise MnemonicError(f"bad {label} operand {text!r}")
    return parts[0], parts[1]


def _parse_int(raw: str, bits: int) -> int | None:
    if not raw.isdigit():
        return None
    value = int(raw)
    if not 0 <= value <= (1 << bits) - 1:
        raise MnemonicError(f"preset {raw!r} does not fit in {bits} bits")
    return value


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

    ``BCPY``/``BCPYP`` is one rung, operand ``'dst src1 src2'``.
    ``COPY``/``COPYP`` is one rung, operand ``'dst src'``.
    Timers (``TMR``, ``TMR.S``, etc.) take ``'T<n> <0-65535 | reg>'`` (odd opcode
    for constant preset, even opcode for register preset).
    Counters (``UCNT``, ``DCNT``, ``UDCNT``) take ``'CT<n> <reg | 0-4294967295>'``
    (even opcode for register preset, odd opcode for 32-bit constant; ``UCNT.D`` /
    ``DCNT.D`` / ``UDCNT.D`` remain accepted aliases for the 32-bit constant form).
    ``EOP`` with operand ``bare`` is the single word this CPU's file ended with.
    """
    out: list[int] = []
    for rung in rungs:
        if not rung:
            continue
        first_mn = rung[0][0]
        if first_mn in ("BCPY", "BCPYP"):
            if len(rung) != 1 or len(rung[0][1].split()) != 3:
                raise MnemonicError(f"{first_mn} must be the only instruction, operand 'dst src1 src2'")
            first, second, third = rung[0][1].split()
            op = 0x00C2 if first_mn == "BCPY" else 0x00C3
            out.extend(_copy_block(op, 0x1111, [
                _operand(first), _operand(second), _operand(third),
            ]))
            continue
        if first_mn in ("COPY", "COPYP"):
            if len(rung) != 1 or len(rung[0][1].split()) != 2:
                raise MnemonicError(f"{first_mn} must be the only instruction, operand 'dst src'")
            dst, src = rung[0][1].split()
            op = 0x00C0 if first_mn == "COPY" else 0x00C1
            out.extend(_copy_block(op, 0x0011, [_operand(dst), _operand(src)]))
            continue
        for mnemonic, operand in rung:
            if mnemonic in TIMER_BASE:
                base_op = TIMER_BASE[mnemonic]
                bit, raw = _split_two(operand, mnemonic)
                const = _parse_int(raw, 16)
                if const is not None:
                    out.extend([base_op | 1, _operand(bit), 0xFFFF, const])
                else:
                    out.extend([base_op, _operand(bit), 0xFFFF, _operand(raw)])
                continue
            if mnemonic in COUNTER_BASE:
                base_op = COUNTER_BASE[mnemonic]
                bit, raw = _split_two(operand, mnemonic)
                const = _parse_int(raw, 32)
                if const is not None:
                    out.extend([base_op | 1, _operand(bit), const & 0xFFFF, const >> 16])
                else:
                    out.extend([base_op, _operand(bit), 0xFFFF, _operand(raw)])
                continue
            if mnemonic in ("UCNT.D", "DCNT.D", "UDCNT.D"):
                base_op = COUNTER_BASE[mnemonic[:-2]]
                bit, raw = _split_two(operand, mnemonic)
                const = _parse_int(raw, 32)
                if const is None:
                    raise MnemonicError(f"{mnemonic} requires an integer preset")
                out.extend([base_op | 1, _operand(bit), const & 0xFFFF, const >> 16])
                continue
            if mnemonic in RANGE_COIL:
                start, end = _split_two(operand, mnemonic)
                out.extend([OP[mnemonic], _operand(start), 0xFFFF, _operand(end)])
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
    return words[index : index + count]


def decode_words(words: list[int]) -> Rungs:
    """Decode mnemonic words back to one-instruction rungs."""
    rungs: Rungs = []
    index = 0
    while index < len(words):
        opcode = words[index]
        if (
            opcode == OP["LDFP"]
            and index + 12 <= len(words)
            and words[index + 1] == 0xFFFF
            and words[index + 2] in (0x00C2, 0x00C3)
            and words[index + 3] == 0x1111
            and words[index + 4] == words[index + 6] == words[index + 7] == words[index + 8] == words[index + 10] == 0xFFFF
        ):
            block = _take(words, index, 12)
            name = "BCPY" if block[2] == 0x00C2 else "BCPYP"
            text = " ".join(address_text(block[n]) for n in (5, 9, 11))
            rungs.append([(name, text)])
            index += 12
            continue
        if (
            opcode == OP["LDFP"]
            and index + 10 <= len(words)
            and words[index + 1] == 0xFFFF
            and words[index + 2] in (0x00C0, 0x00C1)
            and words[index + 3] == 0x0011
            and words[index + 4] == words[index + 6] == words[index + 7] == words[index + 8] == 0xFFFF
        ):
            block = _take(words, index, 10)
            name = "COPY" if block[2] == 0x00C0 else "COPYP"
            text = " ".join(address_text(block[n]) for n in (5, 9))
            rungs.append([(name, text)])
            index += 10
            continue
        if opcode in TIMER_BY_OPCODE and index + 4 <= len(words) and words[index + 2] == 0xFFFF:
            block = _take(words, index, 4)
            name, is_const = TIMER_BY_OPCODE[opcode]
            setpoint = str(block[3]) if is_const else address_text(block[3])
            rungs.append([(name, f"{address_text(block[1])} {setpoint}")])
            index += 4
            continue
        if opcode in COUNTER_BY_OPCODE and index + 4 <= len(words):
            name, is_const = COUNTER_BY_OPCODE[opcode]
            if not is_const and words[index + 2] == 0xFFFF:
                block = _take(words, index, 4)
                rungs.append([(name, f"{address_text(block[1])} {address_text(block[3])}")])
                index += 4
                continue
            if is_const:
                block = _take(words, index, 4)
                preset = block[2] | (block[3] << 16)
                rungs.append([(f"{name}.D", f"{address_text(block[1])} {preset}")])
                index += 4
                continue
        if opcode in NAMES and NAMES[opcode] in RANGE_COIL and index + 4 <= len(words) and words[index + 2] == 0xFFFF:
            block = _take(words, index, 4)
            rungs.append([(NAMES[opcode], f"{address_text(block[1])} {address_text(block[3])}")])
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
    for name in (
        "BOUT", "BOUT.Y", "BPLS", "BPLS.Y",
        "BSET", "BSET.Y", "BSETP", "BSETP.Y",
        "BRST", "BRST.Y", "BRSTP", "BRSTP.Y",
        "SR",
    ):
        rows.append({
            "mnemonic": name,
            "operand": "start end",
            "words": 4,
            "opcode": f"0x{OP[name]:04X}",
        })
    for name in (
        "NOP", "INV", "ANDB", "ORB", "MPS", "MRD", "MPP", "LDFP",
        "MLS", "MLR", "SRET", "IRET", "NEXT", "END", "ENDS", "ENDI",
    ):
        rows.append({
            "mnemonic": name,
            "operand": "",
            "words": 2,
            "opcode": f"0x{OP[name]:04X}",
        })
    rows.append({
        "mnemonic": "EOP",
        "operand": "bare (1 word), or empty (opcode + FFFF)",
        "words": "1 or 2",
        "opcode": "0x015D",
    })
    for name, base_op in TIMER_BASE.items():
        rows.append({
            "mnemonic": name,
            "operand": "T<n> <reg | 0-65535>",
            "words": 4,
            "opcode": f"0x{base_op:04X}/0x{base_op | 1:04X}",
        })
    for name, base_op in COUNTER_BASE.items():
        rows.append({
            "mnemonic": name,
            "operand": "CT<n> <reg | 0-4294967295>",
            "words": 4,
            "opcode": f"0x{base_op:04X}/0x{base_op | 1:04X}",
        })
        rows.append({
            "mnemonic": f"{name}.D",
            "operand": "CT<n> <0-4294967295>",
            "words": 4,
            "opcode": f"0x{base_op | 1:04X}",
        })
    rows.extend([
        {"mnemonic": "COPY", "operand": "dst src", "words": 10, "opcode": "0x00C0"},
        {"mnemonic": "COPYP", "operand": "dst src", "words": 10, "opcode": "0x00C1"},
        {"mnemonic": "BCPY", "operand": "dst src1 src2", "words": 12, "opcode": "0x00C2"},
        {"mnemonic": "BCPYP", "operand": "dst src1 src2", "words": 12, "opcode": "0x00C3"},
    ])
    return rows
