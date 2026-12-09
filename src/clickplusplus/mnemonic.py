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

import re
import struct

from .math_expr import MathExprError, decode_math_expr, encode_math_expr

HEAD = 256

OP = {
    "LD": 0x0000,
    "LD.X": 0x0001,
    "LDI": 0x0002,
    "LDI.X": 0x0003,
    "LDP": 0x0004,
    "LDF": 0x0005,
    "LD.EQ": 0x0006,
    "LD.NE": 0x0007,
    "LD.GT": 0x0008,
    "LD.GE": 0x0009,
    "LD.LT": 0x000A,
    "LD.LE": 0x000B,
    "AND": 0x0010,
    "AND.X": 0x0011,
    "ANDI": 0x0012,
    "ANDI.X": 0x0013,
    "ANDP": 0x0014,
    "ANDF": 0x0015,
    "AND.EQ": 0x0016,
    "AND.NE": 0x0017,
    "AND.GT": 0x0018,
    "AND.GE": 0x0019,
    "AND.LT": 0x001A,
    "AND.LE": 0x001B,
    "OR": 0x0020,
    "OR.X": 0x0021,
    "ORI": 0x0022,
    "ORI.X": 0x0023,
    "ORP": 0x0024,
    "ORF": 0x0025,
    "OR.EQ": 0x0026,
    "OR.NE": 0x0027,
    "OR.GT": 0x0028,
    "OR.GE": 0x0029,
    "OR.LT": 0x002A,
    "OR.LE": 0x002B,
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
    "MATH": 0x0090,
    "MATHP": 0x0091,
    "LMATH": 0x0092,
    "LMATHP": 0x0093,
    "SR": 0x00B0,
    "COPY": 0x00C0,
    "COPYP": 0x00C1,
    "BCPY": 0x00C2,
    "BCPYP": 0x00C3,
    "FILL": 0x00C4,
    "FILLP": 0x00C5,
    "PACK": 0x00C6,
    "PACKP": 0x00C7,
    "UNPACK": 0x00C8,
    "UNPACKP": 0x00C9,
    "SER.EQ": 0x00D0,
    "SER.NE": 0x00D1,
    "SER.GT": 0x00D2,
    "SER.GE": 0x00D3,
    "SER.LT": 0x00D4,
    "SER.LE": 0x00D5,
    "SERP.EQ": 0x00D6,
    "SERP.NE": 0x00D7,
    "SERP.GT": 0x00D8,
    "SERP.GE": 0x00D9,
    "SERP.LT": 0x00DA,
    "SERP.LE": 0x00DB,
    "CALL": 0x00E0,
    "SLBL": 0x00E1,
    "ILBL": 0x00E2,
    "SRET": 0x00E3,
    "IRET": 0x00E4,
    "FOR": 0x00F0,
    "FORP": 0x00F1,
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

COMPARE = {
    "LD.EQ", "LD.NE", "LD.GT", "LD.GE", "LD.LT", "LD.LE",
    "AND.EQ", "AND.NE", "AND.GT", "AND.GE", "AND.LT", "AND.LE",
    "OR.EQ", "OR.NE", "OR.GT", "OR.GE", "OR.LT", "OR.LE",
}
COMPARE_BY_OPCODE = {OP[name]: name for name in COMPARE}

SEARCH_OPS = {
    "SER.EQ", "SER.NE", "SER.GT", "SER.GE", "SER.LT", "SER.LE",
    "SERP.EQ", "SERP.NE", "SERP.GT", "SERP.GE", "SERP.LT", "SERP.LE",
}
SEARCH_BY_OPCODE = {OP[name]: name for name in SEARCH_OPS}

MATH_OPS = {"MATH", "MATHP", "LMATH", "LMATHP"}
MATH_BY_OPCODE = {OP[name]: name for name in MATH_OPS}

LABEL_OPS = {"CALL", "SLBL", "ILBL"}
FOR_OPS = {"FOR", "FORP"}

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
    | {
        "UCNT.D", "DCNT.D", "UDCNT.D",
        "COPY", "COPYP", "BCPY", "BCPYP",
        "FILL", "FILLP", "PACK", "PACKP", "UNPACK", "UNPACKP",
        "CALL", "SLBL", "ILBL", "FOR", "FORP",
    }
    | COMPARE
    | SEARCH_OPS
    | MATH_OPS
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

_OPERAND_TOKEN_RE = re.compile(r'"[^"]*"|\S+')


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
    upper = text.upper()
    try:
        if upper.startswith("CTD"):
            return ctd_word(int(upper[3:]))
        if upper.startswith("TXT"):
            return txt_word(int(upper[3:]))
        if upper.startswith("CT"):
            return ct_word(int(upper[2:]))
        if upper.startswith("TD"):
            return td_word(int(upper[2:]))
        if upper.startswith("SD"):
            return sd_word(int(upper[2:]))
        if upper.startswith("SC"):
            return sc_word(int(upper[2:]))
        if upper.startswith("DS"):
            return ds_word(int(upper[2:]))
        if upper.startswith("DD"):
            return dd_word(int(upper[2:]))
        if upper.startswith("DH"):
            return dh_word(int(upper[2:]))
        if upper.startswith("DF"):
            return df_word(int(upper[2:]))
        if upper.startswith("XD"):
            slot, is_upper = _parse_xd_yd(upper, "XD")
            return xd_word(slot, is_upper)
        if upper.startswith("YD"):
            slot, is_upper = _parse_xd_yd(upper, "YD")
            return yd_word(slot, is_upper)
        kind, number = upper[0], int(upper[1:])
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


def _try_operand(text: str) -> int | None:
    try:
        return _operand(text)
    except MnemonicError:
        return None


def _split_tokens(text: str) -> list[str]:
    return _OPERAND_TOKEN_RE.findall(text)


def _split_two(text: str, label: str) -> tuple[str, str]:
    parts = _split_tokens(text)
    if len(parts) != 2:
        raise MnemonicError(f"bad {label} operand {text!r}")
    return parts[0], parts[1]


def _split_three(text: str, label: str) -> tuple[str, str, str]:
    parts = _split_tokens(text)
    if len(parts) != 3:
        raise MnemonicError(f"bad {label} operand {text!r}")
    return parts[0], parts[1], parts[2]


def _parse_int(raw: str, bits: int) -> int | None:
    if not raw.isdigit():
        return None
    value = int(raw)
    if not 0 <= value <= (1 << bits) - 1:
        raise MnemonicError(f"preset {raw!r} does not fit in {bits} bits")
    return value


def _encode_typed_operand(raw: str, *, peer_addr: str = "") -> tuple[int, list[int]]:
    """Encode an operand for Compare / COPY / FILL matching Compile.dll 0x10031a80.

    Returns ``(type_id, words)`` where ``type_id`` is:
    - 1: register address -> ``[0xFFFF, addr16]``
    - 2: signed int16     -> ``[0xFFFF, u16]``
    - 3: signed int32     -> ``[lo16, hi16]`` (32-bit LE)
    - 4: unsigned hex16   -> ``[0xFFFF, u16]``
    - 5: unsigned uint32  -> ``[lo16, hi16]`` (32-bit LE)
    - 6: IEEE float32     -> ``[lo16, hi16]`` (32-bit LE)
    - 7: ASCII string     -> ``[len16, raw ASCII words zero-padded to 4B]``
    """
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1].encode("ascii")
        if len(inner) > 128:
            raise MnemonicError(f"string literal too long ({len(inner)} > 128)")
        total = max(4, ((len(inner) + 2 + 3) // 4) * 4)
        padded = inner.ljust(total - 2, b"\x00")
        words = [len(inner)]
        for i in range(0, len(padded), 2):
            words.append(padded[i] | (padded[i + 1] << 8))
        return 7, words

    reg = _try_operand(raw)
    if reg is not None:
        return 1, [0xFFFF, reg]

    upper = raw.upper()
    # Explicit CLICK constant prefixes: H (int16), W (int32), UH (hex16), UW (uint32), F (float32)
    if upper.startswith("0X"):
        val = int(upper, 16)
        if 0 <= val <= 0xFFFF:
            return 4, [0xFFFF, val]
        if 0 <= val <= 0xFFFFFFFF:
            return 5, [val & 0xFFFF, (val >> 16) & 0xFFFF]
        raise MnemonicError(f"hex constant {raw!r} exceeds 32 bits")
    if upper.startswith("UH") and len(upper) > 2:
        val = int(upper[2:], 16)
        if not 0 <= val <= 0xFFFF:
            raise MnemonicError(f"UH constant {raw!r} outside 0..0xFFFF")
        return 4, [0xFFFF, val]
    if upper.startswith("UW") and len(upper) > 2:
        val = int(upper[2:], 16)
        if not 0 <= val <= 0xFFFFFFFF:
            raise MnemonicError(f"UW constant {raw!r} outside 0..0xFFFFFFFF")
        return 5, [val & 0xFFFF, (val >> 16) & 0xFFFF]
    if upper.startswith("W") and len(upper) > 1:
        val = int(upper[1:], 10)
        if not -2147483648 <= val <= 2147483647:
            raise MnemonicError(f"W constant {raw!r} outside int32")
        u32 = val & 0xFFFFFFFF
        return 3, [u32 & 0xFFFF, (u32 >> 16) & 0xFFFF]
    if upper.startswith("H") and len(upper) > 1:
        val = int(upper[1:], 10)
        if not -32768 <= val <= 32767:
            raise MnemonicError(f"H constant {raw!r} outside int16")
        return 2, [0xFFFF, val & 0xFFFF]
    if upper.startswith("F") and len(upper) > 1:
        fval = float(upper[1:])
        bits = struct.unpack("<I", struct.pack("<f", fval))[0]
        return 6, [bits & 0xFFFF, (bits >> 16) & 0xFFFF]

    peer_u = peer_addr.upper()
    # Float literal (contains '.' or 'E' or peer register is DF)
    if "." in raw or "E" in upper:
        try:
            fval = float(raw)
        except ValueError as exc:
            raise MnemonicError(f"bad operand {raw!r}") from exc
        bits = struct.unpack("<I", struct.pack("<f", fval))[0]
        return 6, [bits & 0xFFFF, (bits >> 16) & 0xFFFF]

    # Signed decimal integer
    try:
        ival = int(raw, 10)
    except ValueError as exc:
        raise MnemonicError(f"bad operand {raw!r}") from exc

    if peer_u.startswith("DF"):
        bits = struct.unpack("<I", struct.pack("<f", float(ival)))[0]
        return 6, [bits & 0xFFFF, (bits >> 16) & 0xFFFF]
    if peer_u.startswith(("DD", "CTD")) or not (-32768 <= ival <= 32767):
        if not -2147483648 <= ival <= 2147483647:
            raise MnemonicError(f"constant {raw!r} outside 32-bit signed range")
        u32 = ival & 0xFFFFFFFF
        return 3, [u32 & 0xFFFF, (u32 >> 16) & 0xFFFF]
    return 2, [0xFFFF, ival & 0xFFFF]


def _decode_typed_operand(
    type_id: int,
    words: list[int],
    index: int,
    *,
    peer_addr: str = "",
) -> tuple[str, int]:
    """Decode an operand packed by Compile.dll 0x10031a80. Returns ``(text, words_consumed)``."""
    if type_id == 1:
        pair = _take(words, index, 2)
        if pair[0] != 0xFFFF:
            raise MnemonicError(f"expected 0xFFFF prefix on register operand at word {index}")
        return address_text(pair[1]), 2
    if type_id == 2:
        pair = _take(words, index, 2)
        if pair[0] != 0xFFFF:
            raise MnemonicError(f"expected 0xFFFF prefix on int16 constant at word {index}")
        val = pair[1] - 0x10000 if pair[1] & 0x8000 else pair[1]
        if peer_addr.upper().startswith(("DD", "CTD", "DF")):
            return f"H{val}", 2
        return str(val), 2
    if type_id == 3:
        pair = _take(words, index, 2)
        u32 = pair[0] | (pair[1] << 16)
        val = u32 - 0x100000000 if u32 & 0x80000000 else u32
        if -32768 <= val <= 32767 and not peer_addr.upper().startswith(("DD", "CTD")):
            return f"W{val}", 2
        return str(val), 2
    if type_id == 4:
        pair = _take(words, index, 2)
        if pair[0] != 0xFFFF:
            raise MnemonicError(f"expected 0xFFFF prefix on hex16 constant at word {index}")
        return f"0x{pair[1]:04X}", 2
    if type_id == 5:
        pair = _take(words, index, 2)
        u32 = pair[0] | (pair[1] << 16)
        if u32 <= 0xFFFF:
            return f"UW{u32:08X}", 2
        return f"0x{u32:08X}", 2
    if type_id == 6:
        pair = _take(words, index, 2)
        bits = pair[0] | (pair[1] << 16)
        fval = struct.unpack("<f", bits.to_bytes(4, "little"))[0]
        text = f"{fval:.7g}"
        if "." not in text and "e" not in text and "E" not in text:
            text += ".0"
        return text, 2
    if type_id == 7:
        length = _take(words, index, 1)[0]
        total_bytes = max(4, ((length + 2 + 3) // 4) * 4)
        word_count = total_bytes // 2
        chunk = _take(words, index + 1, word_count - 1)
        raw_bytes = b"".join(w.to_bytes(2, "little") for w in chunk)[:length]
        return f'"{raw_bytes.decode("ascii", errors="replace")}"', word_count
    raise MnemonicError(f"unsupported operand type {type_id} at word {index}")


def _copy_block(opcode: int, flag: int, addresses: list[int]) -> list[int]:
    """Standalone COPY and BCPY are stored as an LDFP word followed by the box words."""
    words = [
        OP["LDFP"], 0xFFFF, opcode, flag, 0xFFFF,
        addresses[0], 0xFFFF, 0xFFFF, 0xFFFF, addresses[1],
    ]
    if len(addresses) == 3:
        words.extend([0xFFFF, addresses[2]])
    return words


def _parse_math_operand(text: str, mnemonic: str) -> tuple[str, str]:
    if "=" in text:
        left, right = text.split("=", 1)
        dst = left.strip()
        expr = right.strip()
    else:
        parts = text.split(None, 1)
        if len(parts) != 2:
            raise MnemonicError(f"{mnemonic} operand must be 'dst = expr' or 'dst expr'")
        dst, expr = parts[0].strip(), parts[1].strip()
    if not dst or not expr:
        raise MnemonicError(f"bad {mnemonic} operand {text!r}")
    return dst, expr


def encode_words(rungs: Rungs) -> list[int]:
    """Encode rungs of ``(mnemonic, operand)`` pairs.

    Supports all bit contacts/coils, compare contacts (``LD.EQ``..``OR.LE``),
    block coils, timers, counters, data moves (``COPY``/``BCPY``/``FILL``/
    ``PACK``/``UNPACK`` + one-shot ``P`` variants), math (``MATH``/``MATHP``/
    ``LMATH``/``LMATHP``), subroutines (``CALL``/``SLBL``/``ILBL``/``SRET``/``IRET``),
    and loops (``FOR``/``FORP``/``NEXT`` with automatic step-count backpatching).

    Standalone ``COPY``/``COPYP``/``BCPY``/``BCPYP`` rungs automatically prepend
    ``LDFP 0xFFFF`` for compatibility with existing unconditional rungs; when
    placed after contacts on a rung, they encode conditionally without ``LDFP``.
    ``EOP`` with operand ``bare`` is the single word this CPU's file ended with.
    """
    out: list[int] = []
    for_stack: list[tuple[int, int]] = []  # (for_word_index, patch_word_index)
    slbl_byte_offsets: dict[int, int] = {}
    call_patches: list[tuple[int, int]] = []  # (operand_word_index, label_num)
    for rung in rungs:
        if not rung:
            continue
        first_mn = rung[0][0]
        if len(rung) == 1 and first_mn in ("BCPY", "BCPYP"):
            first, second, third = _split_three(rung[0][1], first_mn)
            op = OP[first_mn]
            out.extend(_copy_block(op, 0x1111, [
                _operand(first), _operand(second), _operand(third),
            ]))
            continue
        if len(rung) == 1 and first_mn in ("COPY", "COPYP"):
            dst_tok, src_tok = _split_two(rung[0][1], first_mn)
            dst_addr = _operand(dst_tok)
            src_type, src_words = _encode_typed_operand(src_tok, peer_addr=dst_tok)
            flag = (src_type << 4) | 0x01
            out.extend([
                OP["LDFP"], 0xFFFF, OP[first_mn], flag,
                0xFFFF, dst_addr, 0xFFFF, 0xFFFF, *src_words,
            ])
            continue
        for mnemonic, operand in rung:
            if mnemonic in COMPARE:
                op1_tok, op2_tok = _split_two(operand, mnemonic)
                op1_type, op1_words = _encode_typed_operand(op1_tok)
                op2_type, op2_words = _encode_typed_operand(op2_tok, peer_addr=op1_tok)
                flag = (op2_type << 4) | op1_type
                out.extend([OP[mnemonic], flag, *op1_words, *op2_words])
                continue
            if mnemonic in ("COPY", "COPYP"):
                dst_tok, src_tok = _split_two(operand, mnemonic)
                dst_addr = _operand(dst_tok)
                src_type, src_words = _encode_typed_operand(src_tok, peer_addr=dst_tok)
                flag = (src_type << 4) | 0x01
                out.extend([OP[mnemonic], flag, 0xFFFF, dst_addr, 0xFFFF, 0xFFFF, *src_words])
                continue
            if mnemonic in ("BCPY", "BCPYP", "PACK", "PACKP"):
                first, second, third = _split_three(operand, mnemonic)
                out.extend([
                    OP[mnemonic], 0x1111,
                    0xFFFF, _operand(first),
                    0xFFFF, 0xFFFF,
                    0xFFFF, _operand(second),
                    0xFFFF, _operand(third),
                ])
                continue
            if mnemonic in ("FILL", "FILLP", "UNPACK", "UNPACKP"):
                dst_start, dst_end, src_tok = _split_three(operand, mnemonic)
                start_addr = _operand(dst_start)
                end_addr = _operand(dst_end)
                if mnemonic in ("UNPACK", "UNPACKP"):
                    src_type, src_words = 1, [0xFFFF, _operand(src_tok)]
                else:
                    src_type, src_words = _encode_typed_operand(src_tok, peer_addr=dst_start)
                flag = (src_type << 8) | 0x0011
                out.extend([
                    OP[mnemonic], flag,
                    0xFFFF, start_addr,
                    0xFFFF, end_addr,
                    *src_words,
                ])
                continue
            if mnemonic in SEARCH_OPS:
                # Operand: 'result_reg [flag_bit] range_start range_end target [CONT]'
                parts = _split_tokens(operand)
                continuous = False
                if parts and parts[-1].upper() == "CONT":
                    continuous = True
                    parts = parts[:-1]
                if len(parts) == 4:
                    res_tok, start_tok, end_tok, val_tok = parts
                    flag_bit_word = 0xFFFF
                    has_flag_bit = False
                elif len(parts) == 5:
                    res_tok, flag_tok, start_tok, end_tok, val_tok = parts
                    flag_bit_word = _operand(flag_tok)
                    has_flag_bit = True
                else:
                    raise MnemonicError(
                        f"{mnemonic} expects 'result_reg [flag_bit] range_start range_end value [CONT]'"
                    )
                res_addr = _operand(res_tok)
                start_addr = _operand(start_tok)
                end_addr = _operand(end_tok)
                val_type, val_words = _encode_typed_operand(val_tok, peer_addr=start_tok)
                flag = (val_type << 12) | (0x0111 if has_flag_bit else 0x0101)
                cont_word = 0xFFFE if continuous else 0xFFFF
                out.extend([
                    OP[mnemonic], flag,
                    0xFFFF, res_addr,
                    cont_word, flag_bit_word,
                    0xFFFF, start_addr,
                    0xFFFF, end_addr,
                    *val_words,
                ])
                continue
            if mnemonic in MATH_OPS:
                dst_tok, expr_text = _parse_math_operand(operand, mnemonic)
                dst_addr = _operand(dst_tok)
                hex_mode = mnemonic in ("LMATH", "LMATHP")
                try:
                    rpn_words = encode_math_expr(expr_text, _operand, hex_mode=hex_mode)
                except MathExprError as exc:
                    raise MnemonicError(str(exc)) from exc
                entry_count = len(rpn_words) // 2
                out.extend([OP[mnemonic], entry_count, 0xFFFF, dst_addr, *rpn_words])
                continue
            if mnemonic in LABEL_OPS:
                limit = 8 if mnemonic == "ILBL" else 64
                if not operand.isdigit():
                    raise MnemonicError(f"{mnemonic} requires a label number 1..{limit}")
                num = int(operand)
                if not 1 <= num <= limit:
                    raise MnemonicError(f"{mnemonic} {num} is outside 1..{limit}")
                if mnemonic == "SLBL":
                    if num in slbl_byte_offsets:
                        raise MnemonicError(f"duplicate SLBL {num}")
                    slbl_byte_offsets[num] = len(out) * 2
                    out.extend([OP["SLBL"], num])
                elif mnemonic == "CALL":
                    out.extend([OP["CALL"], 0])
                    call_patches.append((len(out) - 1, num))
                else:
                    out.extend([OP[mnemonic], num])
                continue
            if mnemonic in FOR_OPS:
                for_idx = len(out)
                reg = _try_operand(operand)
                if reg is not None:
                    out.extend([OP[mnemonic], 0x0001, 0xFFFF, reg, 0xFFFF, 0])
                else:
                    try:
                        count = int(operand, 10)
                    except ValueError as exc:
                        raise MnemonicError(f"bad {mnemonic} count {operand!r}") from exc
                    if not 1 <= count <= 2147483647:
                        raise MnemonicError(f"{mnemonic} count {count} is outside 1..2147483647")
                    out.extend([
                        OP[mnemonic], 0x0003,
                        count & 0xFFFF, (count >> 16) & 0xFFFF,
                        0xFFFF, 0,
                    ])
                for_stack.append((for_idx, len(out) - 1))
                continue
            if mnemonic == "NEXT":
                if operand != "":
                    raise MnemonicError("NEXT takes no operand")
                if for_stack:
                    for_idx, patch_idx = for_stack.pop()
                    for_step = for_idx // 2
                    next_step = len(out) // 2
                    body_steps = next_step - for_step - 3
                    if body_steps < 0 or body_steps > 0xFFFF:
                        raise MnemonicError(f"FOR/NEXT loop span {body_steps} out of range")
                    out[patch_idx] = body_steps
                out.extend([OP["NEXT"], 0xFFFF])
                continue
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
    if for_stack:
        raise MnemonicError("FOR instruction has no matching NEXT")
    for patch_idx, label_num in call_patches:
        if label_num not in slbl_byte_offsets:
            raise MnemonicError(f"CALL {label_num} has no matching SLBL {label_num}")
        byte_off = slbl_byte_offsets[label_num]
        if byte_off > 0xFFFF:
            raise MnemonicError(f"SLBL {label_num} byte offset {byte_off} exceeds uint16")
        out[patch_idx] = byte_off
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


def _decode_copy_at(words: list[int], index: int) -> tuple[str, str, int]:
    opcode = words[index]
    name = "COPY" if opcode == 0x00C0 else "COPYP"
    flag = _take(words, index + 1, 1)[0]
    dst_type = flag & 0x0F
    src_type = (flag >> 4) & 0x0F
    if dst_type != 1:
        raise MnemonicError(f"{name} at word {index} has unsupported destination type {dst_type}")
    hdr = _take(words, index, 6)
    if hdr[2] != 0xFFFF or hdr[4] != 0xFFFF or hdr[5] != 0xFFFF:
        raise MnemonicError(f"malformed {name} header at word {index}")
    dst_text = address_text(hdr[3])
    src_text, consumed = _decode_typed_operand(src_type, words, index + 6, peer_addr=dst_text)
    return name, f"{dst_text} {src_text}", 6 + consumed


def decode_words(words: list[int]) -> Rungs:
    """Decode mnemonic words back to one-instruction rungs."""
    rungs: Rungs = []
    slbl_by_offset: dict[int, int] = {}
    call_locations: list[tuple[int, int, int]] = []  # (rung_idx, inst_idx, byte_offset)
    index = 0
    while index < len(words):
        opcode = words[index]
        # Standalone LDFP + BCPY / BCPYP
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
        # Standalone LDFP + COPY / COPYP (register or constant/string source)
        if (
            opcode == OP["LDFP"]
            and index + 8 <= len(words)
            and words[index + 1] == 0xFFFF
            and words[index + 2] in (0x00C0, 0x00C1)
            and (words[index + 3] & 0x0F) == 1
            and words[index + 4] == words[index + 6] == words[index + 7] == 0xFFFF
        ):
            name, text, consumed = _decode_copy_at(words, index + 2)
            rungs.append([(name, text)])
            index += 2 + consumed
            continue
        # Conditional COPY / COPYP (attach to previous rung so re-encode stays conditional without LDFP)
        if opcode in (0x00C0, 0x00C1):
            name, text, consumed = _decode_copy_at(words, index)
            if rungs:
                rungs[-1].append((name, text))
            else:
                rungs.append([(name, text)])
            index += consumed
            continue
        # Conditional BCPY / BCPYP and PACK / PACKP
        if opcode in (0x00C2, 0x00C3, 0x00C6, 0x00C7) and index + 10 <= len(words):
            block = _take(words, index, 10)
            if (
                block[1] == 0x1111
                and block[2] == block[4] == block[5] == block[6] == block[8] == 0xFFFF
            ):
                text = " ".join(address_text(block[n]) for n in (3, 7, 9))
                if opcode in (0x00C2, 0x00C3) and rungs:
                    rungs[-1].append((NAMES[opcode], text))
                else:
                    rungs.append([(NAMES[opcode], text)])
                index += 10
                continue
        # FILL / FILLP / UNPACK / UNPACKP
        if opcode in (0x00C4, 0x00C5, 0x00C8, 0x00C9) and index + 8 <= len(words):
            flag = words[index + 1]
            if (flag & 0xFF) == 0x11 and words[index + 2] == 0xFFFF and words[index + 4] == 0xFFFF:
                src_type = (flag >> 8) & 0x0F
                dst_start = address_text(words[index + 3])
                dst_end = address_text(words[index + 5])
                src_text, consumed = _decode_typed_operand(
                    src_type, words, index + 6, peer_addr=dst_start,
                )
                rungs.append([(NAMES[opcode], f"{dst_start} {dst_end} {src_text}")])
                index += 6 + consumed
                continue
        # Compare contacts (LD.EQ..OR.LE)
        if opcode in COMPARE_BY_OPCODE and index + 4 <= len(words):
            flag = words[index + 1]
            type1 = flag & 0x0F
            type2 = (flag >> 4) & 0x0F
            op1_text, c1 = _decode_typed_operand(type1, words, index + 2)
            op2_text, c2 = _decode_typed_operand(type2, words, index + 2 + c1, peer_addr=op1_text)
            rungs.append([(COMPARE_BY_OPCODE[opcode], f"{op1_text} {op2_text}")])
            index += 2 + c1 + c2
            continue
        # Search boxes (SER.EQ..SERP.LE)
        if opcode in SEARCH_BY_OPCODE and index + 12 <= len(words):
            hdr = _take(words, index, 10)
            flag = hdr[1]
            if (
                (flag & 0x0F0F) == 0x0101
                and hdr[2] == 0xFFFF
                and hdr[4] in (0xFFFE, 0xFFFF)
                and hdr[6] == 0xFFFF
                and hdr[8] == 0xFFFF
            ):
                val_type = (flag >> 12) & 0x0F
                res_text = address_text(hdr[3])
                start_text = address_text(hdr[7])
                end_text = address_text(hdr[9])
                val_text, consumed = _decode_typed_operand(
                    val_type, words, index + 10, peer_addr=start_text,
                )
                tokens = [res_text]
                if hdr[5] != 0xFFFF:
                    tokens.append(address_text(hdr[5]))
                tokens.extend([start_text, end_text, val_text])
                if hdr[4] == 0xFFFE:
                    tokens.append("CONT")
                rungs.append([(SEARCH_BY_OPCODE[opcode], " ".join(tokens))])
                index += 10 + consumed
                continue
        # Math (MATH / MATHP / LMATH / LMATHP)
        if opcode in MATH_BY_OPCODE and index + 4 <= len(words) and words[index + 2] == 0xFFFF:
            entry_count = words[index + 1]
            dst_text = address_text(words[index + 3])
            rpn_words = _take(words, index + 4, entry_count * 2)
            try:
                expr_text = decode_math_expr(rpn_words, address_text)
            except MathExprError as exc:
                raise MnemonicError(str(exc)) from exc
            rungs.append([(MATH_BY_OPCODE[opcode], f"{dst_text} = {expr_text}")])
            index += 4 + entry_count * 2
            continue
        # Subroutines & interrupt labels (CALL / SLBL / ILBL)
        if opcode in (0x00E0, 0x00E1, 0x00E2) and index + 2 <= len(words):
            val = words[index + 1]
            if opcode == 0x00E1:
                slbl_by_offset[index * 2] = val
                rungs.append([("SLBL", str(val))])
            elif opcode == 0x00E0:
                call_locations.append((len(rungs), 0, val))
                rungs.append([("CALL", str(val))])
            else:
                rungs.append([(NAMES[opcode], str(val))])
            index += 2
            continue
        # Loops (FOR / FORP)
        if opcode in (0x00F0, 0x00F1) and index + 6 <= len(words) and words[index + 4] == 0xFFFF:
            block = _take(words, index, 6)
            if block[1] == 0x0001 and block[2] == 0xFFFF:
                rungs.append([(NAMES[opcode], address_text(block[3]))])
                index += 6
                continue
            if block[1] == 0x0003:
                count = block[2] | (block[3] << 16)
                rungs.append([(NAMES[opcode], str(count))])
                index += 6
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
    for r_idx, i_idx, byte_off in call_locations:
        if byte_off in slbl_by_offset:
            rungs[r_idx][i_idx] = ("CALL", str(slbl_by_offset[byte_off]))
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
        "LD.EQ", "LD.NE", "LD.GT", "LD.GE", "LD.LT", "LD.LE",
        "AND.EQ", "AND.NE", "AND.GT", "AND.GE", "AND.LT", "AND.LE",
        "OR.EQ", "OR.NE", "OR.GT", "OR.GE", "OR.LT", "OR.LE",
    ):
        rows.append({
            "mnemonic": name,
            "operand": "op1 op2 (reg | int | hex | float | \"str\")",
            "words": 6,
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
    for name, limit in (("CALL", 64), ("SLBL", 64), ("ILBL", 8)):
        rows.append({
            "mnemonic": name,
            "operand": f"1-{limit}",
            "words": 2,
            "opcode": f"0x{OP[name]:04X}",
        })
    for name in ("FOR", "FORP"):
        rows.append({
            "mnemonic": name,
            "operand": "reg | count (matched with NEXT)",
            "words": 6,
            "opcode": f"0x{OP[name]:04X}",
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
        {"mnemonic": "MATH", "operand": "dst = decimal formula", "words": "4 + 2*N", "opcode": "0x0090"},
        {"mnemonic": "MATHP", "operand": "dst = decimal formula (one-shot)", "words": "4 + 2*N", "opcode": "0x0091"},
        {"mnemonic": "LMATH", "operand": "dst = hex/logic formula", "words": "4 + 2*N", "opcode": "0x0092"},
        {"mnemonic": "LMATHP", "operand": "dst = hex/logic formula (one-shot)", "words": "4 + 2*N", "opcode": "0x0093"},
        {"mnemonic": "COPY", "operand": "dst src (reg | const | \"str\")", "words": "8 (10 standalone)", "opcode": "0x00C0"},
        {"mnemonic": "COPYP", "operand": "dst src (reg | const | \"str\")", "words": "8 (10 standalone)", "opcode": "0x00C1"},
        {"mnemonic": "BCPY", "operand": "dst src1 src2", "words": "10 (12 standalone)", "opcode": "0x00C2"},
        {"mnemonic": "BCPYP", "operand": "dst src1 src2", "words": "10 (12 standalone)", "opcode": "0x00C3"},
        {"mnemonic": "FILL", "operand": "dst_start dst_end src (reg | const | \"str\")", "words": 8, "opcode": "0x00C4"},
        {"mnemonic": "FILLP", "operand": "dst_start dst_end src (reg | const | \"str\")", "words": 8, "opcode": "0x00C5"},
        {"mnemonic": "PACK", "operand": "dst_word bit_start bit_end", "words": 10, "opcode": "0x00C6"},
        {"mnemonic": "PACKP", "operand": "dst_word bit_start bit_end", "words": 10, "opcode": "0x00C7"},
        {"mnemonic": "UNPACK", "operand": "bit_start bit_end src_word", "words": 8, "opcode": "0x00C8"},
        {"mnemonic": "UNPACKP", "operand": "bit_start bit_end src_word", "words": 8, "opcode": "0x00C9"},
    ])
    for name in (
        "SER.EQ", "SER.NE", "SER.GT", "SER.GE", "SER.LT", "SER.LE",
        "SERP.EQ", "SERP.NE", "SERP.GT", "SERP.GE", "SERP.LT", "SERP.LE",
    ):
        rows.append({
            "mnemonic": name,
            "operand": "result_reg [flag_bit] start end value [CONT]",
            "words": 12,
            "opcode": f"0x{OP[name]:04X}",
        })
    return rows
