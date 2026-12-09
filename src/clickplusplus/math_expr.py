"""CLICK C2 Math expression compiler and decompiler (MATH / MATHP / LMATH / LMATHP).

Encodes human-readable infix formulas into the exact 32-bit RPN bytecode stream
produced by CLICK 3.92 ``Compile.dll`` (``CMath``, ``0x10005bf0``) and decodes
the bytecode back to readable infix text.

Each 32-bit RPN entry is stored in the C2 mnemonic word stream as two
little-endian ``uint16`` words: ``[hi16, lo16]`` (matching ``0x10028b77``).

Operand push entries:
- ``[0x1001, addr16]``                  register address (``DS``, ``DD``, ``DF``, ``DH``, ...)
- ``[0x1002, val16]``                   signed 16-bit integer constant
- ``[0x1003, 0xFFFF, lo16, hi16]``      signed 32-bit integer constant (raw LE32)
- ``[0x1004, val16]``                   unsigned 16-bit hex constant
- ``[0x1005, 0xFFFF, lo16, hi16]``      unsigned 32-bit hex constant (raw LE32)
- ``[0x1006, 0xFFFF, lo16, hi16]``      32-bit IEEE 754 float constant (raw LE32)

Operator entries (all ``[code16, 0xFFFF]`` except ``SUM``):
- Binary arithmetic: ``+`` (``0x101C`` / rev ``0x101B``), ``-`` (``0x101E`` / rev ``0x101D``),
  ``*`` (``0x1020`` / rev ``0x101F``), ``/`` (``0x1022`` / rev ``0x1021``),
  ``MOD`` (``0x1024`` / rev ``0x1023``), ``^`` / ``POW`` (``0x1026`` / rev ``0x1025``)
- Binary bitwise/logic: ``AND`` (``0x1031`` / rev ``0x1030``), ``OR`` (``0x1033`` / rev ``0x1032``),
  ``XOR`` (``0x1035`` / rev ``0x1034``), ``LSH`` (``0x1036``), ``RSH`` (``0x1037``),
  ``LRO`` (``0x1038``), ``RRO`` (``0x1039``)
- Unary functions: ``SQRT`` (``0x1010``), ``SIN`` (``0x1011``), ``COS`` (``0x1012``),
  ``TAN`` (``0x1013``), ``LN`` (``0x1014``), ``LOG`` (``0x1015``), ``ASIN`` (``0x1016``),
  ``ACOS`` (``0x1017``), ``ATAN`` (``0x1018``), ``RAD`` (``0x1019``), ``DEG`` (``0x101A``)
- Range sum: ``SUM(start:end)`` -> ``[0x1027, start_addr, 0xFFFF, end_addr]``
"""

from __future__ import annotations

import math
import re
import struct
from collections.abc import Callable

UNARY_FUNCS: dict[str, int] = {
    "SQRT": 0x1010,
    "SIN": 0x1011,
    "COS": 0x1012,
    "TAN": 0x1013,
    "LN": 0x1014,
    "LOG": 0x1015,
    "ASIN": 0x1016,
    "ACOS": 0x1017,
    "ATAN": 0x1018,
    "RAD": 0x1019,
    "DEG": 0x101A,
}

BINARY_OPS: dict[str, tuple[int, int]] = {
    # op_name: (c2_code_normal, precedence)
    "OR": (0x1033, 1),
    "XOR": (0x1035, 2),
    "AND": (0x1031, 3),
    "LSH": (0x1036, 4),
    "RSH": (0x1037, 4),
    "LRO": (0x1038, 4),
    "RRO": (0x1039, 4),
    "+": (0x101C, 5),
    "-": (0x101E, 5),
    "*": (0x1020, 6),
    "/": (0x1022, 6),
    "MOD": (0x1024, 6),
    "^": (0x1026, 7),
    "POW": (0x1026, 7),
}

BINARY_FUNC_ALIASES = {"LSH", "RSH", "LRO", "RRO", "POW", "MOD"}

MATH_KEYWORDS = set(UNARY_FUNCS) | set(BINARY_OPS) | {"SUM", "PI"}

# Decoder tables: code -> (symbol, reversed_operands, precedence)
_DECODE_UNARY: dict[int, str] = {code: name for name, code in UNARY_FUNCS.items()}
_DECODE_BINARY: dict[int, tuple[str, bool, int]] = {
    0x101B: ("+", True, 5),
    0x101C: ("+", False, 5),
    0x101D: ("-", True, 5),
    0x101E: ("-", False, 5),
    0x101F: ("*", True, 6),
    0x1020: ("*", False, 6),
    0x1021: ("/", True, 6),
    0x1022: ("/", False, 6),
    0x1023: ("MOD", True, 6),
    0x1024: ("MOD", False, 6),
    0x1025: ("^", True, 7),
    0x1026: ("^", False, 7),
    0x1030: ("AND", True, 3),
    0x1031: ("AND", False, 3),
    0x1032: ("OR", True, 1),
    0x1033: ("OR", False, 1),
    0x1034: ("XOR", True, 2),
    0x1035: ("XOR", False, 2),
    0x1036: ("LSH", False, 4),
    0x1037: ("RSH", False, 4),
    0x1038: ("LRO", False, 4),
    0x1039: ("RRO", False, 4),
}

_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<hex>0[xX][0-9A-Fa-f]+)
      | (?P<float>(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|\d+[eE][+-]?\d+)
      | (?P<int>\d+)
      | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
      | (?P<sym>[+\-*/^():,])
      | (?P<bad>\S)
    )
    """,
    re.VERBOSE,
)


class MathExprError(ValueError):
    pass


def _tokenize(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if m is None:
            break
        pos = m.end()
        kind = m.lastgroup
        if kind is None:
            continue
        text = m.group(kind)
        if kind == "bad":
            raise MathExprError(f"unexpected character {text!r} in math expression {expr!r}")
        if kind == "ident":
            tokens.append(("ident", text.upper()))
        else:
            tokens.append((kind, text))
    return tokens


def resolve_math_identifiers(expr: str, resolver: Callable[[str], str]) -> str:
    """Rewrite user/system nicknames inside a math expression while leaving operators intact."""
    out: list[str] = []
    pos = 0
    for m in _TOKEN_RE.finditer(expr):
        if m.start() > pos:
            out.append(expr[pos : m.start()])
        kind = m.lastgroup
        raw = m.group(0)
        if kind == "ident":
            word = m.group("ident")
            upper = word.upper()
            if upper in MATH_KEYWORDS:
                out.append(raw)
            else:
                lead = raw[: len(raw) - len(word)]
                out.append(lead + resolver(word))
        else:
            out.append(raw)
        pos = m.end()
    if pos < len(expr):
        out.append(expr[pos:])
    return "".join(out)


def _float32_words(value: float) -> list[int]:
    bits = struct.unpack("<I", struct.pack("<f", value))[0]
    return [0x1006, 0xFFFF, bits & 0xFFFF, (bits >> 16) & 0xFFFF]


def _int_words(value: int, *, hex_mode: bool = False) -> list[int]:
    if hex_mode:
        if 0 <= value <= 0xFFFF:
            return [0x1004, value]
        if 0 <= value <= 0xFFFFFFFF:
            return [0x1005, 0xFFFF, value & 0xFFFF, (value >> 16) & 0xFFFF]
        raise MathExprError(f"hex constant {value} out of 32-bit unsigned range")
    if -32768 <= value <= 32767:
        return [0x1002, value & 0xFFFF]
    if -2147483648 <= value <= 2147483647:
        u32 = value & 0xFFFFFFFF
        return [0x1003, 0xFFFF, u32 & 0xFFFF, (u32 >> 16) & 0xFFFF]
    raise MathExprError(f"integer constant {value} out of 32-bit signed range")


def _hex_literal_words(text: str) -> list[int]:
    val = int(text, 16)
    return _int_words(val, hex_mode=True)


class _Parser:
    def __init__(
        self,
        tokens: list[tuple[str, str]],
        address_encoder: Callable[[str], int],
        *,
        hex_mode: bool = False,
    ) -> None:
        self.tokens = tokens
        self.pos = 0
        self.address_encoder = address_encoder
        self.hex_mode = hex_mode
        self.words: list[int] = []

    def peek(self) -> tuple[str, str] | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def consume(self) -> tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def expect_sym(self, ch: str) -> None:
        tok = self.peek()
        if tok != ("sym", ch):
            got = tok[1] if tok else "end of expression"
            raise MathExprError(f"expected {ch!r}, got {got!r}")
        self.consume()

    def parse(self) -> list[int]:
        if not self.tokens:
            raise MathExprError("empty math expression")
        self._parse_expr(1)
        if self.pos != len(self.tokens):
            raise MathExprError(f"unexpected token {self.tokens[self.pos][1]!r} in math expression")
        return self.words

    def _parse_expr(self, min_prec: int) -> None:
        self._parse_unary()
        while True:
            tok = self.peek()
            if tok is None:
                break
            op_name = tok[1] if tok[0] in ("sym", "ident") else ""
            if op_name not in BINARY_OPS:
                break
            code, prec = BINARY_OPS[op_name]
            if prec < min_prec:
                break
            self.consume()
            next_min = prec if op_name in ("^", "POW") else prec + 1
            self._parse_expr(next_min)
            self.words.extend([code, 0xFFFF])

    def _parse_unary(self) -> None:
        tok = self.peek()
        if tok is None:
            raise MathExprError("unexpected end of math expression")
        if tok == ("sym", "+"):
            self.consume()
            self._parse_unary()
            return
        if tok == ("sym", "-"):
            self.consume()
            nxt = self.peek()
            if nxt is not None and nxt[0] == "int":
                self.consume()
                self.words.extend(_int_words(-int(nxt[1]), hex_mode=self.hex_mode))
                return
            if nxt is not None and nxt[0] == "float":
                self.consume()
                self.words.extend(_float32_words(-float(nxt[1])))
                return
            self._parse_unary()
            # Negate via * (-1) using int16(-1) = 0x1002 0xFFFF and * = 0x1020 0xFFFF.
            self.words.extend([0x1002, 0xFFFF, 0x1020, 0xFFFF])
            return
        self._parse_primary()

    def _parse_primary(self) -> None:
        tok = self.peek()
        if tok is None:
            raise MathExprError("unexpected end of math expression")
        kind, text = tok
        if kind == "sym" and text == "(":
            self.consume()
            self._parse_expr(1)
            self.expect_sym(")")
            return
        if kind == "hex":
            self.consume()
            self.words.extend(_hex_literal_words(text))
            return
        if kind == "float":
            self.consume()
            self.words.extend(_float32_words(float(text)))
            return
        if kind == "int":
            self.consume()
            self.words.extend(_int_words(int(text), hex_mode=self.hex_mode))
            return
        if kind == "ident":
            self.consume()
            if text == "PI":
                self.words.extend(_float32_words(math.pi))
                return
            if text == "SUM":
                self.expect_sym("(")
                start_tok = self.peek()
                if start_tok is None or start_tok[0] != "ident":
                    raise MathExprError("SUM(...) requires start:end register range")
                self.consume()
                self.expect_sym(":")
                end_tok = self.peek()
                if end_tok is None or end_tok[0] != "ident":
                    raise MathExprError("SUM(...) requires start:end register range")
                self.consume()
                self.expect_sym(")")
                start_addr = self.address_encoder(start_tok[1])
                end_addr = self.address_encoder(end_tok[1])
                self.words.extend([0x1027, start_addr, 0xFFFF, end_addr])
                return
            if text in UNARY_FUNCS:
                self.expect_sym("(")
                self._parse_expr(1)
                self.expect_sym(")")
                self.words.extend([UNARY_FUNCS[text], 0xFFFF])
                return
            if text in BINARY_FUNC_ALIASES and self.peek() == ("sym", "("):
                self.consume()
                self._parse_expr(1)
                self.expect_sym(",")
                self._parse_expr(1)
                self.expect_sym(")")
                code, _ = BINARY_OPS[text]
                self.words.extend([code, 0xFFFF])
                return
            # Register address (e.g. DS1, DD2, DF3, DH4, TD1, CTD1, SD1, XD0, YD0)
            addr = self.address_encoder(text)
            self.words.extend([0x1001, addr])
            return
        raise MathExprError(f"unexpected token {text!r} in math expression")


def encode_math_expr(
    expr: str,
    address_encoder: Callable[[str], int],
    *,
    hex_mode: bool = False,
) -> list[int]:
    """Compile an infix math expression into C2 RPN ``uint16`` words (2 words per entry)."""
    tokens = _tokenize(expr)
    return _Parser(tokens, address_encoder, hex_mode=hex_mode).parse()


def _format_float32(bits: int) -> str:
    val = struct.unpack(">f", bits.to_bytes(4, "big"))[0]
    if abs(val - math.pi) < 1e-6:
        return "PI"
    text = f"{val:.7g}"
    if "." not in text and "e" not in text and "E" not in text:
        text += ".0"
    return text


def decode_math_expr(
    words: list[int],
    address_decoder: Callable[[int], str],
) -> str:
    """Decode C2 RPN ``uint16`` words back to an infix expression string."""
    if len(words) % 2 != 0:
        raise MathExprError("math RPN word list must have even length")
    # Stack entries: (text, precedence) where 100 = atomic
    stack: list[tuple[str, int]] = []
    i = 0
    while i < len(words):
        hi = words[i]
        lo = words[i + 1]
        i += 2
        if hi == 0x1001:
            stack.append((address_decoder(lo), 100))
            continue
        if hi == 0x1002:
            signed16 = lo - 0x10000 if lo & 0x8000 else lo
            stack.append((str(signed16), 100))
            continue
        if hi == 0x1003 and lo == 0xFFFF:
            if i + 2 > len(words):
                raise MathExprError("truncated int32 constant in math RPN")
            u32 = words[i] | (words[i + 1] << 16)
            i += 2
            signed32 = u32 - 0x100000000 if u32 & 0x80000000 else u32
            stack.append((str(signed32), 100))
            continue
        if hi == 0x1004:
            stack.append((f"0x{lo:04X}", 100))
            continue
        if hi == 0x1005 and lo == 0xFFFF:
            if i + 2 > len(words):
                raise MathExprError("truncated uint32 hex constant in math RPN")
            u32 = words[i] | (words[i + 1] << 16)
            i += 2
            stack.append((f"0x{u32:08X}", 100))
            continue
        if hi == 0x1006 and lo == 0xFFFF:
            if i + 2 > len(words):
                raise MathExprError("truncated float32 constant in math RPN")
            bits = words[i] | (words[i + 1] << 16)
            i += 2
            stack.append((_format_float32(bits), 100))
            continue
        if hi == 0x1027:
            if i + 2 > len(words) or words[i] != 0xFFFF:
                raise MathExprError("malformed SUM range in math RPN")
            end_addr = words[i + 1]
            i += 2
            stack.append((f"SUM({address_decoder(lo)}:{address_decoder(end_addr)})", 100))
            continue
        if hi in _DECODE_UNARY and lo == 0xFFFF:
            if not stack:
                raise MathExprError(f"stack underflow on {_DECODE_UNARY[hi]}")
            arg, _ = stack.pop()
            stack.append((f"{_DECODE_UNARY[hi]}({arg})", 100))
            continue
        if hi in _DECODE_BINARY and lo == 0xFFFF:
            if len(stack) < 2:
                raise MathExprError(f"stack underflow on {_DECODE_BINARY[hi][0]}")
            sym, rev, prec = _DECODE_BINARY[hi]
            top_text, top_prec = stack.pop()
            below_text, below_prec = stack.pop()
            if rev:
                left_text, left_prec = top_text, top_prec
                right_text, right_prec = below_text, below_prec
            else:
                left_text, left_prec = below_text, below_prec
                right_text, right_prec = top_text, top_prec
            if left_prec < prec:
                left_text = f"({left_text})"
            if right_prec < prec or (right_prec == prec and sym in ("-", "/", "MOD", "^")):
                right_text = f"({right_text})"
            stack.append((f"{left_text} {sym} {right_text}", prec))
            continue
        raise MathExprError(f"unknown math RPN entry 0x{hi:04X} 0x{lo:04X}")
    if len(stack) != 1:
        raise MathExprError(f"math RPN left {len(stack)} values on stack instead of 1")
    return stack[0][0]
