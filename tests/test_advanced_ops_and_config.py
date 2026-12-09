"""Tests for Compare contacts, Math/LMath, CALL/SLBL/FOR/NEXT, FILL/PACK/UNPACK,
conditional/constant COPY, full Type-2 config synthesis, project config authoring, and mode switching.
"""

from __future__ import annotations

import math
import struct
import tempfile
import unittest
from pathlib import Path

from clickplusplus.cli import REFUSED, main
from clickplusplus.client import MODE_RUN, MODE_STOP, Client, ProtocolError
from clickplusplus.config import (
    CPU_TYPE_NAMES,
    IO_MODULE_NAMES,
    OPTION_MODULE_NAMES,
    build_config,
    parse_config,
    patch_cpu,
    patch_ethernet,
    patch_io_slots,
    patch_option_slots,
    patch_serial_port,
    validate_config,
)
from clickplusplus.image import decode_image, type1_image
from clickplusplus.ladder import format_ladder, parse_ladder
from clickplusplus.math_expr import decode_math_expr, encode_math_expr
from clickplusplus.mnemonic import (
    MnemonicError,
    address_text,
    decode_words,
    encode_words,
    instruction_catalog,
)
from clickplusplus.project import (
    clear_io_slot,
    init_project,
    project_config,
    project_image,
    resolved_rungs,
    set_address,
    set_ethernet,
    set_io_slot,
    set_slot,
)


class CompareTests(unittest.TestCase):
    def test_compare_all_18_opcodes_and_types_round_trip(self) -> None:
        text = """
LD.EQ DS1 100
AND.NE DS2 -50
OR.GT DD1 100000
OUT C1

LD.GE DF1 3.5
AND.LT DH1 0x00FF
OR.LE DS1 DS2
OUT C2

LD.EQ TXT1 "HELLO"
AND.NE TXT2 "AB"
OUT C3

AND.EQ DS1 DS2
AND.GT DS1 10
AND.GE DS1 10
AND.LE DS1 10
OR.EQ DS1 10
OR.NE DS1 10
OR.GE DS1 10
OR.LT DS1 10
LD.NE DS1 0
LD.GT DS1 0
LD.LT DS1 0
LD.LE DS1 0
OUT C4

END
EOP bare
"""
        rungs = parse_ladder(text)
        words = encode_words(rungs)
        # Verify exact Compile.dll layout of LD.EQ DS1 100: [0x0006, 0x0021, 0xFFFF, 0x0000, 0xFFFF, 100]
        self.assertEqual(words[:6], [0x0006, 0x0021, 0xFFFF, 0x0000, 0xFFFF, 100])
        # Verify AND.NE DS2 -50: [0x0017, 0x0021, 0xFFFF, 0x0001, 0xFFFF, 0xFFCE]
        self.assertEqual(words[6:12], [0x0017, 0x0021, 0xFFFF, 0x0001, 0xFFFF, (-50) & 0xFFFF])
        # Verify OR.GT DD1 100000 (int32 LE): [0x0028, 0x0031, 0xFFFF, 4500, 100000 & 0xFFFF, 100000 >> 16]
        self.assertEqual(words[12:18], [0x0028, 0x0031, 0xFFFF, 4500, 100000 & 0xFFFF, 100000 >> 16])

        # Verify full type-1 image round-trip (CRC-32 + decode + re-encode)
        image = type1_image(rungs)
        decoded = decode_image(image)
        self.assertEqual(encode_words(decoded), words)
        # Verify formatted text re-parses identically
        reparsed = parse_ladder(format_ladder(decoded))
        self.assertEqual(encode_words(reparsed), words)

    def test_compare_float32_endianness(self) -> None:
        words = encode_words([[("LD.GE", "DF1 3.5")]])
        bits = struct.unpack("<I", struct.pack("<f", 3.5))[0]
        self.assertEqual(words, [0x0009, 0x0061, 0xFFFF, 7000, bits & 0xFFFF, bits >> 16])
        self.assertEqual(decode_words(words), [[("LD.GE", "DF1 3.5")]])

    def test_compare_string_padding_and_case_preservation(self) -> None:
        rungs = parse_ladder('LD.EQ TXT1 "Hi#1"\nOUT C1\nEND\nEOP bare\n')
        self.assertEqual(rungs[0][0], ("LD.EQ", 'TXT1 "Hi#1"'))
        words = encode_words(rungs)
        # "Hi#1" len=4 -> 2 + 4 = 6 -> padded to 8 bytes = 4 words: [4, 'H'|'i'<<8, '#'|'1'<<8, 0]
        self.assertEqual(
            words[:8],
            [0x0006, 0x0071, 0xFFFF, 0x7000, 4, ord("H") | (ord("i") << 8), ord("#") | (ord("1") << 8), 0],
        )
        decoded = decode_words(words)
        self.assertEqual(decoded[0], [("LD.EQ", 'TXT1 "Hi#1"')])


class MathTests(unittest.TestCase):
    def test_math_arithmetic_precedence_and_round_trip(self) -> None:
        text = """
LD SC1
MATH DS10 = (DS1 + DS2) * 10 - DS3 / 2
MATHP DF1 = SQRT(DF2 ^ 2 + DF3 ^ 2) + SIN(RAD(45.0)) * PI
MATH DS20 = SUM(DS1:DS10) + (DS11 MOD 5)
LMATH DH5 = (DH1 AND 0x00FF) OR (DH2 LSH 4) XOR RRO(DH3, 2)
LMATHP DH6 = LSH(DH1, 1) OR RSH(DH2, 3) OR LRO(DH3, 1)
END
EOP bare
"""
        rungs = parse_ladder(text)
        words = encode_words(rungs)
        image = type1_image(rungs)
        decoded = decode_image(image)
        self.assertEqual(encode_words(decoded), words)

    def test_math_exact_c2_bytecode_layout(self) -> None:
        # MATH DS10 = DS1 + 5
        # Header: [0x0090, 3 entries, 0xFFFF, DS10(9)]
        # RPN:    [0x1001, 0 (DS1), 0x1002, 5, 0x101C, 0xFFFF (+)]
        words = encode_words([[("MATH", "DS10 = DS1 + 5")]])
        self.assertEqual(
            words,
            [0x0090, 3, 0xFFFF, 9, 0x1001, 0, 0x1002, 5, 0x101C, 0xFFFF],
        )
        self.assertEqual(decode_words(words), [[("MATH", "DS10 = DS1 + 5")]])

    def test_math_decodes_click_reversed_operand_opcodes(self) -> None:
        # CLICK Compile.dll emits A - (B + C) as: B, C, +(0x101C), A, rev-(0x101D)
        rpn = [
            0x1001, 1,        # DS2 (B)
            0x1001, 2,        # DS3 (C)
            0x101C, 0xFFFF,   # +
            0x1001, 0,        # DS1 (A)
            0x101D, 0xFFFF,   # reversed -  => A - (B + C)
        ]
        expr = decode_math_expr(rpn, address_text)
        self.assertEqual(expr, "DS1 - (DS2 + DS3)")

    def test_math_unary_functions_and_negative_literals(self) -> None:
        for fn in ("SQRT", "SIN", "COS", "TAN", "LN", "LOG", "ASIN", "ACOS", "ATAN", "RAD", "DEG"):
            rungs = parse_ladder(f"LD SC1\nMATH DF1 = {fn}(DF2)\nEND\nEOP bare\n")
            words = encode_words(rungs)
            self.assertEqual(encode_words(decode_words(words)), words)
        # Negative literal, int32 literal, float32 literal, unary negation of register
        rungs = parse_ladder("LD SC1\nMATH DD1 = -100000 + (-DS1)\nMATH DF1 = -3.25 + PI\nEND\nEOP bare\n")
        words = encode_words(rungs)
        self.assertEqual(encode_words(decode_words(words)), words)
        self.assertGreater(len(encode_math_expr("SUM(DS1:DS5)", lambda s: int(s[2:]) - 1)), 0)
        # Verify PI float32 exact IEEE bits (raw LE32: lo16, hi16)
        pi_bits = struct.unpack("<I", struct.pack("<f", math.pi))[0]
        pi_rpn = encode_math_expr("PI", lambda s: 0)
        self.assertEqual(pi_rpn, [0x1006, 0xFFFF, pi_bits & 0xFFFF, pi_bits >> 16])


class FlowAndMoveTests(unittest.TestCase):
    def test_call_slbl_ilbl_for_next_and_nested_loops(self) -> None:
        text = """
LD X1
CALL 1

LD SC1
FOR 5
  LD X2
  FORP DS10
    LD SC1
    OUT C1
  NEXT
NEXT

END
SLBL 1
LD SC1
OUT C2
SRET
ENDS
ILBL 2
LD SC1
OUT C3
IRET
ENDI
EOP bare
"""
        rungs = parse_ladder(text)
        words = encode_words(rungs)
        # Check outer FOR 5 (starts after LD X1 (2w), CALL 1 (2w), LD SC1 (2w) => word index 6, step 3)
        self.assertEqual(words[6:11], [0x00F0, 0x0003, 5, 0, 0xFFFF])
        # Body of outer FOR: LD X2 (1 step) + FORP DS10 (3 steps) + LD SC1 (1) + OUT C1 (1) + inner NEXT (1) = 7 steps!
        self.assertEqual(words[11], 7)
        # Inner FORP DS10 starts at word 14 (step 7): body = LD SC1 (1) + OUT C1 (1) = 2 steps!
        self.assertEqual(words[14:20], [0x00F1, 0x0001, 0xFFFF, 9, 0xFFFF, 2])
        # Round-trip full image
        image = type1_image(rungs)
        decoded = decode_image(image)
        self.assertEqual(encode_words(decoded), words)

    def test_unmatched_for_raises(self) -> None:
        with self.assertRaises(MnemonicError):
            encode_words([[("LD", "SC1"), ("FOR", "3"), ("OUT", "C1"), ("END", "")]])

    def test_copy_constants_conditional_fill_pack_unpack(self) -> None:
        text = """
COPY DS1 42

COPYP DF1 12.5

LD X1
COPY DS2 DS3
COPYP DD1 100000
COPY TXT1 "OK"
BCPY DS10 DS1 DS5
FILL DS20 DS29 0
FILLP DF10 DF15 1.25
PACK DH1 C1 C16
PACKP DH2 X1 X8
UNPACK C101 C116 DH1
UNPACKP Y1 Y8 DH2

END
EOP bare
"""
        rungs = parse_ladder(text)
        words = encode_words(rungs)
        # Standalone COPY DS1 42 -> LDFP + COPY(0x00C0) flag=0x0021
        self.assertEqual(words[:10], [0x0147, 0xFFFF, 0x00C0, 0x0021, 0xFFFF, 0, 0xFFFF, 0xFFFF, 0xFFFF, 42])
        image = type1_image(rungs)
        decoded = decode_image(image)
        self.assertEqual(encode_words(decoded), words)
        names = {row["mnemonic"] for row in instruction_catalog()}
        for expected in ("LD.EQ", "MATH", "LMATH", "FILL", "PACK", "UNPACK", "CALL", "SLBL", "FOR"):
            self.assertIn(expected, names)


class ProjectNicknameResolutionTests(unittest.TestCase):
    def test_project_resolves_nicknames_in_compare_math_for_fill_and_builds_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = init_project(Path(tmp) / "cell", cpu="C2-01CPU-2")
            set_slot(root, 1, "C2-14D1")
            set_slot(root, 2, "C2-NRED")
            set_io_slot(root, 1, "C0-16NE3")
            set_io_slot(root, 2, "C0-16TD2")
            set_ethernet(
                root,
                ip="192.168.1.25",
                subnet_mask="255.255.255.0",
                gateway="192.168.1.1",
                modbus_port=502,
                plc_name="CellOne",
            )
            set_address(root, "DS", 1, nickname="Speed")
            set_address(root, "DS", 2, nickname="Offset")
            set_address(root, "DS", 3, nickname="Target")
            set_address(root, "C", 1, nickname="OverSpeed")
            (root / "main.ladder").write_text(
                "\n".join([
                    "LD.GT Speed 500",
                    "OUT OverSpeed",
                    "",
                    "LD _Always_ON",
                    "MATH Target = (Speed + Offset) * 2",
                    "FILL DS10 DS15 Offset",
                    "FOR Speed",
                    "COPY DS20 0x00FF",
                    "NEXT",
                    "END",
                    "EOP bare",
                ]) + "\n",
                encoding="utf-8",
            )
            rungs = resolved_rungs(root)
            self.assertEqual(rungs[0][0], ("LD.GT", "DS1 500"))
            self.assertEqual(rungs[1][1], ("MATH", "DS3 = (DS1 + DS2) * 2"))
            img = project_image(root)
            self.assertEqual(encode_words(decode_image(img)), encode_words(rungs))

            cfg = project_config(root)
            self.assertEqual(len(cfg), 120144)
            parsed = parse_config(cfg)
            self.assertTrue(parsed["crc32_valid"])
            self.assertEqual(parsed["cpu_name"], "C2-01CPU-2")
            opt_slots = parsed["option_slots"]
            assert isinstance(opt_slots, list)
            self.assertEqual(opt_slots[0]["module_name"], "C2-14D1")
            self.assertEqual(opt_slots[1]["module_name"], "C2-NRED")
            io_slots = parsed["io_slots"]
            assert isinstance(io_slots, list)
            self.assertEqual(io_slots[0]["module_name"], "C0-16NE3")
            self.assertEqual(io_slots[1]["module_name"], "C0-16TD2")
            eth = parsed["ethernet"]
            assert isinstance(eth, dict)
            self.assertEqual(eth["ip"], "192.168.1.25")
            self.assertEqual(eth["plc_name"], "CellOne")

            clear_io_slot(root, 2)
            cfg2 = project_config(root)
            parsed2 = parse_config(cfg2)
            io_slots2 = parsed2["io_slots"]
            assert isinstance(io_slots2, list)
            self.assertTrue(io_slots2[1]["empty"])


class Type2ConfigSynthesisTests(unittest.TestCase):
    def test_build_config_all_cpus_slots_serial_and_cli(self) -> None:
        self.assertEqual(len(CPU_TYPE_NAMES), 6)
        self.assertGreaterEqual(len(OPTION_MODULE_NAMES), 21)
        self.assertGreaterEqual(len(IO_MODULE_NAMES), 39)

        cfg = build_config(
            cpu="C2-03CPU-2",
            ip="10.0.0.50",
            subnet_mask="255.255.0.0",
            gateway="10.0.0.1",
            dhcp=True,
            modbus_port=1502,
            plc_name="Line4",
            option_slots={1: "C2-08D1-4VC", 2: "C2-OPCUA"},
            io_slots={1: "C0-08ND3", 8: "C0-04AD-1"},
        )
        validate_config(cfg)
        self.assertEqual(len(cfg), 120144)
        parsed = parse_config(cfg)
        self.assertTrue(parsed["crc32_valid"])
        self.assertEqual(parsed["cpu_name"], "C2-03CPU-2")
        eth = parsed["ethernet"]
        assert isinstance(eth, dict)
        self.assertTrue(eth["dhcp"])
        self.assertEqual(eth["modbus_port"], 1502)

        # Patch CPU, option slots, expansion slots, and serial ports
        patched = patch_cpu(cfg, "C2-01CPU")
        patched = patch_option_slots(patched, {1: "empty", 2: "C2-NRED"})
        patched = patch_io_slots(patched, {1: "empty", 2: "C0-16TD2"})
        patched = patch_serial_port(patched, 2, node_address=12, timeout_ms=1000)
        patched = patch_serial_port(patched, 3, node_address=24, timeout_ms=250)
        patched = patch_ethernet(patched, dhcp=False, ip="192.168.1.99")
        p2 = parse_config(patched)
        self.assertTrue(p2["crc32_valid"])
        self.assertEqual(p2["cpu_name"], "C2-01CPU")
        # All 3 mirrored expansion I/O tables must stay identical
        self.assertEqual(patched[0x00030:0x00040], patched[0x0C010:0x0C020])
        self.assertEqual(patched[0x00030:0x00040], patched[0x0C050:0x0C060])
        serials = p2["serial_ports"]
        assert isinstance(serials, dict)
        self.assertEqual(serials["port2"]["node_address"], 12)
        self.assertEqual(serials["port2"]["timeout_ms"], 1000)
        self.assertEqual(serials["port3"]["node_address"], 24)
        self.assertEqual(serials["port3"]["timeout_ms"], 250)

        with tempfile.TemporaryDirectory() as tmp:
            out1 = Path(tmp) / "built.bin"
            out2 = Path(tmp) / "patched.bin"
            out3 = Path(tmp) / "serial.bin"
            self.assertEqual(
                main([
                    "config", "build", "--out", str(out1),
                    "--cpu", "C2-01CPU-2", "--ip", "192.168.1.10",
                    "--option-slot", "1=C2-14D1", "--option-slot", "2=C2-NRED",
                    "--io-slot", "1=C0-16NE3", "--json",
                ]),
                0,
            )
            self.assertEqual(
                main([
                    "config", "set-slots", str(out1), "--out", str(out2),
                    "--option-slot", "1=C2-14D2", "--json",
                ]),
                0,
            )
            self.assertEqual(
                main([
                    "config", "set-serial", str(out2), "--out", str(out3),
                    "--port-num", "3", "--node", "5", "--timeout-ms", "750", "--json",
                ]),
                0,
            )
            self.assertEqual(main(["config", "inspect", str(out3), "--json"]), 0)


class _FakeModeTransport:
    def __init__(self, initial_mode: int) -> None:
        self.mode = initial_mode
        self.sent: list[bytes] = []

    def exchange(self, payload: bytes, timeout: float) -> bytes:
        self.sent.append(payload)
        if payload == bytes((0x00, 0x00)):
            return bytes((0x01, 0x65, 0x00, 0x28, 0xC7, self.mode)) + bytes(40)
        if len(payload) == 2 and payload[0] == 0x10:
            if payload[1] == 0x82:
                self.mode = MODE_RUN
                return bytes((0x01, 0x65, 0x10, 0x02, 0x00, 0x00))
            if payload[1] in (0x00, 0x80):
                self.mode = MODE_STOP
                return bytes((0x01, 0x65, 0x10, 0x00, 0x00, 0x00))
            return bytes((0x01, 0x65, 0x90, 0x03, 0x00, 0x00))
        raise AssertionError(f"unexpected payload {payload.hex()}")


class ModeSwitchTests(unittest.TestCase):
    def test_client_set_mode_run_stop_and_transfer_refusal(self) -> None:
        tr = _FakeModeTransport(MODE_STOP)
        client = Client(tr)
        self.assertEqual(client.identity()["mode_name"], "stop")
        self.assertEqual(client.set_mode("run"), 0x02)
        self.assertEqual(client.identity()["mode_name"], "run")
        self.assertEqual(client.set_mode("stop"), 0x00)
        self.assertEqual(client.identity()["mode_name"], "stop")

        tr_xfer = _FakeModeTransport(0x7D)
        with self.assertRaises(ProtocolError):
            Client(tr_xfer).set_mode("run")

    def test_cli_mode_refuses_without_commit(self) -> None:
        self.assertEqual(main(["mode", "run", "--json"]), REFUSED)
        self.assertEqual(main(["mode", "stop", "--json"]), REFUSED)


if __name__ == "__main__":
    unittest.main()
