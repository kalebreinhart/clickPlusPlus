"""Offline checks. No serial port is opened."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from clickplusplus.cli import main
from clickplusplus.client import AlreadyInTransfer, Client, ProtocolError
from clickplusplus.crc import crc16, frame
from clickplusplus.image import type1_header, type1_image
from clickplusplus.ladder import format_ladder, parse_ladder
from clickplusplus.mnemonic import (
    MnemonicError,
    address_text,
    c_word,
    ct_word,
    decode_words,
    encode_file,
    encode_words,
    t_word,
    x_word,
    y_word,
)
from clickplusplus.programs import bench_rungs, end_rungs, machine1_rungs
from clickplusplus.transport import PortReset, ScriptedTransport

ROOT = Path(__file__).resolve().parents[1]
BENCH_SHA = "763ef4514a3d529704549ae802834d14f8c47556c94b0d97a0d93f54228e7c84"
MACHINE1_SHA = "475429802bda0015410aec49c490e1b8a811dad0ce8891de331bfcc29e067dd4"
C322_SHA = "92bc489ee2bd1ba12306ae14da54614bd935dcae03aaa8d0454abbdca20162d0"
PREFIX = bytes.fromhex(
    "12001700000000000000000000008d27"
    "0001035ae284459d0000036c000000209b00"
    "0000000000000000000000000000"
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ident(mode: int) -> bytes:
    body = bytearray(44)
    body[0:6] = bytes.fromhex("01650028c4") + bytes((mode,))
    return frame(bytes(body))


def read_frame(data: bytes) -> bytes:
    return frame(bytes((0x01, 0x65, 0x04, len(data))) + data)


class CrcTests(unittest.TestCase):
    def test_known_frames(self) -> None:
        self.assertEqual(frame(bytes.fromhex("01650000")).hex(), "0165000011c7")
        self.assertEqual(frame(bytes.fromhex("016503010000039a")).hex(), "016503010000039a09a9")
        self.assertEqual(frame(bytes.fromhex("01650300")).hex(), "016503001137")
        self.assertEqual(frame(bytes.fromhex("01650500")).hex(), "016505001297")
        self.assertEqual(frame(bytes.fromhex("016510fe")).hex(), "016510fe9d87")
        self.assertEqual(frame(bytes.fromhex("0165107d")).hex(), "0165107ddc26")
        self.assertEqual(crc16(bytes.fromhex("12001700") + bytes(10)), 0x278D)


class MnemonicTests(unittest.TestCase):
    def test_bench_image_matches_the_cpu_file(self) -> None:
        image = type1_image(bench_rungs())
        self.assertEqual(type1_header() + image[16:48], PREFIX)
        self.assertEqual(image[:48], PREFIX)
        self.assertEqual(len(image), 922)
        self.assertEqual(sha(image), BENCH_SHA)
        self.assertEqual(image[-10:].hex(), "4701ffff5001ffff5d01")

    def test_machine1_and_c322(self) -> None:
        self.assertEqual(sha(encode_file(machine1_rungs())), MACHINE1_SHA)
        self.assertEqual(sha(encode_file(machine1_rungs("C322"))), C322_SHA)

    def test_machine1_prod_ladder_matches_live_cpu_capture(self) -> None:
        from clickplusplus.ladder import load_ladder
        rungs = load_ladder(ROOT / "examples" / "machine1_prod.ladder")
        image = type1_image(rungs)
        # 924-byte transfer-mode Type-1 file (16B header + 32B preamble + 876B mnemonic)
        self.assertEqual(len(image), 924)
        self.assertEqual(sha(image), "27cea7d80fdcbed084f8cabb2542a6c1f7d4a488ee6d2ca412791314b076bb50")
        # 908-byte RUN-mode file read via 0x15 login + 0x04 0x01 on production C2-01CPU-2
        self.assertEqual(image[20:24].hex(), "b2d8dac7")
        self.assertEqual(sha(image[16:]), "8b0ac85d72523d09721b061a0ccd4c859b393c7d088e15e1afc13019bd2ca5d2")

    def test_end_image_tail(self) -> None:
        image = type1_image(end_rungs())
        self.assertEqual(len(image), 316)
        self.assertEqual(image[-12:].hex(), "4701ffff5001ffff5d01ffff")
        # Preamble encodes canonical length (268 = 0x10C), preamble size (32), and 3 steps
        self.assertEqual(int.from_bytes(image[24:28], "big"), 268)
        self.assertEqual(int.from_bytes(image[28:32], "big"), 32)
        self.assertEqual(int.from_bytes(image[32:34], "little"), 3)
        import zlib
        self.assertEqual(
            int.from_bytes(image[20:24], "big"),
            zlib.crc32(image[24:]) & 0xFFFFFFFF,
        )

    def test_preamble_matches_both_cpu_banks(self) -> None:
        # Changing C322 (0xD141) to C321 (0xD140) at the two bench offsets
        # reproduces the exact CRC-32 stored in bench CPU file 0x15 / run-mode identity.
        from clickplusplus.image import type1_preamble
        bench_mnemonic = encode_file(bench_rungs())
        self.assertEqual(type1_preamble(bench_mnemonic)[4:8].hex(), "e284459d")
        bank15 = bytearray(bench_mnemonic)
        self.assertEqual(bank15[704 - 48], 0x32)
        self.assertEqual(bank15[744 - 48], 0x32)
        bank15[704 - 48] = 0x31
        bank15[744 - 48] = 0x31
        self.assertEqual(type1_preamble(bytes(bank15))[4:8].hex(), "fb195056")

    def test_words_round_trip(self) -> None:
        for rungs in (bench_rungs(), machine1_rungs(), end_rungs(), end_rungs(True)):
            image = type1_image(rungs)
            self.assertEqual(encode_words(parse_ladder(format_ladder(rungs))), encode_words(rungs))
            from clickplusplus.image import decode_image
            self.assertEqual(encode_words(decode_image(image)), encode_words(rungs))

    def test_sibling_opcodes(self) -> None:
        words = encode_words([[
            ("OR", "C1"), ("OUT", "C2"), ("LDP", "X105"), ("PLS.Y", "Y301"), ("ANDB", ""),
        ]])
        self.assertEqual(words, [
            0x0020, 0xD000, 0x0030, 0xD001, 0x0004, 0xC024, 0x0033, 0xC460, 0x0142, 0xFFFF,
        ])

    def test_shift_register_words(self) -> None:
        words = encode_words([[("SR", "C1 C10")]])
        self.assertEqual(words, [0x00B0, c_word(1), 0xFFFF, c_word(10)])
        self.assertEqual(decode_words(words), [[("SR", "C1 C10")]])
        self.assertEqual(
            decode_words(encode_words(parse_ladder("LD C1\nSR DS1 DS4\n"))),
            [[("LD", "C1")], [("SR", "DS1 DS4")]],
        )
        with self.assertRaises(MnemonicError):
            encode_words([[("SR", "C1")]])

    def test_address_edges(self) -> None:
        self.assertEqual(y_word(1), 0xC400)
        self.assertEqual(y_word(2), 0xC401)
        self.assertEqual(y_word(5), 0xC404)
        self.assertEqual(y_word(6), 0xC405)
        self.assertEqual(y_word(21), 0xC410)
        self.assertEqual(address_text(0xC400), "Y1")
        self.assertEqual(address_text(y_word(6)), "Y6")
        self.assertEqual(address_text(y_word(116)), "Y116")
        self.assertEqual(decode_words(encode_words([[("OUT", "Y1"), ("OUT", "Y6")]])), [
            [("OUT", "Y1")], [("OUT", "Y6")],
        ])
        self.assertEqual(address_text(y_word(316)), "Y316")
        self.assertEqual(address_text(y_word(401)), "Y401")
        self.assertEqual(address_text(y_word(516)), "Y516")
        self.assertEqual(address_text(y_word(816)), "Y816")
        self.assertEqual(x_word(1), 0xC000)
        self.assertEqual(x_word(21), 0xC010)
        self.assertEqual(x_word(105), 0xC024)
        self.assertEqual(x_word(201), 0xC040)
        self.assertEqual(x_word(213), 0xC04C)
        self.assertEqual(address_text(x_word(1)), "X1")
        self.assertEqual(address_text(x_word(21)), "X21")
        self.assertEqual(address_text(x_word(105)), "X105")
        self.assertEqual(address_text(x_word(201)), "X201")
        self.assertEqual(address_text(x_word(816)), "X816")
        self.assertEqual(address_text(t_word(1)), "T1")
        self.assertEqual(address_text(t_word(500)), "T500")
        self.assertEqual(address_text(ct_word(1)), "CT1")
        self.assertEqual(address_text(ct_word(250)), "CT250")
        self.assertEqual(address_text(c_word(2000)), "C2000")
        for bad in (("Y", 17), ("Y", 333), ("Y", 399), ("X", 17), ("X", 133), ("X", 901)):
            with self.assertRaises(MnemonicError):
                {"Y": y_word, "X": x_word}[bad[0]](bad[1])

    def test_timers_counters_block_coils_and_extended_memory(self) -> None:
        rungs = parse_ladder(
            "LD X1\n"
            "TMR.S T5 DS10\n"
            "TMR.M T6 120\n"
            "DCNT CT4 DD2\n"
            "UDCNT CT5 50000\n"
            "BOUT.Y Y1 Y8\n"
            "BRST C1 C16\n"
            "\n"
            "COPY DF1 DH1\n"
            "\n"
            "COPY XD0u YD1\n"
            "\n"
            "MPS\n"
            "MRD\n"
            "MPP\n"
        )
        words = encode_words(rungs)
        self.assertEqual(words[0:2], [0x0000, 0xC000])
        self.assertEqual(words[2:6], [0x0058, t_word(5), 0xFFFF, 9])
        self.assertEqual(words[6:10], [0x0061, t_word(6), 0xFFFF, 120])
        self.assertEqual(words[10:14], [0x0082, ct_word(4), 0xFFFF, 4502])
        self.assertEqual(words[14:18], [0x0085, ct_word(5), 50000, 0])
        self.assertEqual(words[18:22], [0x0035, y_word(1), 0xFFFF, y_word(8)])
        self.assertEqual(words[22:26], [0x0044, c_word(1), 0xFFFF, c_word(16)])
        decoded = decode_words(words)
        self.assertEqual(
            [item for rung in decoded for item in rung],
            [
                ("LD", "X1"),
                ("TMR.S", "T5 DS10"),
                ("TMR.M", "T6 120"),
                ("DCNT", "CT4 DD2"),
                ("UDCNT.D", "CT5 50000"),
                ("BOUT.Y", "Y1 Y8"),
                ("BRST", "C1 C16"),
                ("COPY", "DF1 DH1"),
                ("COPY", "XD0u YD1"),
                ("MPS", ""),
                ("MRD", ""),
                ("MPP", ""),
            ],
        )


class ClientTests(unittest.TestCase):
    def test_write_readback_uses_the_proven_frames(self) -> None:
        image = type1_image(end_rungs())
        replies = [
            ident(0x7D),
            frame(bytes.fromhex("01650300")),
            frame(bytes.fromhex("01650500")),
            frame(bytes.fromhex("01650500")),
            read_frame(image[:250]),
            read_frame(image[250:]),
        ]
        link = ScriptedTransport(replies)
        self.assertEqual(Client(link).write_image(image), image)
        self.assertEqual(link.sent[0], bytes((0x00, 0x00)))
        self.assertEqual(link.sent[1], bytes((0x03, 0x01)) + len(image).to_bytes(4, "big"))
        self.assertEqual(link.sent[2][0], 0x05)
        self.assertEqual(link.sent[2][6], 244)
        self.assertEqual(int.from_bytes(link.sent[3][2:6], "big"), 244)
        self.assertEqual(link.sent[3][6], 316 - 244)
        self.assertFalse(any(payload[:1] == b"\x10" for payload in link.sent))

    def test_bench_plan_is_four_chunks(self) -> None:
        image = type1_image(bench_rungs())
        reads = [image[0:250], image[250:500], image[500:750], image[750:]]
        replies = [ident(0x7D), frame(bytes.fromhex("01650300"))]
        replies += [frame(bytes.fromhex("01650500"))] * 4
        replies += [read_frame(part) for part in reads]
        link = ScriptedTransport(replies)
        self.assertEqual(Client(link).write_image(image), image)
        self.assertEqual(link.sent[1], bytes.fromhex("03010000039a"))
        lengths = [payload[6] for payload in link.sent[2:6]]
        self.assertEqual(lengths, [244, 244, 244, 190])

    def test_status_four_sends_one_account(self) -> None:
        image = b"\x12\x00" + b"\x00" * 20
        replies = [
            ident(0x7D),
            frame(bytes.fromhex("01650304")),
            frame(bytes.fromhex("01651500")),
            frame(bytes.fromhex("01650300")),
            frame(bytes.fromhex("01650500")),
            read_frame(image),
        ]
        link = ScriptedTransport(replies)
        self.assertEqual(Client(link).write_image(image), image)
        self.assertEqual(link.sent[2], bytes((0x15, 0x00)) + bytes(38))

    def test_busy_announce_polls(self) -> None:
        image = b"\x11" * 4
        replies = [
            ident(0x7D),
            frame(bytes.fromhex("01650301")),
            frame(bytes.fromhex("01650200")),
            frame(bytes.fromhex("01650500")),
            read_frame(image),
        ]
        link = ScriptedTransport(replies)
        Client(link).write_image(image)
        self.assertEqual(link.sent[2], bytes((0x02, 0x01)))

    def test_write_refuses_outside_transfer_mode(self) -> None:
        link = ScriptedTransport([ident(0x00)])
        with self.assertRaises(ProtocolError):
            Client(link).write_image(b"\x00" * 8)
        self.assertEqual(link.sent, [bytes((0x00, 0x00))])

    def test_transfer_is_not_sent_when_already_there(self) -> None:
        link = ScriptedTransport([ident(0x7D)])
        with self.assertRaises(AlreadyInTransfer):
            Client(link).enter_transfer()
        self.assertEqual(link.sent, [bytes((0x00, 0x00))])

    def test_transfer_sends_fe_only_when_needed(self) -> None:
        link = ScriptedTransport([ident(0x00), PortReset("reset")])
        Client(link).enter_transfer()
        self.assertEqual(link.sent[1], bytes((0x10, 0xFE)))

    def test_reset_plc_sends_0f_00(self) -> None:
        link = ScriptedTransport([frame(bytes.fromhex("01650f00"))])
        Client(link).reset_plc()
        self.assertEqual(link.sent, [bytes((0x0F, 0x00))])

    def test_scan_drops_padding(self) -> None:
        first = b"\x11" * 250
        second = b"\x22" * 10 + b"\xff" * 240
        link = ScriptedTransport([ident(0x7D), read_frame(first), read_frame(second)])
        client = Client(link)
        client.require_transfer()
        self.assertEqual(client.read_scan(), first + b"\x22" * 10)


class CliTests(unittest.TestCase):
    def test_check_and_refused_write(self) -> None:
        from io import StringIO
        from contextlib import redirect_stdout
        ladder = ROOT / "examples" / "end.ladder"
        with redirect_stdout(StringIO()):
            self.assertEqual(main(["check", str(ladder), "--json"]), 0)
            code = main(["write", str(ladder), "--json"])
        self.assertEqual(code, 2)

    def test_encode_matches_end_image(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "end.bin"
            from io import StringIO
            from contextlib import redirect_stdout
            with redirect_stdout(StringIO()):
                code = main(["encode", str(ROOT / "examples" / "end.ladder"), "--out", str(path), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(path.read_bytes(), type1_image(end_rungs()))

    def test_example_files_match_the_programs(self) -> None:
        self.assertEqual((ROOT / "examples" / "end.ladder").read_text(), format_ladder(end_rungs()))
        self.assertEqual((ROOT / "examples" / "bench.ladder").read_text(), format_ladder(bench_rungs()))
        self.assertEqual((ROOT / "examples" / "machine1.ladder").read_text(), format_ladder(machine1_rungs()))

    def test_example_bench_parses(self) -> None:
        from io import StringIO
        from contextlib import redirect_stdout
        buffer = StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(main(["example", "bench"]), 0)
        self.assertEqual(encode_words(parse_ladder(buffer.getvalue())), encode_words(bench_rungs()))

    def test_instructions_json(self) -> None:
        from io import StringIO
        from contextlib import redirect_stdout
        buffer = StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(main(["--json", "instructions"]), 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["ok"], True)
        buffer = StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(main(["instructions", "--json"]), 0)
        payload = json.loads(buffer.getvalue())
        names = {row["mnemonic"] for row in payload["instructions"]}
        self.assertIn("TMR", names)
        self.assertIn("UCNT.D", names)
        self.assertIn("BCPY", names)
        self.assertEqual(payload["ok"], True)


if __name__ == "__main__":
    unittest.main()
