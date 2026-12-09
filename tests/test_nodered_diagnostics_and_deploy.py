"""Tests for Search boxes, CALL/SLBL offsets, diagnostics/RTC, Node-RED, and project deploy."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from typing import Self
from unittest import mock

from clickplusplus.cli import REFUSED, main
from clickplusplus.client import MODE_RUN, MODE_STOP, Client, ProtocolError
from clickplusplus.config import build_config, parse_config, patch_serial_port
from clickplusplus.diagnostics import read_rtc, read_status, write_rtc
from clickplusplus.image import decode_image, type1_image
from clickplusplus.ladder import format_ladder, parse_ladder
from clickplusplus.mnemonic import MnemonicError, decode_words, encode_words
from clickplusplus.nodered import (
    FlowBuilder,
    NodeRedClient,
    NodeRedError,
    diff_flows,
    inspect_flows,
    load_flows,
    save_flows,
    scaffold_plc_dashboard,
    validate_flows,
)
from clickplusplus.project import (
    ProjectError,
    check_project,
    init_project,
    init_project_nodered,
    project_config,
    project_nodered_flows,
    set_address,
    set_ethernet,
    set_serial,
    set_slot,
)


class SearchAndSubroutineTests(unittest.TestCase):
    def test_search_all_12_opcodes_and_round_trip(self) -> None:
        text = """
LD SC1
SER.EQ DS100 C1 DS1 DS50 42
SER.NE DS101 DS1 DS50 0 CONT
SER.GT DS102 C2 DF1 DF20 3.5
SER.GE DS103 C3 DD1 DD10 100000 CONT
SER.LT DS104 DH1 DH10 0x00FF
SER.LE DS105 C4 TXT1 TXT10 "OK"
SERP.EQ DS106 C5 DS1 DS50 DS200
SERP.NE DS107 DS1 DS50 -10
SERP.GT DS108 C6 DS1 DS50 100 CONT
SERP.GE DS109 DS1 DS50 1
SERP.LT DS110 C7 DF1 DF5 -2.25
SERP.LE DS111 DS1 DS50 99
END
EOP bare
"""
        rungs = parse_ladder(text)
        words = encode_words(rungs)
        image = type1_image(rungs)
        decoded = decode_image(image)
        self.assertEqual(encode_words(decoded), words)
        reparsed = parse_ladder(format_ladder(decoded))
        self.assertEqual(encode_words(reparsed), words)

    def test_call_backpatches_exact_slbl_byte_offset(self) -> None:
        text = """
LD SC1
CALL 1
LD SC1
CALL 2
END
SLBL 1
LD SC1
OUT C1
SRET
SLBL 2
LD SC1
OUT C2
SRET
ENDS
EOP bare
"""
        rungs = parse_ladder(text)
        words = encode_words(rungs)
        # Word indices:
        # 0: LD SC1 (2w), 2: CALL 1 (2w), 4: LD SC1 (2w), 6: CALL 2 (2w), 8: END (2w)
        # 10: SLBL 1 -> byte offset = 10 * 2 = 20
        # 12: LD SC1, 14: OUT C1, 16: SRET
        # 18: SLBL 2 -> byte offset = 18 * 2 = 36
        self.assertEqual(words[2], 0x00E0)
        self.assertEqual(words[3], 20)
        self.assertEqual(words[6], 0x00E0)
        self.assertEqual(words[7], 36)
        self.assertEqual(words[10:12], [0x00E1, 1])
        self.assertEqual(words[18:20], [0x00E1, 2])
        # Decode restores CALL 1 and CALL 2 cleanly
        decoded = decode_words(words)
        self.assertEqual(decoded[1], [("CALL", "1")])
        self.assertEqual(decoded[3], [("CALL", "2")])
        self.assertEqual(encode_words(decoded), words)

    def test_call_missing_slbl_and_duplicate_slbl_raise(self) -> None:
        with self.assertRaises(MnemonicError):
            encode_words(parse_ladder("LD SC1\nCALL 5\nEND\nEOP bare\n"))
        with self.assertRaises(MnemonicError):
            encode_words(parse_ladder("END\nSLBL 1\nSRET\nSLBL 1\nSRET\nENDS\nEOP bare\n"))


class AutoStopTransferTests(unittest.TestCase):
    def test_enter_transfer_auto_stops_run_mode(self) -> None:
        class FakeRunTransport:
            def __init__(self) -> None:
                self.mode = MODE_RUN
                self.sent: list[bytes] = []

            def exchange(self, payload: bytes, timeout: float) -> bytes:
                self.sent.append(payload)
                if payload == bytes((0x00, 0x00)):
                    return bytes((0x01, 0x65, 0x00, 0x28, 0xC7, self.mode)) + bytes(40)
                if payload == bytes((0x10, 0x80)):
                    self.mode = MODE_STOP
                    return bytes((0x01, 0x65, 0x10, 0x00, 0x00, 0x00))
                if payload == bytes((0x10, 0xFE)):
                    self.mode = 0x7D
                    return bytes((0x01, 0x65, 0x10, 0x7D, 0x00, 0x00))
                raise AssertionError(f"unexpected {payload.hex()}")

        tr = FakeRunTransport()
        Client(tr).enter_transfer()
        self.assertIn(bytes((0x10, 0x80)), tr.sent)
        self.assertIn(bytes((0x10, 0xFE)), tr.sent)
        self.assertEqual(tr.mode, 0x7D)

    def test_set_mode_rejects_bad_byte(self) -> None:
        class Dummy:
            def exchange(self, payload: bytes, timeout: float) -> bytes:
                return bytes((0x01, 0x65, 0x00, 0x28, 0xC7, MODE_STOP)) + bytes(40)

        with self.assertRaises(ProtocolError):
            Client(Dummy()).set_mode(0x01)


class DiagnosticsAndRtcTests(unittest.TestCase):
    def test_read_status_and_rtc_with_mocked_modbus(self) -> None:
        class FakeModbus:
            def __init__(self, *args: object, **kwargs: object) -> None:
                self.writes: list[tuple[str, object]] = []

            def __enter__(self) -> Self:
                return self

            def __exit__(self, *args: object) -> None:
                pass

            def read(self, addr: str, count: int = 1) -> list[object]:
                if addr == "SC1":
                    bits = [False] * count
                    bits[0] = True   # SC1 _Always_ON
                    bits[10] = True  # SC11 _Mode_Switch (RUN)
                    bits[99] = True  # SC100 Port1 Ready
                    bits[101] = True  # SC102 Port1 Link
                    return list(bits)
                if addr == "SD1":
                    regs = [0] * count
                    regs[0] = 0       # SD1 error code
                    regs[4] = 91      # SD5 fw low (3.91)
                    regs[5] = 3       # SD6 fw high
                    regs[8] = 420     # SD9 scan counter
                    regs[9] = 1       # SD10 current scan ms
                    regs[11] = 2      # SD12 max scan ms
                    regs[18] = 2026   # SD19 year
                    regs[20] = 12     # SD21 month
                    regs[21] = 9      # SD22 day
                    regs[22] = 4      # SD23 weekday
                    regs[23] = 14     # SD24 hour
                    regs[24] = 30     # SD25 minute
                    regs[25] = 15     # SD26 second
                    return list(regs)
                if addr == "SD19":
                    return [2026, 26, 12, 9, 4, 14, 30, 15]
                if addr == "SD80":
                    return [192, 168, 1, 10, 255, 255, 255, 0, 0, 0, 0, 0]
                if addr == "SD188":
                    return [0x00, 0xD0, 0x7C, 0x29, 0x04, 0xA6]
                if addr in ("SC54", "SC56"):
                    return [False]
                raise AssertionError(f"unexpected read {addr} count={count}")

            def write(self, addr: str, values: object) -> None:
                self.writes.append((addr, values))

        with (
            mock.patch("clickplusplus.diagnostics.ModbusTcpClient", FakeModbus),
            mock.patch(
                "clickplusplus.diagnostics.read_option_slots",
                return_value=[{"slot": 1, "module": "C2-14D1"}],
            ),
        ):
            st = read_status("192.168.1.10")
            self.assertTrue(st["running"])
            self.assertEqual(st["firmware"], "3.91")
            self.assertEqual(st["error_code"], 0)
            eth = st["ethernet_port1"]
            assert isinstance(eth, dict)
            self.assertEqual(eth["ip"], "192.168.1.10")
            self.assertEqual(eth["mac"], "00:D0:7C:29:04:A6")

            rtc = read_rtc("192.168.1.10")
            self.assertEqual(rtc["iso"], "2026-12-09T14:30:15")

            res = write_rtc("192.168.1.10", datetime(2026, 12, 9, 14, 30, 15))
            self.assertEqual(res["iso"], "2026-12-09T14:30:15")

        # CLI rtc set refuses without --commit
        self.assertEqual(main(["rtc", "set", "--host", "192.168.1.10", "--now", "--json"]), REFUSED)


class NodeRedTests(unittest.TestCase):
    def test_flow_builder_scaffold_inspect_validate_and_diff(self) -> None:
        flows = scaffold_plc_dashboard(
            tab_name="Line 1",
            reads=[("X101", 8, "Inputs"), ("DS1", 10, "Counters")],
            writes=[("C301", "Start"), ("C302", "Stop")],
            poll_seconds=2.0,
        )
        report = validate_flows(flows)
        self.assertTrue(report["valid"], report)
        summary = inspect_flows(flows)
        self.assertEqual(summary["nodes"], len(flows))
        # 2 user reads + 1 built-in CLICK SystemInfo Read (SD1..SD12)
        self.assertEqual(len(summary["click_reads"]), 3)
        self.assertEqual(len(summary["click_writes"]), 2)
        self.assertGreaterEqual(len(summary["http_endpoints"]), 1)

        # Diff against itself is identical
        d0 = diff_flows(flows, flows)
        self.assertTrue(d0["identical"])
        self.assertEqual(d0["unchanged"], len(flows))

        # Modify one node and remove one -> diff catches both
        modified = [dict(n) for n in flows[:-1]]
        modified[0]["label"] = "Line 1 Updated"
        d1 = diff_flows(modified, flows)
        self.assertFalse(d1["identical"])
        self.assertEqual(len(d1["modified"]), 1)
        self.assertEqual(len(d1["removed"]), 1)

    def test_validate_refuses_direct_y_and_x_writes_and_dangling_wires(self) -> None:
        fb = FlowBuilder("Safety Test")
        t = fb.add_tab("Main")
        inj = fb.add_inject(t, name="Go")
        with self.assertRaises(NodeRedError):
            fb.add_click_write(t, "Y301", name="Bad Y")
        w_y = fb.add_click_write(t, "Y301", name="Explicit Y", allow_y_write=True)
        fb.wire(inj, w_y)
        flows_y = fb.build(allow_y_writes=True)
        rep = validate_flows(flows_y)
        self.assertFalse(rep["valid"])
        self.assertTrue(any("Y301" in e for e in rep["errors"]))
        # Override turns Y write into warning
        rep_ok = validate_flows(flows_y, allow_y_writes=True)
        self.assertTrue(rep_ok["valid"])
        self.assertTrue(any("Y301" in w for w in rep_ok["warnings"]))

        # X write is ALWAYS invalid even with allow_y_writes
        bad_x = [
            {"id": "t2", "type": "tab", "label": "Main"},
            {"id": "wx", "type": "CLICK Write", "z": "t2", "memorytype": "X", "memoryaddress": "101", "memorysize": "1", "wires": [[]]},
        ]
        rep_x = validate_flows(bad_x, allow_y_writes=True)
        self.assertFalse(rep_x["valid"])

        # Dangling wire & duplicate ID
        bad = [
            {"id": "t1", "type": "tab", "label": "T"},
            {"id": "n1", "type": "debug", "z": "t1", "wires": [["missing_id"]]},
            {"id": "n1", "type": "debug", "z": "missing_tab", "wires": []},
        ]
        rep_bad = validate_flows(bad)
        self.assertFalse(rep_bad["valid"])
        self.assertGreaterEqual(len(rep_bad["errors"]), 3)

    def test_nodered_client_deploy_backup_and_readback(self) -> None:
        flows = scaffold_plc_dashboard(tab_name="Deploy Test")
        live_store: list[dict[str, object]] = [{"id": "old_tab", "type": "tab", "label": "Old"}]

        def fake_req(
            self_client: NodeRedClient,
            path: str,
            *,
            method: str = "GET",
            body: object | None = None,
            headers: dict[str, str] | None = None,
        ) -> object:
            nonlocal live_store
            if method == "GET" and path == "/flows":
                return list(live_store)
            if method == "POST" and path == "/flows":
                assert isinstance(body, list)
                live_store = list(body)
                return {"rev": "abc123"}
            if method == "GET" and path == "/settings":
                return {"version": "3.0.2"}
            if method == "GET" and path == "/flows/state":
                return {"state": "start"}
            if method == "GET" and path == "/nodes":
                return [{"id": "click-node/click", "types": ["CLICK Read", "CLICK Write"]}]
            raise AssertionError(f"unexpected {method} {path}")

        with tempfile.TemporaryDirectory() as tmp:
            bak = Path(tmp) / "backup.json"
            f_path = Path(tmp) / "new.json"
            save_flows(f_path, flows)
            with mock.patch.object(NodeRedClient, "_request_json", fake_req):
                client = NodeRedClient("192.168.1.11")
                st = client.status()
                self.assertEqual(st["version"], "3.0.2")
                res = client.deploy_flows(flows, backup_path=bak)
                self.assertTrue(res["readback_match"])
                self.assertEqual(len(load_flows(bak)), 1)
            # CLI push refuses without --commit
            self.assertEqual(
                main(["nodered", "push", str(f_path), "--host", "192.168.1.11", "--json"]),
                REFUSED,
            )


class SerialHumanNamesAndProjectDeployTests(unittest.TestCase):
    def test_serial_human_readable_flags_and_project_workflow(self) -> None:
        base = build_config(cpu="C2-01CPU-2", ip="192.168.1.10")
        patched = patch_serial_port(base, 2, protocol="ascii", baud=115200, parity="even", node_address=7, timeout_ms=300)
        p = parse_config(patched)
        p2 = p["serial_ports"]["port2"]  # type: ignore[index]
        self.assertEqual(p2["protocol_name"], "ascii")
        self.assertEqual(p2["baud"], 115200)
        self.assertEqual(p2["parity"], "even")
        self.assertEqual(p2["node_address"], 7)

        with tempfile.TemporaryDirectory() as tmp:
            root = init_project(Path(tmp) / "plant", cpu="C2-01CPU-2")
            set_slot(root, 1, "C2-14D1")
            set_slot(root, 2, "C2-NRED")
            set_ethernet(root, ip="192.168.1.10", plc_name="LINE1")
            set_serial(root, 3, protocol="modbus", baud=9600, parity="none", node_address=4)
            set_address(root, "C", 301, nickname="StartCmd")
            (root / "main.ladder").write_text("LD StartCmd\nOUT Y301\nEND\nEOP bare\n", encoding="utf-8")

            nr_info = init_project_nodered(root, host="192.168.1.11")
            self.assertGreater(nr_info["nodes"], 0)
            flows, rep = project_nodered_flows(root)
            self.assertTrue(rep["valid"])
            self.assertGreater(len(flows), 0)

            chk = check_project(root)
            self.assertEqual(chk["cpu"], "C2-01CPU-2")
            self.assertIn("nodered", chk)

            cfg = parse_config(project_config(root))
            p3 = cfg["serial_ports"]["port3"]  # type: ignore[index]
            self.assertEqual(p3["baud"], 9600)
            self.assertEqual(p3["parity"], "none")
            self.assertEqual(p3["node_address"], 4)

            # CLI project deploy refuses without --commit and validates everything first
            self.assertEqual(
                main(["project", "deploy", str(root), "--port", "COM4", "--with-config", "--with-nodered", "--json"]),
                REFUSED,
            )
            # Duplicate init without --overwrite raises
            with self.assertRaises(ProjectError):
                init_project_nodered(root, host="192.168.1.11")


if __name__ == "__main__":
    unittest.main()
