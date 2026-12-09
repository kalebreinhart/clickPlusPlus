"""Offline tests for type-2 config, KOP Ethernet UDP 25425, and Modbus TCP 502."""

from __future__ import annotations

import json
import socket
import struct
import tempfile
import threading
import unittest
import zlib
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from clickplusplus.cli import main
from clickplusplus.client import Client, ProtocolError
from clickplusplus.config import (
    CONFIG_HEADER_KIND,
    ConfigError,
    parse_config,
    patch_ethernet,
)
from clickplusplus.crc import crc16
from clickplusplus.ethernet import (
    DISCOVERY_PAYLOAD,
    KopEthernetTransport,
    ModbusTcpClient,
    crc16_xmodem,
    kop_frame,
    kop_unframe,
    modbus_address,
    parse_discovery_reply,
)

# Real 69-byte KOP discovery reply captured from the bench C2-01CPU.
BENCH_DISCOVERY_REPLY = bytes.fromhex(
    "4b4f5000010027c53b004501668010000100c0a8010affffff0000000000"
    "00d07c29000b4d616368696e653100000000000000000000000000000000"
    "000000000000c4ffff"
)


def make_synthetic_config() -> bytes:
    """Build a valid minimal type-2 config image matching the bench layout."""
    payload_len = 0x07060 - 48
    buf = bytearray(16 + 32 + payload_len)
    head = CONFIG_HEADER_KIND + bytes(10)
    buf[0:16] = head + crc16(head).to_bytes(2, "little")
    buf[16:20] = bytes.fromhex("0002035a")
    buf[24:28] = payload_len.to_bytes(4, "big")
    buf[28:32] = (32).to_bytes(4, "big")
    buf[40] = 0xC4
    struct.pack_into("<8H", buf, 0x0030, *([0x000D] * 8))
    struct.pack_into("<5H", buf, 0x00C0, 4500, 2000, 500, 0, 1000)
    buf[0x07010:0x07014] = bytes((192, 168, 1, 10))
    buf[0x07014:0x07018] = bytes((255, 255, 255, 0))
    buf[0x07018:0x0701C] = bytes((0, 0, 0, 0))
    buf[0x0701C] = 0
    buf[0x0701D] = 2
    struct.pack_into(">4H", buf, 0x0701E, 1000, 60, 502, 60)
    buf[0x07030:0x07038] = b"Machine1"
    crc = zlib.crc32(buf[24:]) & 0xFFFFFFFF
    buf[20:24] = crc.to_bytes(4, "big")
    return bytes(buf)


class ConfigTests(unittest.TestCase):
    def test_parse_and_patch_ethernet(self) -> None:
        raw = make_synthetic_config()
        parsed = parse_config(raw)
        self.assertTrue(parsed["crc32_valid"])
        self.assertEqual(parsed["cpu_name"], "C2-01CPU")
        self.assertEqual(parsed["memory_sizes"], {"DS": 4500, "DD": 1000, "DH": 500, "DF": 500})
        eth = parsed["ethernet"]
        assert isinstance(eth, dict)
        self.assertEqual(eth["ip"], "192.168.1.10")
        self.assertEqual(eth["modbus_port"], 502)
        self.assertEqual(eth["plc_name"], "Machine1")

        updated = patch_ethernet(
            raw,
            ip="192.168.50.20",
            subnet_mask="255.255.255.0",
            gateway="192.168.50.1",
            modbus_port=1502,
            plc_name="BenchPLC",
        )
        again = parse_config(updated)
        self.assertTrue(again["crc32_valid"])
        self.assertNotEqual(again["crc32"], parsed["crc32"])
        eth2 = again["ethernet"]
        assert isinstance(eth2, dict)
        self.assertEqual(eth2["ip"], "192.168.50.20")
        self.assertEqual(eth2["gateway"], "192.168.50.1")
        self.assertEqual(eth2["modbus_port"], 1502)
        self.assertEqual(eth2["plc_name"], "BenchPLC")

    def test_cli_config_and_refused_firmware_write(self) -> None:
        raw = make_synthetic_config()
        with tempfile.TemporaryDirectory() as directory:
            src = Path(directory) / "cfg.bin"
            dst = Path(directory) / "cfg_new.bin"
            src.write_bytes(raw)
            buf = StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["config", "inspect", str(src), "--json"]), 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["config"]["ethernet"]["ip"], "192.168.1.10")

            buf = StringIO()
            with redirect_stdout(buf):
                self.assertEqual(
                    main([
                        "config", "set-ethernet", str(src), "--out", str(dst),
                        "--ip", "10.0.0.5", "--name", "TestPLC", "--json",
                    ]),
                    0,
                )
            out2 = json.loads(buf.getvalue())
            self.assertEqual(out2["config"]["ethernet"]["ip"], "10.0.0.5")
            self.assertTrue(out2["config"]["crc32_valid"])

            with redirect_stdout(StringIO()):
                code = main(["config", "write", str(dst), "--json"])
            self.assertEqual(code, 2)

        with self.assertRaises(ConfigError):
            patch_ethernet(raw, ip="not-an-ip")

        # Client must hard-refuse writing firmware (0x05) or factory block (0x06)
        from clickplusplus.transport import ScriptedTransport
        client = Client(ScriptedTransport([]))
        for forbidden in (0x05, 0x06, 0x04):
            with self.assertRaises(ProtocolError):
                client.write_image(b"\x00" * 16, file_type=forbidden)


class EthernetAndModbusTests(unittest.TestCase):
    def test_kop_crc_and_bench_discovery_reply(self) -> None:
        self.assertEqual(crc16_xmodem(DISCOVERY_PAYLOAD), 0xD5ED)
        pkt = kop_frame(DISCOVERY_PAYLOAD, seq=1)
        self.assertEqual(pkt.hex(), "4b4f50000100edd5040045016680")
        magic, seq, payload = kop_unframe(pkt)
        self.assertEqual((magic, seq, payload), (b"KOP\x00", 1, DISCOVERY_PAYLOAD))

        parsed = parse_discovery_reply(BENCH_DISCOVERY_REPLY, ("192.168.1.10", 25425))
        assert parsed is not None
        self.assertEqual(parsed["ip"], "192.168.1.10")
        self.assertEqual(parsed["subnet_mask"], "255.255.255.0")
        self.assertEqual(parsed["gateway"], "0.0.0.0")
        self.assertEqual(parsed["mac"], "00:D0:7C:29:00:0B")
        self.assertEqual(parsed["name"], "Machine1")
        self.assertEqual(parsed["cpu_name"], "C2-01CPU")
        self.assertTrue(parsed["transfer"])

        run_reply = bytes.fromhex(
            "4b4f500001008a513f00450166c110000100c0a8010affffff0000000000"
            "00d07c29000b4d616368696e653100000000000000000000000000000000"
            "000000000000c4035b00c00501"
        )
        parsed_run = parse_discovery_reply(run_reply, ("192.168.1.10", 25425))
        assert parsed_run is not None
        self.assertFalse(parsed_run["transfer"])
        self.assertEqual(parsed_run["firmware"], "3.91")
        self.assertEqual(parsed_run["cpu_name"], "C2-01CPU")

        # Real C2-01CPU-2 + C2-NRED replies captured read-only from Machine 1
        cpu2_reply = bytes.fromhex(
            "4b4f5000010000003f00450166c110000100c0a8010affffff0000000000"
            "00d07c2904a6" + "00" * 30 + "c7035b00c00501"
        )
        # Re-frame with valid KOP CRC
        cpu2_pkt = kop_frame(cpu2_reply[10:], seq=1)
        parsed_cpu2 = parse_discovery_reply(cpu2_pkt)
        assert parsed_cpu2 is not None
        self.assertEqual(parsed_cpu2["cpu_name"], "C2-01CPU-2")
        self.assertEqual(parsed_cpu2["kind"], "cpu")

        nred_payload = bytes.fromhex(
            "450166c610000100c0a8010bffffff000000000000d07c1f0236"
            "43322d4e524544204d6f64756c6500000000000000000000000000000000"
            "03010001000000"
        )
        parsed_nred = parse_discovery_reply(kop_frame(nred_payload, seq=2))
        assert parsed_nred is not None
        self.assertEqual(parsed_nred["kind"], "option")
        self.assertEqual(parsed_nred["cpu_name"], "C2-NRED")
        self.assertEqual(parsed_nred["ip"], "192.168.1.11")

        from clickplusplus.ethernet import parse_option_slots
        raw_slots = bytes.fromhex(
            "0101080600c000c4000000000000000043322d31344431202020202020202020"
            "2113000000c000c4000000000100006443325f4e524544202020202020202020"
            + "00" * 64
        )
        slots = parse_option_slots(raw_slots)
        self.assertEqual(len(slots), 2)
        self.assertEqual(slots[0]["module"], "C2-14D1")
        self.assertEqual((slots[0]["inputs"], slots[0]["outputs"]), (8, 6))
        self.assertEqual(slots[1]["module"], "C2-NRED")
        self.assertEqual(slots[1]["firmware"], "1.0.100")

    def test_kop_ethernet_transport_round_trip(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

        def serve_once() -> None:
            data, addr = server.recvfrom(4096)
            _m, seq, body = kop_unframe(data)
            assert body == bytes.fromhex("4d01650000")
            reply = bytearray(45)
            reply[0:7] = bytes.fromhex("4d01650028c47d")
            server.sendto(kop_frame(bytes(reply), seq=seq), addr)

        t = threading.Thread(target=serve_once, daemon=True)
        t.start()
        try:
            with KopEthernetTransport("127.0.0.1", port=port) as link:
                ident = Client(link).identity()
            self.assertEqual(ident["type_byte"], 0xC4)
            self.assertTrue(ident["transfer"])
        finally:
            t.join(timeout=2.0)
            server.close()

    def test_modbus_address_map_and_tcp_client(self) -> None:
        self.assertEqual(modbus_address("X1")["address"], 0)
        self.assertEqual(modbus_address("X101")["address"], 32)
        self.assertEqual(modbus_address("X201")["address"], 64)
        self.assertEqual(modbus_address("Y301")["address"], 8288)
        self.assertEqual(modbus_address("C301")["address"], 16684)
        self.assertEqual(modbus_address("DS401")["address"], 400)
        self.assertEqual(modbus_address("DD1")["address"], 16384)
        self.assertEqual(modbus_address("CTD1")["address"], 49152)
        self.assertEqual(modbus_address("DF1")["address"], 28672)

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        received: list[bytes] = []

        def serve() -> None:
            conn, _ = srv.accept()
            with conn:
                for _ in range(3):
                    hdr = conn.recv(7)
                    if not hdr:
                        break
                    txid, _p, length, unit = struct.unpack(">HHHB", hdr)
                    pdu = conn.recv(length - 1)
                    received.append(pdu)
                    fc = pdu[0]
                    if fc == 0x03:
                        # Return int32 = 100000 in CLICK low-word-first order
                        lo, hi = struct.unpack("<HH", struct.pack("<i", 100000))
                        body = struct.pack(">BBHH", 0x03, 4, lo, hi)
                    elif fc == 0x01:
                        body = struct.pack(">BBB", 0x01, 1, 0b00000101)
                    elif fc == 0x06:
                        body = pdu
                    else:
                        body = bytes((fc | 0x80, 0x01))
                    conn.sendall(struct.pack(">HHHB", txid, 0, len(body) + 1, unit) + body)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            with ModbusTcpClient("127.0.0.1", port=port) as mb:
                self.assertEqual(mb.read("CTD1", count=1), [100000])
                self.assertEqual(mb.read("C301", count=3), [True, False, True])
                mb.write("DS401", [25])
            self.assertEqual(received[2], struct.pack(">BHH", 0x06, 400, 25))
        finally:
            t.join(timeout=2.0)
            srv.close()


if __name__ == "__main__":
    unittest.main()
