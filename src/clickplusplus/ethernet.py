"""Zero-dependency Ethernet transport (KOP UDP 25425) and Modbus TCP (port 502).

CLICK PLUS CPUs speak two Ethernet protocols:

1. **KOP over UDP port 25425** (``CommEx.dll`` ``CEtherKOP``):
   - 10-byte header: ``b"KOP\\x00"`` + uint16 LE seq + uint16 LE CRC-16/XMODEM
     over payload + uint16 LE payload length.
   - Channel ``0x45`` (``'E'``): broadcast discovery (``45 01 66 80``) returns
     IP, mask, gateway, MAC, PLC name, and CPU type byte even across subnets.
   - Channel ``0x4D`` (``'M'``): wraps the exact same ``01 65 <payload>`` frames
     used over USB (without trailing Modbus CRC-16), plugging straight into
     ``Client``.
2. **Modbus TCP on port 502** (standard MBAP framing):
   - Runtime read/write of ``X``, ``Y``, ``C``, ``T``, ``CT``, ``SC``, ``DS``,
     ``DD``, ``DH``, ``DF``, ``TD``, ``CTD``, ``SD``, ``XD``, and ``YD``.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from typing import Any

from .config import CPU_TYPE_NAMES, INTELLIGENT_MODULE_NAMES
from .crc import frame
from .transport import TransportError

KOP_MAGIC = b"KOP\x00"
KOP_PORT = 25425
MODBUS_TCP_PORT = 502
DISCOVERY_PAYLOAD = bytes.fromhex("45016680")
C2INT_DISCOVERY_PAYLOAD = bytes.fromhex("45016686")


class EthernetError(TransportError):
    pass


class ModbusError(Exception):
    pass


def crc16_xmodem(data: bytes) -> int:
    """CRC-16/XMODEM (poly 0x1021, init 0x0000), matching CommEx.dll."""
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def kop_frame(payload: bytes, seq: int = 1, magic: bytes = KOP_MAGIC) -> bytes:
    crc = crc16_xmodem(payload)
    return magic + struct.pack("<HHH", seq & 0xFFFF, crc, len(payload)) + payload


def kop_unframe(packet: bytes) -> tuple[bytes, int, bytes]:
    if len(packet) < 10:
        raise EthernetError(f"KOP packet too short ({len(packet)} bytes)")
    magic = packet[:4]
    seq, stored_crc, length = struct.unpack_from("<HHH", packet, 4)
    payload = packet[10 : 10 + length]
    if len(payload) != length:
        raise EthernetError(
            f"KOP payload truncated (expected {length} bytes, got {len(payload)})"
        )
    computed = crc16_xmodem(payload)
    if computed != stored_crc:
        raise EthernetError(
            f"KOP CRC-16 mismatch (stored 0x{stored_crc:04X}, computed 0x{computed:04X})"
        )
    return magic, seq, payload


def parse_discovery_reply(packet: bytes, source: tuple[str, int] | None = None) -> dict[str, Any] | None:
    magic, _seq, payload = kop_unframe(packet)
    if magic != KOP_MAGIC or len(payload) < 58 or payload[:3] != DISCOVERY_PAYLOAD[:3]:
        return None
    kind_byte = payload[3]
    if kind_byte not in (0x80, 0xC1, 0xC6):
        return None
    ip = str(ipaddress.IPv4Address(payload[8:12]))
    mask = str(ipaddress.IPv4Address(payload[12:16]))
    gateway = str(ipaddress.IPv4Address(payload[16:20]))
    mac = ":".join(f"{b:02X}" for b in payload[20:26])
    name = payload[26:56].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    type_byte = payload[56]
    is_int = kind_byte == 0xC6
    if is_int:
        model = INTELLIGENT_MODULE_NAMES.get(type_byte, f"unknown-int-0x{type_byte:02X}")
    else:
        model = CPU_TYPE_NAMES.get(type_byte, f"unknown-0x{type_byte:02X}")
    record: dict[str, Any] = {
        "kind": "option" if is_int else "cpu",
        "ip": ip,
        "subnet_mask": mask,
        "gateway": gateway,
        "mac": mac,
        "name": name,
        "cpu_type_byte": type_byte,
        "cpu_name": model,
        "transfer": kind_byte == 0x80,
    }
    if len(payload) >= 59 and kind_byte == 0xC1:
        record["firmware"] = f"{payload[57]}.{payload[58]:02d}"
    if source is not None:
        record["source_ip"] = source[0]
        record["source_port"] = source[1]
    return record


def _local_ipv4_addresses() -> list[str]:
    found: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = str(info[4][0])
            if not ip.startswith("127.") and ip not in found:
                found.append(ip)
    except OSError:
        pass
    if "0.0.0.0" not in found:
        found.append("0.0.0.0")
    return found


def discover_plcs(
    timeout: float = 1.5,
    bind_ip: str = "",
    broadcast_ip: str = "255.255.255.255",
    port: int = KOP_PORT,
) -> list[dict[str, Any]]:
    """Broadcast KOP discovery on UDP 25425 for C2 CPUs and C2-Int option modules."""
    bind_list = [bind_ip] if bind_ip else _local_ipv4_addresses()
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    packets = (kop_frame(DISCOVERY_PAYLOAD, seq=1), kop_frame(C2INT_DISCOVERY_PAYLOAD, seq=2))
    per_iface_timeout = max(0.3, min(timeout, 0.8))
    for local_ip in bind_list:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((local_ip, 0))
            sock.settimeout(per_iface_timeout)
            for pkt in packets:
                sock.sendto(pkt, (broadcast_ip, port))
            while True:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    break
                try:
                    parsed = parse_discovery_reply(data, addr)
                except EthernetError:
                    continue
                if parsed is not None:
                    key = (parsed["mac"], parsed["ip"])
                    seen[key] = parsed
        except OSError:
            continue
        finally:
            sock.close()
    return sorted(seen.values(), key=lambda row: (row["kind"], row["ip"], row["mac"]))


def parse_option_slots(raw_128: bytes) -> list[dict[str, Any]]:
    """Decode the 128-byte scratchpad 0x0C30 GetIOPlusModuleInformation block."""
    slots: list[dict[str, Any]] = []
    for idx in range(4):
        rec = raw_128[idx * 32 : (idx + 1) * 32]
        if len(rec) < 32 or not any(rec):
            continue
        name = rec[16:32].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        if not name:
            continue
        entry: dict[str, Any] = {
            "slot": idx + 1,
            "module": name.replace("_", "-"),
            "raw_name": name,
            "code_hex": rec[0:2].hex(),
            "inputs": rec[2],
            "outputs": rec[3],
        }
        if any(rec[12:16]):
            entry["firmware"] = f"{rec[12]}.{rec[13]}.{int.from_bytes(rec[14:16], 'big')}"
        slots.append(entry)
    return slots


def read_option_slots(
    host: str,
    port: int = KOP_PORT,
    *,
    bind_ip: str = "",
    timeout: float = 2.0,
) -> list[dict[str, Any]]:
    """Read live installed option-slot modules in RUN mode via 0x43 0x0C30 0x0080."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if bind_ip:
            sock.bind((bind_ip, 0))
        per_try = max(0.4, min(timeout, 0.8))
        sock.settimeout(per_try)
        for attempt in range(1, 4):
            wire = kop_frame(bytes.fromhex("4d01430c300080"), seq=attempt)
            sock.sendto(wire, (host, port))
            try:
                data, _addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            magic, _seq, body = kop_unframe(data)
            if magic != KOP_MAGIC or len(body) < 4 or body[0] != 0x4D or body[2] != 0x43:
                raise EthernetError(f"unexpected option-slot reply {body.hex()}")
            return parse_option_slots(body[4:])
        return []
    except OSError as exc:
        raise EthernetError(f"option-slot query failed for {host}:{port}: {exc}") from exc
    finally:
        sock.close()


class KopEthernetTransport:
    """UDP 25425 KOP transport compatible with ``clickplusplus.client.Client``."""

    def __init__(
        self,
        host: str,
        port: int = KOP_PORT,
        *,
        bind_ip: str = "",
        broadcast: bool = False,
        station: int = 1,
    ) -> None:
        self.host = host
        self.port = port
        self.bind_ip = bind_ip
        self.broadcast = broadcast or host == "255.255.255.255"
        self.station = station
        self._sock: socket.socket | None = None
        self._seq = 0

    def __enter__(self) -> KopEthernetTransport:
        self.open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def open(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            if self.broadcast:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if self.bind_ip:
                sock.bind((self.bind_ip, 0))
        except OSError as exc:
            sock.close()
            raise EthernetError(f"cannot open UDP socket for {self.host}:{self.port}: {exc}") from exc
        self._sock = sock

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def exchange(self, payload: bytes, timeout: float) -> bytes:
        if self._sock is None:
            raise EthernetError("Ethernet transport is not open")
        self._seq = (self._seq + 1) & 0xFFFF or 1
        wire = kop_frame(bytes((0x4D, self.station, 0x65)) + payload, seq=self._seq)
        self._sock.settimeout(timeout)
        try:
            self._sock.sendto(wire, (self.host, self.port))
            while True:
                data, _addr = self._sock.recvfrom(4096)
                magic, _seq, body = kop_unframe(data)
                if magic != KOP_MAGIC or len(body) < 3 or body[0] != 0x4D:
                    continue
                return frame(body[1:])
        except socket.timeout as exc:
            raise TimeoutError(f"no KOP reply from {self.host}:{self.port}") from exc
        except OSError as exc:
            raise EthernetError(f"UDP exchange failed with {self.host}:{self.port}: {exc}") from exc


def _xy_modbus_offset(number: int) -> int:
    k = number - 1
    if 20 <= k <= 35:
        k -= 4
    return (k // 100) * 32 + (k % 100)


def modbus_address(text: str) -> dict[str, Any]:
    """Map a CLICK address (e.g. ``C301``, ``DS401``, ``X201``, ``CTD1``) to Modbus 0-based offset."""
    upper = text.strip().upper()
    if upper.startswith("CTD"):
        n = int(upper[3:])
        if not 1 <= n <= 250:
            raise ModbusError(f"{text} is outside CTD1-CTD250")
        return {"memory": "CTD", "kind": "holding", "address": 49152 + 2 * (n - 1), "width": 2, "dtype": "int32"}
    if upper.startswith("TXT"):
        n = int(upper[3:])
        if not 1 <= n <= 1000:
            raise ModbusError(f"{text} is outside TXT1-TXT1000")
        return {"memory": "TXT", "kind": "holding", "address": 36864 + (n - 1) // 2, "width": 1, "dtype": "uint16"}
    if upper.startswith("CT"):
        n = int(upper[2:])
        if not 1 <= n <= 250:
            raise ModbusError(f"{text} is outside CT1-CT250")
        return {"memory": "CT", "kind": "coil", "address": 49152 + (n - 1), "width": 1, "dtype": "bit"}
    if upper.startswith("TD"):
        n = int(upper[2:])
        if not 1 <= n <= 500:
            raise ModbusError(f"{text} is outside TD1-TD500")
        return {"memory": "TD", "kind": "holding", "address": 45056 + (n - 1), "width": 1, "dtype": "int16"}
    if upper.startswith("SD"):
        n = int(upper[2:])
        if not 1 <= n <= 1000:
            raise ModbusError(f"{text} is outside SD1-SD1000")
        return {"memory": "SD", "kind": "holding", "address": 61440 + (n - 1), "width": 1, "dtype": "int16"}
    if upper.startswith("SC"):
        n = int(upper[2:])
        if not 1 <= n <= 1000:
            raise ModbusError(f"{text} is outside SC1-SC1000")
        return {"memory": "SC", "kind": "coil", "address": 61440 + (n - 1), "width": 1, "dtype": "bit"}
    if upper.startswith("DS"):
        n = int(upper[2:])
        if not 1 <= n <= 4500:
            raise ModbusError(f"{text} is outside DS1-DS4500")
        return {"memory": "DS", "kind": "holding", "address": n - 1, "width": 1, "dtype": "int16"}
    if upper.startswith("DD"):
        n = int(upper[2:])
        if not 1 <= n <= 1000:
            raise ModbusError(f"{text} is outside DD1-DD1000")
        return {"memory": "DD", "kind": "holding", "address": 16384 + 2 * (n - 1), "width": 2, "dtype": "int32"}
    if upper.startswith("DH"):
        n = int(upper[2:])
        if not 1 <= n <= 500:
            raise ModbusError(f"{text} is outside DH1-DH500")
        return {"memory": "DH", "kind": "holding", "address": 24576 + (n - 1), "width": 1, "dtype": "uint16"}
    if upper.startswith("DF"):
        n = int(upper[2:])
        if not 1 <= n <= 500:
            raise ModbusError(f"{text} is outside DF1-DF500")
        return {"memory": "DF", "kind": "holding", "address": 28672 + 2 * (n - 1), "width": 2, "dtype": "float32"}
    if upper.startswith("XD"):
        is_u = upper.endswith("U")
        n = int(upper[2:-1] if is_u else upper[2:])
        if not 0 <= n <= 8:
            raise ModbusError(f"{text} is outside XD0-XD8")
        return {"memory": "XD", "kind": "input_reg", "address": 57344 + 2 * n + (1 if is_u else 0), "width": 1, "dtype": "uint16"}
    if upper.startswith("YD"):
        is_u = upper.endswith("U")
        n = int(upper[2:-1] if is_u else upper[2:])
        if not 0 <= n <= 8:
            raise ModbusError(f"{text} is outside YD0-YD8")
        return {"memory": "YD", "kind": "holding", "address": 57856 + 2 * n + (1 if is_u else 0), "width": 1, "dtype": "uint16"}
    if upper.startswith("X") and upper[1:].isdigit():
        n = int(upper[1:])
        return {"memory": "X", "kind": "discrete", "address": _xy_modbus_offset(n), "width": 1, "dtype": "bit"}
    if upper.startswith("Y") and upper[1:].isdigit():
        n = int(upper[1:])
        return {"memory": "Y", "kind": "coil", "address": 8192 + _xy_modbus_offset(n), "width": 1, "dtype": "bit"}
    if upper.startswith("C") and upper[1:].isdigit():
        n = int(upper[1:])
        if not 1 <= n <= 2000:
            raise ModbusError(f"{text} is outside C1-C2000")
        return {"memory": "C", "kind": "coil", "address": 16384 + (n - 1), "width": 1, "dtype": "bit"}
    if upper.startswith("T") and upper[1:].isdigit():
        n = int(upper[1:])
        if not 1 <= n <= 500:
            raise ModbusError(f"{text} is outside T1-T500")
        return {"memory": "T", "kind": "coil", "address": 45056 + (n - 1), "width": 1, "dtype": "bit"}
    raise ModbusError(f"unsupported CLICK Modbus address {text!r}")


class ModbusTcpClient:
    """Zero-dependency Modbus TCP client for CLICK runtime data on port 502."""

    def __init__(
        self,
        host: str,
        port: int = MODBUS_TCP_PORT,
        *,
        unit: int = 1,
        timeout: float = 2.0,
    ) -> None:
        self.host = host
        self.port = port
        self.unit = unit
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._txid = 0

    def __enter__(self) -> ModbusTcpClient:
        self.open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def open(self) -> None:
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            self._sock.settimeout(self.timeout)
        except OSError as exc:
            raise ModbusError(f"cannot connect Modbus TCP {self.host}:{self.port}: {exc}") from exc

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def _recv_exact(self, n: int) -> bytes:
        assert self._sock is not None
        buf = bytearray()
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise ModbusError("Modbus TCP connection closed unexpectedly")
            buf.extend(chunk)
        return bytes(buf)

    def _pdu(self, pdu: bytes) -> bytes:
        if self._sock is None:
            raise ModbusError("Modbus TCP client is not connected")
        self._txid = (self._txid + 1) & 0xFFFF or 1
        mbap = struct.pack(">HHHB", self._txid, 0, len(pdu) + 1, self.unit)
        try:
            self._sock.sendall(mbap + pdu)
            header = self._recv_exact(7)
            rx_txid, proto, length, _unit = struct.unpack(">HHHB", header)
            if proto != 0 or rx_txid != self._txid or length < 2:
                raise ModbusError(f"unexpected MBAP header {header.hex()}")
            reply = self._recv_exact(length - 1)
        except OSError as exc:
            raise ModbusError(f"Modbus TCP I/O error: {exc}") from exc
        if reply[0] & 0x80:
            code = reply[1] if len(reply) > 1 else 0
            raise ModbusError(f"Modbus exception fc=0x{reply[0] & 0x7F:02X} code=0x{code:02X}")
        return reply

    def read(self, address: str, count: int = 1) -> list[int | float | bool]:
        if count < 1:
            raise ModbusError("count must be >= 1")
        spec = modbus_address(address)
        kind = spec["kind"]
        base = int(spec["address"])
        width = int(spec["width"])
        dtype = str(spec["dtype"])
        if kind in ("coil", "discrete"):
            fc = 0x01 if kind == "coil" else 0x02
            reply = self._pdu(struct.pack(">BHH", fc, base, count))
            data = reply[2:]
            return [bool((data[i // 8] >> (i % 8)) & 1) for i in range(count)]
        fc = 0x03 if kind == "holding" else 0x04
        reg_count = count * width
        reply = self._pdu(struct.pack(">BHH", fc, base, reg_count))
        regs = list(struct.unpack(f">{reg_count}H", reply[2 : 2 + reg_count * 2]))
        if dtype == "int16":
            return [r - 0x10000 if r >= 0x8000 else r for r in regs]
        if dtype == "uint16":
            return regs
        if dtype == "int32":
            out_i32: list[int | float | bool] = []
            for i in range(0, len(regs), 2):
                # CLICK 32-bit Modbus words are low-word first (CDAB / word-swapped)
                raw = struct.pack("<HH", regs[i], regs[i + 1])
                out_i32.append(struct.unpack("<i", raw)[0])
            return out_i32
        if dtype == "float32":
            out_f32: list[int | float | bool] = []
            for i in range(0, len(regs), 2):
                raw = struct.pack("<HH", regs[i], regs[i + 1])
                out_f32.append(struct.unpack("<f", raw)[0])
            return out_f32
        raise ModbusError(f"unsupported dtype {dtype}")

    def write(self, address: str, values: list[int | float | bool]) -> None:
        if not values:
            raise ModbusError("at least one value is required")
        spec = modbus_address(address)
        kind = spec["kind"]
        base = int(spec["address"])
        dtype = str(spec["dtype"])
        if kind == "discrete" or kind == "input_reg":
            raise ModbusError(f"{address} is read-only over Modbus")
        if kind == "coil":
            bits = [1 if bool(v) else 0 for v in values]
            if len(bits) == 1:
                self._pdu(struct.pack(">BHH", 0x05, base, 0xFF00 if bits[0] else 0x0000))
                return
            byte_count = (len(bits) + 7) // 8
            packed = bytearray(byte_count)
            for i, b in enumerate(bits):
                if b:
                    packed[i // 8] |= 1 << (i % 8)
            self._pdu(struct.pack(">BHHB", 0x0F, base, len(bits), byte_count) + bytes(packed))
            return
        regs: list[int] = []
        for v in values:
            if dtype == "int16":
                regs.append(int(v) & 0xFFFF)
            elif dtype == "uint16":
                regs.append(int(v) & 0xFFFF)
            elif dtype == "int32":
                lo, hi = struct.unpack("<HH", struct.pack("<i", int(v)))
                regs.extend((lo, hi))
            elif dtype == "float32":
                lo, hi = struct.unpack("<HH", struct.pack("<f", float(v)))
                regs.extend((lo, hi))
        if len(regs) == 1:
            self._pdu(struct.pack(">BHH", 0x06, base, regs[0]))
            return
        self._pdu(
            struct.pack(">BHHB", 0x10, base, len(regs), len(regs) * 2)
            + struct.pack(f">{len(regs)}H", *regs)
        )
