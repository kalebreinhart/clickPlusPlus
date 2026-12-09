"""Type-1 ladder and Type-2 system-config file read/write over command 0x65.

Works identically over USB CDC-ACM (``SerialTransport``) and Ethernet KOP UDP
port 25425 (``KopEthernetTransport``).

Subcommands accepted by C2 CPUs after transfer mode:

- ``00 00`` identity. Byte 5 ``0x7D`` means transfer mode.
- ``03 <type> <size be32>`` announce. Reply byte 3 ``0`` is success.
- ``02 <type>`` poll, only when announce byte 3 is 1.
- ``04 <type> <off be32> <len>`` read, max 0xFA. Data starts at byte 4.
- ``05 <type> <off be32> <len> <data>`` write, max 0xF4. Success is 6 bytes,
  byte 3 ``0``.
- ``15 00`` plus 38 zero bytes, only when a reply's byte 3 is 4.
- ``10 FE`` enters transfer mode and resets USB. It is not sent when
  identity byte 5 is already ``0x7D``.

Writes are strictly restricted to ``WRITABLE_FILE_TYPES = {0x01, 0x02}``.
Firmware (``0x05``) and factory hardware blocks (``0x06``) are never written.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

from .transport import PortReset, SerialTransport, TransportError

WRITE_MAX = 0xF4
READ_MAX = 0xFA
FILE_TYPE = 0x01
CONFIG_FILE_TYPE = 0x02
WRITABLE_FILE_TYPES = frozenset({FILE_TYPE, CONFIG_FILE_TYPE})
SCAN_LIMIT = 65536
MAX_WRITE_BYTES = 262144


class ExchangeTransport(Protocol):
    def exchange(self, payload: bytes, timeout: float) -> bytes: ...


class ProtocolError(Exception):
    pass


class AlreadyInTransfer(ProtocolError):
    pass


MODE_STOP = 0x00
MODE_RUN = 0x03
MODE_STOP_CMD = 0x80
MODE_RUN_CMD = 0x82
MODE_TRANSFER = 0x7D

MODE_NAMES: dict[int, str] = {
    MODE_STOP: "stop",
    0x02: "run",
    MODE_RUN: "run",
    MODE_TRANSFER: "transfer",
}


class Client:
    def __init__(self, transport: ExchangeTransport) -> None:
        self.transport = transport

    def identity(self) -> dict[str, object]:
        reply = self._exchange(bytes((0x00, 0x00)), timeout=2.0)
        if len(reply) < 6 or reply[0] != 0x01 or reply[1] != 0x65:
            raise ProtocolError(f"identity reply {reply.hex()}")
        mode = reply[5]
        return {
            "raw_hex": reply.hex(),
            "nbytes": len(reply),
            "type_byte": reply[4],
            "mode": mode,
            "mode_name": MODE_NAMES.get(mode, f"0x{mode:02X}"),
            "transfer": mode == MODE_TRANSFER,
        }

    def require_transfer(self) -> dict[str, object]:
        ident = self.identity()
        if not ident["transfer"]:
            mode = ident["mode"]
            raise ProtocolError(
                f"CPU identity byte 5 is 0x{mode:02X}. "
                "File access on this CPU answered after transfer mode (0x7D). "
                "clickplusplus transfer --commit enters it and resets USB."
            )
        return ident

    def enter_transfer(self) -> None:
        """Send mode 0xFE (auto-stopping RUN first if needed).

        Raises AlreadyInTransfer when byte 5 is already 0x7D.
        """
        ident = self.identity()
        if ident["transfer"]:
            raise AlreadyInTransfer("identity byte 5 is already 0x7D; mode FE was not sent")
        if ident["mode"] != MODE_STOP:
            # C2 CPUs reject 0x10 0xFE with status 0x90 0x04 while in RUN mode.
            self.set_mode("stop")
        try:
            reply = self._exchange(bytes((0x10, 0xFE)), timeout=2.0)
        except PortReset:
            return
        if len(reply) < 4 or reply[2] != 0x10 or reply[3] != 0x7D:
            raise ProtocolError(f"mode reply {reply.hex()}")

    def reset_plc(self) -> None:
        """Send ResetPLC (0x0F 0x00) to reboot out of transfer mode back to normal mode."""
        try:
            reply = self._exchange(bytes((0x0F, 0x00)), timeout=2.0)
        except PortReset:
            return
        if len(reply) < 4 or reply[2] != 0x0F or reply[3] != 0x00:
            raise ProtocolError(f"reset reply {reply.hex()}")

    def set_mode(self, mode: str | int) -> int:
        """Switch PLC operating mode via ``0x65 0x10 <mode>``.

        Verified from ``CLICK.exe`` (``0x006000C7`` / ``0x00600446``) and live
        ``C2-01CPU-2``: ``run`` sends ``0x82`` (reply status ``0x02``, identity
        mode becomes ``0x03``), and ``stop`` sends ``0x80`` (or ``0x00``;
        reply status ``0x00``, identity mode becomes ``0x00``). Refuses when the
        CPU is in transfer mode (use ``reset_plc()`` first).
        """
        if isinstance(mode, str):
            low = mode.strip().lower()
            if low == "run":
                code = MODE_RUN_CMD
            elif low == "stop":
                code = MODE_STOP_CMD
            else:
                raise ProtocolError(f"mode must be 'run' or 'stop', got {mode!r}")
        elif mode in (MODE_STOP, MODE_STOP_CMD, MODE_RUN_CMD):
            code = mode
        else:
            raise ProtocolError(
                f"mode byte must be 0x00/0x80 (stop) or 0x82 (run), got 0x{mode:02X}"
            )
        ident = self.identity()
        if ident["transfer"]:
            raise ProtocolError("CPU is in transfer mode (0x7D); run 'reset --commit' before changing mode")
        reply = self._exchange(bytes((0x10, code)), timeout=2.0)
        if len(reply) < 4 or reply[2] != 0x10:
            raise ProtocolError(f"mode change reply {reply.hex()}")
        return reply[3]

    def login(self, username: str = "", password: str = "") -> None:
        """Authenticate a RUN-mode session via 0x65 0x15 0x00 (14B user + 24B pass)."""
        u_bytes = username.encode("ascii")
        p_bytes = password.encode("ascii")
        if len(u_bytes) > 14 or len(p_bytes) > 24:
            raise ProtocolError("username (max 14) or password (max 24) exceeds field size")
        payload = bytes((0x15, 0x00)) + u_bytes.ljust(14, b"\x00") + p_bytes.ljust(24, b"\x00")
        reply = self._exchange(payload, timeout=2.0)
        if len(reply) != 6 or reply[2] != 0x15 or reply[3] != 0x00:
            raise ProtocolError(f"login rejected: {reply.hex()}")

    def read_run_file(
        self,
        file_type: int = FILE_TYPE,
        *,
        username: str = "",
        password: str = "",
    ) -> bytes:
        """Read a CPU file in RUN mode (after 0x15 login) without entering transfer mode.

        In RUN mode, ``0x04`` starts directly at the 32-byte preamble (without the
        16-byte transfer-mode wrapper header). Returns the raw preamble + payload bytes.
        """
        if username or password:
            self.login(username, password)
        head = self.read_exact(32, file_type=file_type)
        declared_len = int.from_bytes(head[8:12], "big")
        hdr_len = int.from_bytes(head[12:16], "big")
        total = (hdr_len if hdr_len else 16) + declared_len
        if total < 32 or total > MAX_WRITE_BYTES:
            raise ProtocolError(
                f"RUN-mode file 0x{file_type:02X} declared total {total} is outside 32..{MAX_WRITE_BYTES}"
            )
        if total == 32:
            return head
        rest = bytearray()
        offset = 32
        while offset < total:
            count = min(READ_MAX, total - offset)
            rest.extend(self._read_chunk(offset, count, file_type))
            offset += count
        return head + bytes(rest)

    def read_exact(self, length: int, file_type: int = FILE_TYPE) -> bytes:
        if length < 0:
            raise ProtocolError("length is negative")
        parts = bytearray()
        while len(parts) < length:
            count = min(READ_MAX, length - len(parts))
            parts.extend(self._read_chunk(len(parts), count, file_type))
        return bytes(parts)

    def read_file(self, file_type: int = CONFIG_FILE_TYPE) -> bytes:
        """Read a preamble-framed CPU file using its declared length."""
        self.require_transfer()
        head = self.read_exact(48, file_type=file_type)
        declared_len = int.from_bytes(head[24:28], "big")
        hdr_len = int.from_bytes(head[28:32], "big")
        total = 16 + hdr_len + declared_len
        if total < 48 or total > MAX_WRITE_BYTES:
            raise ProtocolError(
                f"file type 0x{file_type:02X} declared total {total} bytes is outside 48..{MAX_WRITE_BYTES}"
            )
        if total == 48:
            return head
        rest = bytearray()
        offset = 48
        while offset < total:
            count = min(READ_MAX, total - offset)
            rest.extend(self._read_chunk(offset, count, file_type))
            offset += count
        return head + bytes(rest)

    def read_scan(self, file_type: int = FILE_TYPE) -> bytes:
        """Read until a chunk is padding. Trailing 0xFF bytes are dropped.

        A bare EOP survives that trim. An EOP stored with an FFFF operand
        at the end of the file comes back as bare EOP; the CPU accepts both.
        """
        parts = bytearray()
        offset = 0
        while offset < SCAN_LIMIT:
            chunk = self._read_chunk(offset, READ_MAX, file_type)
            if not chunk or set(chunk) == {0xFF}:
                break
            trimmed = chunk.rstrip(b"\xff")
            parts.extend(trimmed)
            offset += len(chunk)
            if trimmed != chunk or len(chunk) < READ_MAX:
                break
        return bytes(parts)

    def write_image(self, image: bytes, file_type: int = FILE_TYPE) -> bytes:
        """Announce, write, and return the exact-length readback."""
        if file_type not in WRITABLE_FILE_TYPES:
            raise ProtocolError(
                f"refusing to write file type 0x{file_type:02X}; "
                "only type 0x01 (ladder) and type 0x02 (system config) may be written"
            )
        limit = SCAN_LIMIT if file_type == FILE_TYPE else MAX_WRITE_BYTES
        if not image or len(image) > limit:
            raise ProtocolError(f"image length {len(image)} is outside 1..{limit}")
        self.require_transfer()
        self._announce(len(image), file_type)
        offset = 0
        while offset < len(image):
            chunk = image[offset : offset + WRITE_MAX]
            self._write_chunk(offset, chunk, file_type)
            offset += len(chunk)
        readback = self.read_exact(len(image), file_type=file_type)
        if readback != image:
            raise ProtocolError("readback does not match the image written")
        return readback

    def _announce(self, size: int, file_type: int) -> None:
        payload = bytes((0x03, file_type)) + size.to_bytes(4, "big")
        for _attempt in range(3):
            try:
                reply = self._exchange(payload, timeout=6.0)
            except TimeoutError:
                continue
            status = reply[3] if len(reply) == 6 else -1
            if status == 0:
                return
            if status == 1:
                self._poll(file_type)
                return
            if status == 4:
                self._account()
                continue
        raise ProtocolError(f"announce of {size} bytes was not accepted")

    def _poll(self, file_type: int) -> None:
        payload = bytes((0x02, file_type))
        for _attempt in range(15):
            reply = self._exchange(payload, timeout=2.0)
            status = reply[3] if len(reply) == 6 else -1
            if status == 0:
                return
            if status == 4:
                self._account()
                continue
            if status != 1:
                break
        raise ProtocolError("announce stayed busy")

    def _write_chunk(self, offset: int, data: bytes, file_type: int) -> None:
        if not 1 <= len(data) <= WRITE_MAX:
            raise ProtocolError(f"chunk length {len(data)} is outside 1..{WRITE_MAX}")
        payload = (
            bytes((0x05, file_type))
            + offset.to_bytes(4, "big")
            + bytes((len(data),))
            + data
        )
        self._status_retry(
            payload,
            lambda reply: reply if len(reply) == 6 and reply[3] == 0 else None,
        )

    def _read_chunk(self, offset: int, count: int, file_type: int) -> bytes:
        if not 1 <= count <= READ_MAX:
            raise ProtocolError(f"read length {count} is outside 1..{READ_MAX}")
        payload = bytes((0x04, file_type)) + offset.to_bytes(4, "big") + bytes((count,))

        def accept(reply: bytes) -> bytes | None:
            if len(reply) == count + 6 and reply[3] == count:
                return reply[4:-2]
            return None

        return self._status_retry(payload, accept)

    def _status_retry(self, payload: bytes, accept):
        last = "silence"
        for _attempt in range(5):
            try:
                reply = self._exchange(payload, timeout=2.0)
            except TimeoutError:
                last = "silence"
                continue
            last = reply.hex()
            # A 6-byte frame with byte 3 == 4 asks for the account.
            # A read of 4 data bytes is longer than 6 and is not that ask.
            if len(reply) == 6 and reply[3] == 4:
                self._account()
                continue
            got = accept(reply)
            if got is not None:
                return got
        raise ProtocolError(f"file command failed, last reply {last}")

    def _account(self) -> None:
        self._exchange(bytes((0x15, 0x00)) + bytes(38), timeout=2.0)

    def _exchange(self, payload: bytes, timeout: float) -> bytes:
        try:
            return self.transport.exchange(payload, timeout)
        except TimeoutError as exc:
            raise TimeoutError(str(exc)) from exc
        except TransportError:
            raise


def wait_for_transfer(
    path: str,
    seconds: float = 15.0,
    transport_factory: Callable[[], object] | None = None,
) -> dict[str, object]:
    """Reopen after mode FE until identity byte 5 is 0x7D."""
    deadline = time.monotonic() + seconds
    last: object = "port did not return"
    while time.monotonic() < deadline:
        time.sleep(0.4)
        try:
            ctx = transport_factory() if transport_factory is not None else SerialTransport(path)
            with ctx as transport:  # type: ignore[attr-defined]
                ident = Client(transport).identity()
        except (OSError, ProtocolError, TransportError, TimeoutError) as exc:
            last = str(exc)
            continue
        if ident["transfer"]:
            return ident
        last = f"identity byte 5 is 0x{ident['mode']:02X}"
    raise ProtocolError(f"port did not return in transfer mode: {last}")
