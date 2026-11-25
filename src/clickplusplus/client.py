"""Type-1 file read and write over command 0x65.

Subcommands that this CPU accepted after transfer mode:

- ``00 00`` identity. Byte 5 ``0x7D`` means transfer mode.
- ``03 01 <size be32>`` announce. Reply byte 3 ``0`` is success.
- ``02 01`` poll, only when announce byte 3 is 1.
- ``04 01 <off be32> <len>`` read, max 0xFA. Data starts at byte 4.
- ``05 01 <off be32> <len> <data>`` write, max 0xF4. Success is 6 bytes,
  byte 3 ``0``.
- ``15 00`` plus 38 zero bytes, only when a reply's byte 3 is 4.
- ``10 FE`` enters transfer mode and resets USB. It is not sent when
  identity byte 5 is already ``0x7D``.

Command bytes 0x05, 0x06, 0x38, 0x47, 0x48, and 0x7d are a different
API and are not sent. Payload ``0x05`` under command ``0x65`` is the
chunk write.
"""

from __future__ import annotations

import time

from .transport import PortReset, ScriptedTransport, SerialTransport, TransportError

WRITE_MAX = 0xF4
READ_MAX = 0xFA
FILE_TYPE = 0x01
SCAN_LIMIT = 65536


class ProtocolError(Exception):
    pass


class AlreadyInTransfer(ProtocolError):
    pass


class Client:
    def __init__(self, transport: SerialTransport | ScriptedTransport) -> None:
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
            "transfer": mode == 0x7D,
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
        """Send mode 0xFE. Raises AlreadyInTransfer when byte 5 is already 0x7D."""
        ident = self.identity()
        if ident["transfer"]:
            raise AlreadyInTransfer("identity byte 5 is already 0x7D; mode FE was not sent")
        try:
            reply = self._exchange(bytes((0x10, 0xFE)), timeout=2.0)
        except PortReset:
            return
        if len(reply) < 4 or reply[2] != 0x10 or reply[3] != 0x7D:
            raise ProtocolError(f"mode reply {reply.hex()}")

    def read_exact(self, length: int) -> bytes:
        if length < 0:
            raise ProtocolError("length is negative")
        parts = bytearray()
        while len(parts) < length:
            count = min(READ_MAX, length - len(parts))
            parts.extend(self._read_chunk(len(parts), count))
        return bytes(parts)

    def read_scan(self) -> bytes:
        """Read until a chunk is padding. Trailing 0xFF bytes are dropped.

        A bare EOP survives that trim. An EOP stored with an FFFF operand
        at the end of the file comes back as bare EOP; the CPU accepts both.
        """
        parts = bytearray()
        offset = 0
        while offset < SCAN_LIMIT:
            chunk = self._read_chunk(offset, READ_MAX)
            if not chunk or set(chunk) == {0xFF}:
                break
            trimmed = chunk.rstrip(b"\xff")
            parts.extend(trimmed)
            offset += len(chunk)
            if trimmed != chunk or len(chunk) < READ_MAX:
                break
        return bytes(parts)

    def write_image(self, image: bytes) -> bytes:
        """Announce, write, and return the exact-length readback."""
        if not image or len(image) > SCAN_LIMIT:
            raise ProtocolError(f"image length {len(image)} is outside 1..{SCAN_LIMIT}")
        self.require_transfer()
        self._announce(len(image))
        offset = 0
        while offset < len(image):
            chunk = image[offset:offset + WRITE_MAX]
            self._write_chunk(offset, chunk)
            offset += len(chunk)
        readback = self.read_exact(len(image))
        if readback != image:
            raise ProtocolError("readback does not match the image written")
        return readback

    def _announce(self, size: int) -> None:
        payload = bytes((0x03, FILE_TYPE)) + size.to_bytes(4, "big")
        for _attempt in range(3):
            try:
                reply = self._exchange(payload, timeout=6.0)
            except TimeoutError:
                continue
            status = reply[3] if len(reply) == 6 else -1
            if status == 0:
                return
            if status == 1:
                self._poll()
                return
            if status == 4:
                self._account()
                continue
        raise ProtocolError(f"announce of {size} bytes was not accepted")

    def _poll(self) -> None:
        payload = bytes((0x02, FILE_TYPE))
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

    def _write_chunk(self, offset: int, data: bytes) -> None:
        if not 1 <= len(data) <= WRITE_MAX:
            raise ProtocolError(f"chunk length {len(data)} is outside 1..{WRITE_MAX}")
        payload = (
            bytes((0x05, FILE_TYPE))
            + offset.to_bytes(4, "big")
            + bytes((len(data),))
            + data
        )
        self._status_retry(
            payload,
            lambda reply: reply if len(reply) == 6 and reply[3] == 0 else None,
        )

    def _read_chunk(self, offset: int, count: int) -> bytes:
        if not 1 <= count <= READ_MAX:
            raise ProtocolError(f"read length {count} is outside 1..{READ_MAX}")
        payload = bytes((0x04, FILE_TYPE)) + offset.to_bytes(4, "big") + bytes((count,))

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


def wait_for_transfer(path: str, seconds: float = 15.0) -> dict[str, object]:
    """Reopen after mode FE until identity byte 5 is 0x7D."""
    deadline = time.monotonic() + seconds
    last: object = "port did not return"
    while time.monotonic() < deadline:
        time.sleep(0.4)
        try:
            with SerialTransport(path) as transport:
                ident = Client(transport).identity()
        except (OSError, ProtocolError, TimeoutError) as exc:
            last = str(exc)
            continue
        if ident["transfer"]:
            return ident
        last = f"identity byte 5 is 0x{ident['mode']:02X}"
    raise ProtocolError(f"USB port did not return in transfer mode: {last}")



