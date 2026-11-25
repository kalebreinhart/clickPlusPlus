"""USB ACM transport for the C2-CPU programming port.

38400 8O1, station 1. termios matches the session that wrote the bench
program: IGNBRK|INPCK, CS8|CREAD|PARENB|PARODD|CLOCAL, VMIN 0, VTIME 0.
One process owns the port. pyserial is not required.
"""

from __future__ import annotations

import os
import select
import shutil
import subprocess
import termios
import time

from .crc import frame, longest_crc_prefix


class TransportError(OSError):
    pass


class PortReset(TransportError):
    """The ACM device dropped after a frame was written. USB re-enumerates."""


class ScriptedTransport:
    """In-memory link for tests. ``replies`` are full frames or exceptions."""

    def __init__(self, replies: list[bytes | BaseException]) -> None:
        self.replies = list(replies)
        self.sent: list[bytes] = []

    def exchange(self, payload: bytes, timeout: float) -> bytes:
        del timeout
        self.sent.append(payload)
        if not self.replies:
            raise TimeoutError("no scripted reply")
        item = self.replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self) -> None:
        return None


def port_busy(path: str) -> bool:
    if shutil.which("fuser") is None:
        return False
    result = subprocess.run(
        ["fuser", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    return result.returncode == 0


class SerialTransport:
    def __init__(self, path: str = "/dev/ttyACM0") -> None:
        self.path = path
        self.fd: int | None = None

    def __enter__(self) -> SerialTransport:
        self.open()
        return self

    def __exit__(self, *exc: object) -> bool:
        self.close()
        return False

    def open(self) -> None:
        if self.fd is not None:
            return
        if port_busy(self.path):
            raise TransportError(f"{self.path} is open by another process")
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        except OSError as exc:
            raise TransportError(f"cannot open {self.path}: {exc.strerror}") from exc
        try:
            attrs = termios.tcgetattr(fd)
            attrs[0] = termios.IGNBRK | termios.INPCK
            attrs[1] = 0
            attrs[2] = (
                termios.CS8 | termios.CREAD | termios.PARENB
                | termios.PARODD | termios.CLOCAL
            )
            attrs[3] = 0
            attrs[4] = termios.B38400
            attrs[5] = termios.B38400
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
            termios.tcflush(fd, termios.TCIFLUSH)
        except OSError as exc:
            os.close(fd)
            raise TransportError(f"cannot configure {self.path}: {exc.strerror}") from exc
        self.fd = fd

    def close(self) -> None:
        if self.fd is None:
            return
        os.close(self.fd)
        self.fd = None

    def exchange(self, payload: bytes, timeout: float) -> bytes:
        if self.fd is None:
            raise TransportError("port is not open")
        packet = frame(bytes((0x01, 0x65)) + payload)
        try:
            termios.tcflush(self.fd, termios.TCIFLUSH)
            view = packet
            while view:
                count = os.write(self.fd, view)
                if count <= 0:
                    raise TransportError("short write")
                view = view[count:]
        except OSError as exc:
            raise TransportError(f"write failed: {exc.strerror}") from exc
        try:
            return _read_frame(self.fd, timeout)
        except OSError as exc:
            raise PortReset(f"port dropped after the write: {exc.strerror}") from exc


def _read_frame(fd: int, timeout: float) -> bytes:
    """Read until a short quiet gap, then take the longest CRC-valid prefix."""
    deadline = time.monotonic() + timeout
    buffer = b""
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        wait = min(0.04, remaining) if buffer else remaining
        ready, _, _ = select.select([fd], [], [], max(0.0, wait))
        if not ready:
            if buffer:
                break
            continue
        chunk = os.read(fd, 4096)
        if chunk:
            buffer += chunk
    found = longest_crc_prefix(buffer)
    if found is None:
        raise TimeoutError(f"no CRC-valid frame in {buffer.hex() or 'silence'}")
    return found
