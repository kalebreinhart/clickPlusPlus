"""USB ACM transport for the C2-CPU programming port.

38400 8O1, station 1. On POSIX, termios matches the session that wrote the
bench program: IGNBRK|INPCK, CS8|CREAD|PARENB|PARODD|CLOCAL, VMIN 0, VTIME 0.
On Windows, kernel32 CreateFileW/DCB/COMMTIMEOUTS provides the same 38400 8O1
framing with exclusive port access. One process owns the port. pyserial is
not required.
"""

from __future__ import annotations

import ctypes
import glob
import os
import re
import select
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from typing import Any, Literal

try:
    import termios
except ImportError:  # pragma: no cover - Windows
    termios = None  # type: ignore[assignment]

from .crc import frame, longest_crc_prefix

_WIN_COM_RE = re.compile(r"^COM(\d+)$", re.IGNORECASE)

# Win32 serial constants
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_ODDPARITY = 1
_ONESTOPBIT = 0
_PURGE_RXABORT = 0x0002
_PURGE_RXCLEAR = 0x0008
_MAXDWORD = 0xFFFFFFFF
_ERROR_FILE_NOT_FOUND = 2
_ERROR_ACCESS_DENIED = 5
# fBinary (bit 0) | fParity (bit 1) | DTR_CONTROL_ENABLE (bit 4) | RTS_CONTROL_ENABLE (bit 12)
_DCB_FLAGS_8O1 = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 12)


class _Win32DCB(ctypes.Structure):
    _fields_ = [
        ("DCBlength", ctypes.c_uint32),
        ("BaudRate", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("wReserved", ctypes.c_uint16),
        ("XonLim", ctypes.c_uint16),
        ("XoffLim", ctypes.c_uint16),
        ("ByteSize", ctypes.c_uint8),
        ("Parity", ctypes.c_uint8),
        ("StopBits", ctypes.c_uint8),
        ("XonChar", ctypes.c_byte),
        ("XoffChar", ctypes.c_byte),
        ("ErrorChar", ctypes.c_byte),
        ("EofChar", ctypes.c_byte),
        ("EvtChar", ctypes.c_byte),
        ("wReserved1", ctypes.c_uint16),
    ]


class _Win32CommTimeouts(ctypes.Structure):
    _fields_ = [
        ("ReadIntervalTimeout", ctypes.c_uint32),
        ("ReadTotalTimeoutMultiplier", ctypes.c_uint32),
        ("ReadTotalTimeoutConstant", ctypes.c_uint32),
        ("WriteTotalTimeoutMultiplier", ctypes.c_uint32),
        ("WriteTotalTimeoutConstant", ctypes.c_uint32),
    ]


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


def default_port(platform: str | None = None) -> str:
    target = sys.platform if platform is None else platform
    if target == "win32":
        return ""
    return "/dev/ttyACM0"


def normalize_windows_port(path: str) -> str:
    """Prefix ``COMn`` with ``\\\\.\\`` so COM10 and higher open via CreateFileW."""
    stripped = path.strip()
    match = _WIN_COM_RE.match(stripped)
    if match:
        return f"\\\\.\\COM{match.group(1)}"
    return stripped


def _com_sort_key(port: str) -> tuple[int, int, str]:
    match = _WIN_COM_RE.match(port)
    if match:
        return (0, int(match.group(1)), port.upper())
    return (1, 0, port)


def list_ports(
    platform: str | None = None,
    *,
    winreg_module: Any = None,
) -> list[dict[str, str]]:
    """List candidate USB serial ports without third-party packages."""
    target = sys.platform if platform is None else platform
    if target == "win32":
        reg = winreg_module
        if reg is None:
            import winreg as reg  # type: ignore[import-not-found]
        found: list[dict[str, str]] = []
        try:
            with reg.OpenKey(reg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as key:
                index = 0
                while True:
                    try:
                        device, port, _kind = reg.EnumValue(key, index)
                    except OSError:
                        break
                    found.append({"port": str(port), "device": str(device)})
                    index += 1
        except OSError:
            return []
        found.sort(key=lambda row: _com_sort_key(row["port"]))
        return found
    patterns = (
        ("/dev/cu.usbmodem*", "/dev/cu.usbserial*")
        if target == "darwin"
        else ("/dev/ttyACM*", "/dev/ttyUSB*")
    )
    paths: list[str] = []
    for pattern in patterns:
        paths.extend(glob.glob(pattern))
    return [{"port": path, "device": path} for path in sorted(set(paths))]


def port_busy(path: str) -> bool:
    if sys.platform == "win32" or shutil.which("fuser") is None:
        return False
    result = subprocess.run(
        ["fuser", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    return result.returncode == 0


def _load_kernel32() -> Any:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    k32.GetCommState.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Win32DCB)]
    k32.GetCommState.restype = ctypes.c_int
    k32.SetCommState.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Win32DCB)]
    k32.SetCommState.restype = ctypes.c_int
    k32.SetCommTimeouts.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Win32CommTimeouts)]
    k32.SetCommTimeouts.restype = ctypes.c_int
    k32.PurgeComm.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.PurgeComm.restype = ctypes.c_int
    k32.WriteFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    k32.WriteFile.restype = ctypes.c_int
    k32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    k32.ReadFile.restype = ctypes.c_int
    return k32


def _win32_error_text(code: int) -> str:
    if code == _ERROR_ACCESS_DENIED:
        return "port is open by another process or access denied (error 5)"
    if code == _ERROR_FILE_NOT_FOUND:
        return "port not found (error 2)"
    return f"Win32 error {code}"


class _Win32SerialBackend:
    """Win32 kernel32 serial backend. Injectable for offline unit tests."""

    def __init__(
        self,
        path: str,
        *,
        kernel32: Any = None,
        get_last_error: Callable[[], int] | None = None,
    ) -> None:
        self.path = path
        self.device_path = normalize_windows_port(path)
        self._kernel32 = kernel32
        self._get_last_error: Callable[[], int] = (
            get_last_error
            if get_last_error is not None
            else getattr(ctypes, "get_last_error", lambda: 0)
        )
        self.handle: int | None = None

    def _k32(self) -> Any:
        if self._kernel32 is None:
            self._kernel32 = _load_kernel32()
        return self._kernel32

    def open(self) -> None:
        if self.handle is not None:
            return
        k32 = self._k32()
        handle = k32.CreateFileW(
            self.device_path,
            _GENERIC_READ | _GENERIC_WRITE,
            0,  # exclusive access
            None,
            _OPEN_EXISTING,
            _FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if not handle or handle == _INVALID_HANDLE_VALUE:
            code = self._get_last_error()
            raise TransportError(f"cannot open {self.path}: {_win32_error_text(code)}")
        try:
            dcb = _Win32DCB()
            dcb.DCBlength = ctypes.sizeof(_Win32DCB)
            if not k32.GetCommState(handle, ctypes.byref(dcb)):
                code = self._get_last_error()
                raise TransportError(f"cannot read state for {self.path}: {_win32_error_text(code)}")
            dcb.BaudRate = 38400
            dcb.ByteSize = 8
            dcb.Parity = _ODDPARITY
            dcb.StopBits = _ONESTOPBIT
            dcb.flags = _DCB_FLAGS_8O1
            if not k32.SetCommState(handle, ctypes.byref(dcb)):
                code = self._get_last_error()
                raise TransportError(f"cannot configure {self.path}: {_win32_error_text(code)}")
            timeouts = _Win32CommTimeouts(
                ReadIntervalTimeout=_MAXDWORD,
                ReadTotalTimeoutMultiplier=_MAXDWORD,
                ReadTotalTimeoutConstant=40,
                WriteTotalTimeoutMultiplier=0,
                WriteTotalTimeoutConstant=2000,
            )
            if not k32.SetCommTimeouts(handle, ctypes.byref(timeouts)):
                code = self._get_last_error()
                raise TransportError(f"cannot set timeouts on {self.path}: {_win32_error_text(code)}")
            k32.PurgeComm(handle, _PURGE_RXABORT | _PURGE_RXCLEAR)
        except BaseException:
            k32.CloseHandle(handle)
            raise
        self.handle = handle

    def close(self) -> None:
        if self.handle is None:
            return
        self._k32().CloseHandle(self.handle)
        self.handle = None

    def exchange(self, payload: bytes, timeout: float) -> bytes:
        if self.handle is None:
            raise TransportError("port is not open")
        k32 = self._k32()
        packet = frame(bytes((0x01, 0x65)) + payload)
        if not k32.PurgeComm(self.handle, _PURGE_RXABORT | _PURGE_RXCLEAR):
            code = self._get_last_error()
            raise TransportError(f"flush failed: {_win32_error_text(code)}")
        view = packet
        while view:
            buf = ctypes.create_string_buffer(view, len(view))
            written = ctypes.c_uint32(0)
            ok = k32.WriteFile(self.handle, buf, len(view), ctypes.byref(written), None)
            if not ok:
                code = self._get_last_error()
                raise TransportError(f"write failed: {_win32_error_text(code)}")
            if written.value <= 0:
                raise TransportError("short write")
            view = view[written.value:]
        return self._read_frame(timeout)

    def _read_frame(self, timeout: float) -> bytes:
        """Read until a 40ms quiet gap, then take the longest CRC-valid prefix."""
        k32 = self._k32()
        deadline = time.monotonic() + timeout
        buffer = b""
        chunk_buf = ctypes.create_string_buffer(4096)
        while time.monotonic() < deadline:
            read_count = ctypes.c_uint32(0)
            ok = k32.ReadFile(self.handle, chunk_buf, 4096, ctypes.byref(read_count), None)
            if not ok:
                code = self._get_last_error()
                raise PortReset(f"port dropped after the write: {_win32_error_text(code)}")
            if read_count.value:
                buffer += chunk_buf.raw[:read_count.value]
            elif buffer:
                break
        found = longest_crc_prefix(buffer)
        if found is None:
            raise TimeoutError(f"no CRC-valid frame in {buffer.hex() or 'silence'}")
        return found


class SerialTransport:
    def __init__(self, path: str | None = None) -> None:
        self.path = default_port() if path is None else path
        self.fd: int | None = None
        self._win32: _Win32SerialBackend | None = None

    def __enter__(self) -> SerialTransport:
        self.open()
        return self

    def __exit__(self, *exc: object) -> Literal[False]:
        self.close()
        return False

    def open(self) -> None:
        if sys.platform == "win32":
            if not self.path:
                found = [row["port"] for row in list_ports("win32")]
                if found:
                    hint = ", ".join(found)
                    raise TransportError(
                        f"--port is required on Windows (found: {hint}); pass e.g. --port {found[0]}"
                    )
                raise TransportError(
                    "--port is required on Windows (no COM ports found; run 'clickplusplus ports')"
                )
            if self._win32 is None:
                self._win32 = _Win32SerialBackend(self.path)
            self._win32.open()
            return
        if self.fd is not None:
            return
        if termios is None:
            raise TransportError("termios is not available on this platform")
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
        if self._win32 is not None:
            self._win32.close()
            self._win32 = None
            return
        if self.fd is None:
            return
        os.close(self.fd)
        self.fd = None

    def exchange(self, payload: bytes, timeout: float) -> bytes:
        if self._win32 is not None:
            return self._win32.exchange(payload, timeout)
        if self.fd is None:
            raise TransportError("port is not open")
        if termios is None:
            raise TransportError("termios is not available on this platform")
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

