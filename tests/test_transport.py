"""Offline tests for cross-platform serial transport and port listing."""

from __future__ import annotations

import ctypes
import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from clickplusplus.cli import main
from clickplusplus.crc import frame
from clickplusplus.transport import (
    _DCB_FLAGS_8O1,
    _INVALID_HANDLE_VALUE,
    _MAXDWORD,
    _ODDPARITY,
    _ONESTOPBIT,
    _PURGE_RXABORT,
    _PURGE_RXCLEAR,
    PortReset,
    SerialTransport,
    TransportError,
    _Win32CommTimeouts,
    _Win32DCB,
    _Win32SerialBackend,
    default_port,
    list_ports,
    normalize_windows_port,
)


class FakeKernel32:
    """In-memory stub of the Win32 kernel32 serial calls."""

    def __init__(
        self,
        *,
        open_error: int = 0,
        reads: list[bytes | int] | None = None,
    ) -> None:
        self.open_error = open_error
        self.reads: list[bytes | int] = list(reads or [])
        self.last_error = 0
        self.opened: list[tuple[str, int, int]] = []
        self.closed: list[int] = []
        self.dcb: _Win32DCB | None = None
        self.timeouts: _Win32CommTimeouts | None = None
        self.purges: list[int] = []
        self.written: list[bytes] = []
        self.fail_set_state = False

    def get_last_error(self) -> int:
        return self.last_error

    def CreateFileW(self, path, access, share, _sec, disp, _flags, _tmpl):
        self.opened.append((path, access, share))
        if self.open_error:
            self.last_error = self.open_error
            return _INVALID_HANDLE_VALUE
        assert disp == 3
        return 0x123456789

    def CloseHandle(self, handle) -> int:
        self.closed.append(handle)
        return 1

    def GetCommState(self, _handle, dcb_ptr) -> int:
        dcb = ctypes.cast(dcb_ptr, ctypes.POINTER(_Win32DCB)).contents
        assert dcb.DCBlength == 28
        return 1

    def SetCommState(self, _handle, dcb_ptr) -> int:
        if self.fail_set_state:
            self.last_error = 87
            return 0
        dcb = ctypes.cast(dcb_ptr, ctypes.POINTER(_Win32DCB)).contents
        copy = _Win32DCB()
        ctypes.memmove(ctypes.byref(copy), ctypes.byref(dcb), ctypes.sizeof(_Win32DCB))
        self.dcb = copy
        return 1

    def SetCommTimeouts(self, _handle, timeouts_ptr) -> int:
        timeouts = ctypes.cast(timeouts_ptr, ctypes.POINTER(_Win32CommTimeouts)).contents
        copy = _Win32CommTimeouts()
        ctypes.memmove(ctypes.byref(copy), ctypes.byref(timeouts), ctypes.sizeof(_Win32CommTimeouts))
        self.timeouts = copy
        return 1

    def PurgeComm(self, _handle, flags) -> int:
        self.purges.append(flags)
        return 1

    def WriteFile(self, _handle, buf, length, written_ptr, _ov) -> int:
        data = ctypes.string_at(buf, length)
        self.written.append(data)
        ctypes.cast(written_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = length
        return 1

    def ReadFile(self, _handle, buf, _length, read_ptr, _ov) -> int:
        if not self.reads:
            ctypes.cast(read_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 0
            return 1
        item = self.reads.pop(0)
        if isinstance(item, int):
            self.last_error = item
            return 0
        ctypes.memmove(buf, item, len(item))
        ctypes.cast(read_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = len(item)
        return 1


class FakeWinreg:
    HKEY_LOCAL_MACHINE = 0x80000002

    def __init__(self, entries: list[tuple[str, str]]) -> None:
        self.entries = entries

    def OpenKey(self, _root, _subkey):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def EnumValue(self, _key, index: int):
        if index >= len(self.entries):
            raise OSError("no more data")
        device, port = self.entries[index]
        return device, port, 1


class WindowsTransportTests(unittest.TestCase):
    def test_win32_struct_sizes(self) -> None:
        self.assertEqual(ctypes.sizeof(_Win32DCB), 28)
        self.assertEqual(ctypes.sizeof(_Win32CommTimeouts), 20)

    def test_port_normalization_and_defaults(self) -> None:
        self.assertEqual(normalize_windows_port("COM3"), r"\\.\COM3")
        self.assertEqual(normalize_windows_port("com12"), r"\\.\COM12")
        self.assertEqual(normalize_windows_port(r"\\.\COM10"), r"\\.\COM10")
        self.assertEqual(normalize_windows_port("/dev/ttyACM0"), "/dev/ttyACM0")
        self.assertEqual(default_port("linux"), "/dev/ttyACM0")
        self.assertEqual(default_port("win32"), "")

    def test_win32_open_configures_38400_8o1_and_exchanges(self) -> None:
        reply = frame(bytes.fromhex("01650028c47d") + bytes(38))
        k32 = FakeKernel32(reads=[reply[:10], reply[10:], b""])
        backend = _Win32SerialBackend("COM12", kernel32=k32, get_last_error=k32.get_last_error)

        backend.open()
        self.assertEqual(k32.opened, [(r"\\.\COM12", 0xC0000000, 0)])
        assert k32.dcb is not None
        self.assertEqual(k32.dcb.BaudRate, 38400)
        self.assertEqual(k32.dcb.ByteSize, 8)
        self.assertEqual(k32.dcb.Parity, _ODDPARITY)
        self.assertEqual(k32.dcb.StopBits, _ONESTOPBIT)
        self.assertEqual(k32.dcb.flags, _DCB_FLAGS_8O1)
        assert k32.timeouts is not None
        self.assertEqual(k32.timeouts.ReadIntervalTimeout, _MAXDWORD)
        self.assertEqual(k32.timeouts.ReadTotalTimeoutMultiplier, _MAXDWORD)
        self.assertEqual(k32.timeouts.ReadTotalTimeoutConstant, 40)
        self.assertEqual(k32.purges, [_PURGE_RXABORT | _PURGE_RXCLEAR])

        got = backend.exchange(bytes((0x00, 0x00)), timeout=1.0)
        self.assertEqual(got, reply)
        self.assertEqual(k32.written, [bytes.fromhex("0165000011c7")])
        self.assertEqual(len(k32.purges), 2)

        backend.close()
        self.assertEqual(k32.closed, [0x123456789])

    def test_win32_access_denied_and_setup_cleanup(self) -> None:
        busy = FakeKernel32(open_error=5)
        backend = _Win32SerialBackend("COM4", kernel32=busy, get_last_error=busy.get_last_error)
        with self.assertRaisesRegex(TransportError, "another process"):
            backend.open()

        bad_state = FakeKernel32()
        bad_state.fail_set_state = True
        backend2 = _Win32SerialBackend("COM4", kernel32=bad_state, get_last_error=bad_state.get_last_error)
        with self.assertRaises(TransportError):
            backend2.open()
        self.assertEqual(bad_state.closed, [0x123456789])

    def test_win32_read_error_raises_port_reset(self) -> None:
        k32 = FakeKernel32(reads=[1167])  # ERROR_DEVICE_NOT_CONNECTED
        backend = _Win32SerialBackend("COM5", kernel32=k32, get_last_error=k32.get_last_error)
        backend.open()
        with self.assertRaises(PortReset):
            backend.exchange(bytes((0x10, 0xFE)), timeout=1.0)
        backend.close()

    def test_list_ports_windows_numeric_sort_and_cli(self) -> None:
        reg = FakeWinreg([
            (r"\Device\USBSER001", "COM12"),
            (r"\Device\Serial0", "COM1"),
            (r"\Device\USBSER000", "COM3"),
        ])
        rows = list_ports("win32", winreg_module=reg)
        self.assertEqual([row["port"] for row in rows], ["COM1", "COM3", "COM12"])

        buffer = StringIO()
        with patch("clickplusplus.cli.list_ports", return_value=rows), redirect_stdout(buffer):
            code = main(["ports", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["ok"], True)
        self.assertEqual(payload["count"], 3)
        self.assertEqual(payload["ports"][1]["port"], "COM3")

    def test_windows_missing_port_error_lists_detected_ports(self) -> None:
        with (
            patch("clickplusplus.transport.sys.platform", "win32"),
            patch(
                "clickplusplus.transport.list_ports",
                return_value=[{"port": "COM4", "device": r"\Device\USBSER000"}],
            ),
        ):
            transport = SerialTransport("")
            with self.assertRaisesRegex(TransportError, "--port COM4"):
                transport.open()


if __name__ == "__main__":
    unittest.main()
