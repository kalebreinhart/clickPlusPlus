"""Live CLICK PLUS diagnostics and Real-Time Clock (RTC) control over Modbus TCP + KOP."""

from __future__ import annotations

from datetime import datetime

from .ethernet import (
    KOP_PORT,
    MODBUS_TCP_PORT,
    EthernetError,
    ModbusError,
    ModbusTcpClient,
    read_option_slots,
)

# Documented CLICK / CLICK PLUS SD1 (_PLC_Error_Code) descriptions.
PLC_ERROR_CODES: dict[int, str] = {
    0: "No error",
    1: "Power supply / low voltage",
    2: "Watchdog timer timeout",
    3: "System memory / checksum error",
    100: "CPU hardware error",
    101: "Watchdog timer error",
    102: "System configuration error (CPU/option/I/O slot mismatch)",
    103: "I/O module communication error",
    104: "Memory check error",
    105: "Project file error",
    106: "Firmware version mismatch",
}

_ERROR_SC_BITS: tuple[tuple[int, str], ...] = (
    (19, "_PLC Error"),
    (20, "_I/O Module Error"),
    (21, "_System Config Error"),
    (22, "_I/O Config Error"),
    (23, "_Memory Check Error"),
    (24, "_Project File Error"),
    (25, "_Firmware Version Error"),
    (26, "_Watchdog Timer Error"),
    (30, "_Run Edit Project Error"),
    (31, "_Sub_CPU_FW_Ver_Error"),
    (32, "_C2INT_FW_Ver_Error"),
    (33, "_CPLD Version Error"),
    (40, "_Division_Error"),
    (44, "_Address_Error"),
    (46, "_Math_Operation_Error"),
    (70, "_SD_Error"),
    (81, "_WLAN_Error_Flag"),
    (91, "_Port_1_Error_Flag"),
    (101, "_Port_2_Error_Flag"),
    (103, "_Port_3_Error_Flag"),
)


def _format_ip4(vals: list[int | float | bool]) -> str:
    return ".".join(str(int(v) & 0xFF) for v in vals[:4])


def _format_mac6(vals: list[int | float | bool]) -> str:
    return ":".join(f"{int(v) & 0xFF:02X}" for v in vals[:6])


def read_rtc(
    host: str,
    *,
    tcp_port: int = MODBUS_TCP_PORT,
    unit: int = 1,
    timeout: float = 3.0,
) -> dict[str, object]:
    """Read the PLC's Real-Time Clock (SD19..SD26) over Modbus TCP."""
    with ModbusTcpClient(host, port=tcp_port, unit=unit, timeout=timeout) as mb:
        regs = mb.read("SD19", count=8)
    year = int(regs[0])
    month = int(regs[2])
    day = int(regs[3])
    weekday = int(regs[4])
    hour = int(regs[5])
    minute = int(regs[6])
    second = int(regs[7])
    return {
        "year": year,
        "month": month,
        "day": day,
        "weekday": weekday,
        "hour": hour,
        "minute": minute,
        "second": second,
        "iso": f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}",
    }


def write_rtc(
    host: str,
    dt: datetime,
    *,
    tcp_port: int = MODBUS_TCP_PORT,
    unit: int = 1,
    timeout: float = 3.0,
) -> dict[str, object]:
    """Set the PLC Real-Time Clock via SD29..SD36 and SC53/SC55 over Modbus TCP."""
    if not 2000 <= dt.year <= 2099:
        raise ModbusError(f"RTC year {dt.year} is outside CLICK range 2000..2099")
    with ModbusTcpClient(host, port=tcp_port, unit=unit, timeout=timeout) as mb:
        # Date: SD29=Year, SD31=Month, SD32=Day, trigger SC53 (_RTC_Date_Change)
        mb.write("SD29", [dt.year])
        mb.write("SD31", [dt.month, dt.day])
        mb.write("SC53", [True])
        date_err = bool(mb.read("SC54", count=1)[0])
        if date_err:
            raise ModbusError("PLC reported _RTC_Date_Change_Error (SC54=true)")
        # Time: SD34=Hour, SD35=Minute, SD36=Second, trigger SC55 (_RTC_Time_Change)
        mb.write("SD34", [dt.hour, dt.minute, dt.second])
        mb.write("SC55", [True])
        time_err = bool(mb.read("SC56", count=1)[0])
        if time_err:
            raise ModbusError("PLC reported _RTC_Time_Change_Error (SC56=true)")
    return read_rtc(host, tcp_port=tcp_port, unit=unit, timeout=timeout)


def read_status(
    host: str,
    *,
    tcp_port: int = MODBUS_TCP_PORT,
    kop_port: int = KOP_PORT,
    bind_ip: str = "",
    unit: int = 1,
    timeout: float = 3.0,
) -> dict[str, object]:
    """Collect a comprehensive diagnostic snapshot of a running CLICK PLUS PLC."""
    with ModbusTcpClient(host, port=tcp_port, unit=unit, timeout=timeout) as mb:
        sc_1_110 = mb.read("SC1", count=110)
        sd_1_26 = mb.read("SD1", count=26)
        sd_80_91 = mb.read("SD80", count=12)
        sd_188_193 = mb.read("SD188", count=6)

    def sc(num: int) -> bool:
        return bool(sc_1_110[num - 1])

    def sd(num: int) -> int:
        return int(sd_1_26[num - 1])

    active_errors = [
        {"address": f"SC{num}", "name": name}
        for num, name in _ERROR_SC_BITS
        if sc(num)
    ]
    error_code = sd(1)
    fw_high, fw_low = sd(6), sd(5)
    rtc = {
        "year": sd(19),
        "month": sd(21),
        "day": sd(22),
        "weekday": sd(23),
        "hour": sd(24),
        "minute": sd(25),
        "second": sd(26),
        "iso": f"{sd(19):04d}-{sd(21):02d}-{sd(22):02d}T{sd(24):02d}:{sd(25):02d}:{sd(26):02d}",
    }

    slots: list[dict[str, object]] = []
    try:
        slots = read_option_slots(host, port=kop_port, bind_ip=bind_ip, timeout=1.5)
    except (EthernetError, TimeoutError, OSError):
        slots = []

    return {
        "host": host,
        "mode_switch_run": sc(10),
        "running": sc(11),
        "mode": "run" if sc(11) else "stop",
        "firmware": f"{fw_high}.{fw_low:02d}",
        "error_code": error_code,
        "error_detail": PLC_ERROR_CODES.get(error_code, f"PLC error code {error_code}"),
        "active_errors": active_errors,
        "scan": {
            "counter": sd(9),
            "current_ms": sd(10),
            "min_ms": sd(11),
            "max_ms": sd(12),
            "fixed_ms": sd(13),
        },
        "rtc": rtc,
        "ethernet_port1": {
            "ip": _format_ip4(sd_80_91[0:4]),
            "subnet_mask": _format_ip4(sd_80_91[4:8]),
            "gateway": _format_ip4(sd_80_91[8:12]),
            "mac": _format_mac6(sd_188_193),
            "ready": sc(90),
            "ip_resolved": sc(93),
            "link_up": sc(94),
            "speed_100m": sc(95),
            "dhcp_enabled": sc(96),
        },
        "option_slots": slots,
    }
