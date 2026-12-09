"""What an agent can do with clickPlusPlus, and what is still closed.

Status values are ``proven``, ``partial``, ``catalog``, ``closed``, or
``refused``. Closed items are not implemented because the file key or the
wire address is not known. Refused items stay out of this tool on purpose.
"""

from __future__ import annotations


def coverage() -> list[dict[str, str]]:
    return [
        {
            "id": "ladder",
            "status": "partial",
            "detail": (
                "Encodes all bit contacts/coils, block coils (BOUT/BSET/BRST), "
                "stack/control ops (NOP/INV/ANDB/ORB/MPS/MRD/MPP/LDFP/MLS/MLR/SRET/IRET/NEXT/END/EOP), "
                "COPY/COPYP/BCPY/BCPYP, SR, all timer time bases (TMR/TMRI/ATMR/ATMRI ms/S/M/H/D, "
                "register or constant), and counters (UCNT/DCNT/UDCNT, register or 32-bit constant). "
                "Compare contacts, Math, Drum, Search, Receive/Send, Motion, and Email have no encoder yet."
            ),
        },
        {
            "id": "addresses",
            "status": "proven",
            "detail": (
                "Names every PLCType0 span and system nickname, and bijectively encodes all 16 "
                "CLICK memory classes (DS, DD, DH, DF, SD, TD, CTD, TXT, XD, YD, X1-X816, "
                "Y1-Y816, T, CT, C, SC) matching Compile.dll."
            ),
        },
        {
            "id": "project",
            "status": "proven",
            "detail": (
                "A project directory holds the ladder, the recorded CPU and option "
                "modules, and address rows (nickname, comment, initial value, retentive). "
                "CLICK Address.csv rows with Use 1 can be imported. Use 0 system rows "
                "are skipped. Nicknames resolve before encode. This is not a CLICK .ckp "
                "and CLICK will not open it."
            ),
        },
        {
            "id": "usb-program",
            "status": "proven",
            "detail": (
                "Type-1 ladder (with dynamically computed CRC-32/length/steps preamble) and "
                "Type-2 system-config read/write over USB (Windows & Linux) and Ethernet KOP "
                "UDP 25425 in transfer mode, with mandatory readback match."
            ),
        },
        {
            "id": "ethernet-program",
            "status": "proven",
            "detail": (
                "KOP UDP port 25425 broadcast discovery (45 01 66 80) and command 0x65 "
                "file transfer over channel 0x4D verified live against the bench C2-01CPU."
            ),
        },
        {
            "id": "runtime-data",
            "status": "proven",
            "detail": (
                "Modbus TCP client (port 502) reads and writes X, Y, C, T, CT, SC, DS, "
                "DD, DH, DF, TD, CTD, SD, XD, and YD. Verified live against the bench "
                "C2-01CPU (SC/SD/DS/CTD/X/Y/C reads and DS100 write/readback round-trip)."
            ),
        },
        {
            "id": "system-config",
            "status": "partial",
            "detail": (
                "Reads, validates (CRC-16 + IEEE CRC-32), inspects, and patches Type-2 "
                "system configuration Ethernet Port 1 fields (IP, mask, gateway, Modbus port, "
                "PLC name) and lists SC_FS.ini template keys. PID, PWM/PTO, logging, MQTT, "
                "and option-slot records remain read/catalog only."
            ),
        },
        {
            "id": "modules",
            "status": "catalog",
            "detail": (
                "Lists the six C2 CPUs and the C2 option modules, including "
                "option-slot count, point counts, current, port flags, and analog "
                "channel text. A project can record the CPU and its option modules. "
                "Those records are not written to the CPU."
            ),
        },
        {
            "id": "io-modules",
            "status": "partial",
            "detail": (
                "Type-2 config parses the 8-slot I/O module ID table at offset 0x0030 "
                "(0x000D = empty), but per-module option/slot bytes (e.g. C2-NRED) are "
                "not yet synthesized."
            ),
        },
        {
            "id": "pid-motion-comm-instructions",
            "status": "closed",
            "detail": "PID, high-speed count, motion, and send/receive boxes have no captured mnemonic shape.",
        },
        {
            "id": "ckp",
            "status": "refused",
            "detail": "CLICK .ckp files are not opened or written. Use a clickplusplus project directory.",
        },
        {
            "id": "firmware",
            "status": "refused",
            "detail": "No firmware (file 0x05), factory block (file 0x06), factory-default, or clear-memory command.",
        },
    ]
