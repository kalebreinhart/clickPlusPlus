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
                "Encodes all bit contacts/coils, all 18 compare contacts (LD/AND/OR × EQ/NE/GT/GE/LT/LE "
                "with register, int16, int32, hex16, uint32, float32, and string operands), block coils "
                "(BOUT/BSET/BRST), stack/control ops (NOP/INV/ANDB/ORB/MPS/MRD/MPP/LDFP/MLS/MLR/END/ENDS/ENDI/EOP), "
                "subroutines & loops (CALL/SLBL/ILBL/SRET/IRET with automatic byte-offset backpatching; "
                "FOR/FORP/NEXT with automatic step-count backpatching), data moves (COPY/COPYP with constants/strings, "
                "BCPY/BCPYP, FILL/FILLP, PACK/PACKP, UNPACK/UNPACKP, SR), all 12 Search boxes (SER/SERP × EQ/NE/GT/GE/LT/LE "
                "with optional flag bit and CONT), all 20 timer variants (TMR/TMRI/ATMR/ATMRI × ms/S/M/H/D), counters "
                "(UCNT/DCNT/UDCNT), and math formulas (MATH/MATHP/LMATH/LMATHP: + - * / MOD ^ AND OR XOR LSH RSH LRO RRO "
                "SQRT trig LOG LN RAD DEG PI SUM). Verified live on C2-01CPU-2 silicon. Drum, Send/Receive, PID, Motion, "
                "and Email boxes remain closed."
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
                "A project directory holds the ladder, CPU, C2 option slots (1-2), C0 expansion I/O "
                "slots (1-8), Ethernet Port 1, Serial Port 2/3, optional C2-NRED flows.json, and address rows "
                "(nickname, comment, initial, retentive). Resolves nicknames across all instructions including "
                "MATH/SER formulas, validates everything offline, synthesizes Type-1 ladder and Type-2 system-config "
                "binaries, and deploys end-to-end with one 'project deploy --commit' command."
            ),
        },
        {
            "id": "usb-program",
            "status": "proven",
            "detail": (
                "Type-1 ladder (with dynamically computed CRC-32/length/steps preamble) and "
                "Type-2 system-config read/write over USB (Windows & Linux) and Ethernet KOP "
                "UDP 25425 in transfer mode, plus RUN-mode read, ResetPLC, and RUN/STOP mode switching."
            ),
        },
        {
            "id": "ethernet-program",
            "status": "proven",
            "detail": (
                "KOP UDP port 25425 broadcast discovery (45 01 66 80 / 86), live option-slot query "
                "(0x43 0x0C30), live diagnostics & RTC clock read/write (status, rtc get/set), command 0x65 "
                "file transfer over channel 0x4D, and full C2-NRED Node-RED authoring, validation, diff, "
                "backup, and verified deployment over HTTP port 1880."
            ),
        },
        {
            "id": "runtime-data",
            "status": "proven",
            "detail": (
                "Modbus TCP client (port 502) reads and writes X, Y, C, T, CT, SC, DS, "
                "DD, DH, DF, TD, CTD, SD, XD, and YD. Verified live against C2-01CPU and C2-01CPU-2."
            ),
        },
        {
            "id": "system-config",
            "status": "partial",
            "detail": (
                "Synthesizes clean 120,144-byte Type-2 system configs from scratch (verified bit-for-bit "
                "against live C2-01CPU-2 config) and patches CPU (all 6 C2 CPUs), C2 option slots (all 20 "
                "modules at 0x0C210), C0 expansion I/O slots (all 38 modules across all 3 mirrored tables), "
                "Serial Port 2/3, and Ethernet Port 1 (IP/mask/gateway/DHCP/Modbus port/PLC name) with "
                "automatic CRC-16 and IEEE CRC-32 recomputation. PID, PWM/PTO, logging, and MQTT remain catalog-only."
            ),
        },
        {
            "id": "modules",
            "status": "catalog",
            "detail": (
                "Catalogues all 6 C2 CPUs, all 20 C2 option modules, and all 38 C0 expansion I/O modules "
                "with verified SCFS.dll binary IDs used directly during Type-2 config synthesis."
            ),
        },
        {
            "id": "io-modules",
            "status": "proven",
            "detail": (
                "Parses, synthesizes, and patches both the 8-slot C0 expansion I/O tables (0x0030, "
                "0x0C010, 0x0C050) and the 2-slot C2 option-module table (0x0C210)."
            ),
        },
        {
            "id": "pid-motion-comm-instructions",
            "status": "closed",
            "detail": "PID, high-speed count, motion, drum, email, and send/receive boxes have no encoder yet.",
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
