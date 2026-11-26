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
                "Encodes the bit contacts and coils, ORB, ANDB, COPY, BCPY, SR, "
                "the stored TMR, UCNT, and UCNT.D forms, LDFP, END, and EOP. "
                "The editor menu (families) also names Compare, Call, For/Next, Math, "
                "Drum, Shift Register, Search, Receive, Send, Home, Velocity, Position, "
                "and Email. Those have no proven word layout."
            ),
        },
        {
            "id": "addresses",
            "status": "catalog",
            "detail": (
                "Names every PLCType0 span and system nickname. Ladder words "
                "are proven for C, T, CT, X, Y1-Y16, Y21-Y36, Y101-Y116, "
                "Y201-Y216, Y300-Y332, Y401-Y499, Y801-Y816, DS, SD, SC, "
                "TD, CTD, and TXT. DD, DF, and DH add a type-list base that is "
                "not a fixed immediate. XD and YD take a trailing U flag. Those "
                "five are named and are not encoded."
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
                "Type-1 read and write over USB in transfer mode. The bench "
                "922-byte image was written and the readback matched."
            ),
        },
        {
            "id": "runtime-data",
            "status": "closed",
            "detail": (
                "Protocol 0 has ten V-memory read classes. Their command bytes and "
                "address adds are in KECommServer.exe, and that file has no DS, X, "
                "or Y name on those classes. There is no data read or write command "
                "until a named address is read back as that value."
            ),
        },
        {
            "id": "system-config",
            "status": "catalog",
            "detail": (
                "Lists the English template key names for ports, Ethernet, PID, "
                "calendar battery, PWM, PTO, data logging, and MQTT. Values are "
                "not interpreted and nothing is written. A saved Project.ini may "
                "spell those settings as SecN and KeyN, and that spelling is not decoded."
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
            "status": "closed",
            "detail": (
                "Slot-record bytes and the CPU project container are not rebuilt. "
                "The module catalog does not download a slot configuration."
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
            "detail": "No firmware, factory-default, or clear-memory command.",
        },
    ]
