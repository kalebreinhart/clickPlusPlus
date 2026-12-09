# Local Agent Handoff — clickPlusPlus

This document captures the current project evaluation, Windows serial support added on this branch, hardware context, and next steps for a local agent running on the user's Windows PC.

## 1. User Goal & Hardware Context

- **Goal**: Author AutomationDirect CLICK PLUS (`C2`) ladder logic and all associated hardware/system configurations directly in code (`clickPlusPlus`) so the user can migrate their production machine from CLICK Programming Software to agentic coding without needing the CLICK GUI.
- **Host environment**: Windows PC with official CLICK Programming Software already installed (can dual-boot Linux if ever needed, but **stay on Windows** for protocol/format discovery so CLICK software can generate ground-truth downloads and captures alongside `clickplusplus`).
- **Hardware**:
  - **Bench PLC (test target)**: `C2-01CPU` connected via **USB** and **direct-wired Ethernet** (PC Ethernet NIC will need a static IP on the CPU's subnet).
  - **Production PLC (`Machine 1`)**: `C2-01CPU-2` with a **`C2-NRED`** (Node-RED) module in **slot 2**. Both `C2-01CPU-2` and `C2-NRED` are already cataloged in `src/clickplusplus/modules.json`.
  - **Existing project**: A production `Machine 1` project already exists on this Windows machine and is the real-world migration target.

> **Production safety rule**: Do all experimental writes, protocol probing, and differential tests on the **bench `C2-01CPU`** first. Treat the production `C2-01CPU-2` + `C2-NRED` as **read-only** (`identity`, `read`, passive capture) until every instruction, preamble field, and config block needed by Machine 1 is proven on the bench CPU.

---

## 2. What Was Added on This Branch (`windows-serial-support`)

Previously `src/clickplusplus/transport.py` unconditionally imported POSIX `termios` and assumed `/dev/ttyACM0`, which crashed on import on Windows. This branch adds zero-dependency Windows support:

- **`src/clickplusplus/transport.py`**:
  - Guarded `termios` import so the package imports cleanly on Windows.
  - Added `_Win32SerialBackend` using `ctypes` + `kernel32` (`CreateFileW` with exclusive access, `\\.\COMn` normalization via `normalize_windows_port()` for `COM10+`, 38400 8O1 + DTR/RTS via `_Win32DCB`, 40 ms quiet-gap `COMMTIMEOUTS`, `PurgeComm`, and `PortReset` on USB disconnect/re-enumeration).
  - Added `list_ports()` (`HKLM\HARDWARE\DEVICEMAP\SERIALCOMM` via stdlib `winreg` on Windows; `/dev/ttyACM*` + `/dev/ttyUSB*` on Linux) and `default_port()` (`/dev/ttyACM0` on Linux; empty on Windows so `--port COMx` is explicitly required and missing-port errors list detected COM ports).
- **`src/clickplusplus/cli.py`**:
  - Added `clickplusplus ports [--json]` subcommand (`cmd_ports`).
  - Updated `--port` default to `default_port()`.
- **`bin/clickplusplus.cmd`**: Windows checkout launcher (uses active `VIRTUAL_ENV`, else `py -3`, else `python`).
- **`README.md`**: Documented Windows usage, `ports --json`, and closing CLICK software before opening a COM port.
- **`tests/test_transport.py`**: 7 offline unit tests covering Win32 struct layouts, `COM10+` normalization, DCB 38400 8O1 flags, framing, access-denied errors, `PortReset`, `winreg` sorting, and `ports --json`.
- **Verification**: `PYTHONPATH=src python3 -m unittest discover -s tests` passes **45/45 tests** (offline; Win32 backend still needs its first live smoke test against the bench `C2-01CPU` on Windows).

---

## 3. Current `clickPlusPlus` Capability Baseline (v0.7.0)

Run `.\bin\clickplusplus coverage --json` for the authoritative capability matrix. Summary:

### Proven Today
- **Ladder encoding/decoding** (`src/clickplusplus/mnemonic.py`, `ladder.py`): Bit contacts/coils (`LD`/`AND`/`OR`/`OUT`/`PLS`/`SET`/`RST` + `.X`/`.Y`/inverted/edge variants), `ANDB`, `ORB`, `LDFP`, `END`, `EOP`, `TMR` (`0x0051`), `UCNT` (`0x0080`), `UCNT.D` (`0x0081`), `SR` (`0x00B0`), `COPY` (`0x00C0`), `BCPY` (`0x00C2`).
- **Address encoding** (`src/clickplusplus/catalog.py`, `mnemonic.py`): Full PLCType0 catalog; proven words for `C`, `T`, `CT`, `X` (`X69`–`X1187`, `X1320`–`X2000`), `Y` (`Y1`–`Y16`, `Y21`–`Y36`, `Y101`–`Y116`, `Y201`–`Y216`, `Y300`–`Y332`, `Y401`–`Y499`, `Y801`–`Y816`), `DS`, `SD`, `SC`, `TD`, `CTD`, `TXT`.
- **Project directories** (`src/clickplusplus/project.py`): `project.json` + `main.ladder`, CLICK `Address.csv` import (`Use=1`), nickname resolution before compile, CPU & option-slot recording.
- **USB type-1 file transfer** (`src/clickplusplus/client.py`, `crc.py`): Command `0x65` with Modbus CRC-16 over 38400 8O1 USB CDC-ACM, transfer mode (`0x10 0xFE`), type-1 read/write, mandatory readback match.

### Gaps to Close for Full "No CLICK Software" Authoring
1. **Type-1 preamble & additional CPU file types** (`src/clickplusplus/image.py`, `client.py`):
   - `PREAMBLE` (bytes 16–47 of type-1 image) is currently a hardcoded 32-byte constant captured from the bench CPU rather than computed.
   - Only `FILE_TYPE = 0x01` (ladder mnemonic) is read/written. Other CPU files (system setup, I/O slot configuration, retentive/initial values) are not yet transferred.
2. **System & option-slot configuration** (`src/clickplusplus/modules.py`, `setup.py`):
   - `modules.json` and `setup_keys.json` are metadata catalogs only. Ethernet/IP, serial ports, slot-2 `C2-NRED` / I/O module configs, PID, PWM/PTO, HSC, logging, and MQTT are not encoded or downloaded.
3. **Missing ladder instructions & address classes**:
   - Instructions without proven word layouts: Compare contacts, Math, Call/Subroutine, For/Next, Drum, Search, Send/Receive, Motion (`Home`/`Velocity`/`Position`), Email, block coils, other timer time bases.
   - Unencoded addresses: `X1`–`X68` (currently rejected in `x_word()`), `DD`, `DF`, `DH` (type-list base), `XD`, `YD` (trailing `U` flag).
4. **Ethernet transport & runtime I/O**:
   - No Ethernet transport for programming (`0x65` or Ethernet protocol) or runtime data reads/writes (`DS`/`C`/`X`/`Y` / Modbus TCP / RUN-STOP control).
5. **Minor preexisting static-check debt**:
   - `mypy src` has 1 preexisting type error in `src/clickplusplus/catalog.py:127` (`named` variable reused for `dict | None` and `str | None`).

---

## 4. Immediate Checklist for the Local Windows Agent

1. **Tooling check on Windows**:
   - Confirm Python 3.11+ and Git are installed.
   - Install **Wireshark** with **Npcap** (Ethernet capture) and **USBPcap** (USB CDC-ACM capture) if not already present, plus any analysis tools needed for inspecting captures/binaries.
2. **Live smoke test of Windows USB transport on the bench `C2-01CPU`**:
   - Ensure CLICK Programming Software is **closed** (exclusive COM port access).
   - Run:
     ```powershell
     .\bin\clickplusplus ports --json
     .\bin\clickplusplus identity --port COM<N> --json
     ```
   - If `"transfer": false`, enter transfer mode (USB will briefly re-enumerate):
     ```powershell
     .\bin\clickplusplus transfer --port COM<N> --commit --json
     ```
   - Read back the bench CPU's current type-1 image (read-only):
     ```powershell
     .\bin\clickplusplus read --port COM<N> --out bench_cpu.bin --json
     .\bin\clickplusplus decode bench_cpu.bin
     ```
   - Verify the Win32 backend works cleanly end-to-end (adjust DTR/RTS, timing, or USB re-enumeration handling in `src/clickplusplus/transport.py` if any quirk shows up on real hardware).
3. **Configure direct-wired Ethernet to the bench `C2-01CPU`**:
   - Check the bench CPU's configured IP address (via CLICK software over USB) and set a static IP on the directly wired PC Ethernet NIC in the same `/24` subnet (blank gateway).
   - Capture a CLICK software Ethernet connection/download with Wireshark (Npcap) to document the Ethernet framing and port(s).
4. **Audit the real `Machine 1` project on disk**:
   - Locate the existing `Machine 1` CLICK project on this Windows machine.
   - Export `Address.csv` from CLICK software (`Address Picker` → Export) and initialize a `clickplusplus` project directory:
     ```powershell
     .\bin\clickplusplus project init machine1 --cpu C2-01CPU-2
     .\bin\clickplusplus project slot machine1 2 C2-NRED
     .\bin\clickplusplus project import-addresses machine1 Address.csv --json
     ```
   - Inventory every instruction family, address class, Ethernet/Modbus/Node-RED setting, and hardware slot config that `Machine 1` actually uses, and prioritize closing those exact gaps first via differential CLICK downloads + Wireshark captures on the bench `C2-01CPU`.
5. **Prioritized reverse-engineering sequence (on bench `C2-01CPU` first)**:
   - Decode the 32-byte type-1 `PREAMBLE` (`image.py`) by diffing two minimal bench programs of different lengths/contents.
   - Capture and decode the exact instructions & address classes needed by `Machine 1` (e.g., `X1`–`X68`, Compare, Math, `DD`/`DF`/`DH`, etc.).
   - Capture full CLICK download sessions (USB and Ethernet) to identify all non-type-1 file IDs (`0x02`, `0x03`, etc.) carrying system config, Ethernet IP, and option-slot records (including `C2-NRED` in slot 2 when the `C2-01CPU-2` is connected for read-only inspection).
