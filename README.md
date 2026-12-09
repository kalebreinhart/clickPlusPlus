# clickPlusPlus

Author AutomationDirect CLICK C2 ladder and system Ethernet settings and download them over USB or Ethernet without third-party packages. The command is `clickplusplus`. It encodes the type-1 mnemonic image (with dynamically computed CRC-32, byte length, and step count), parses/patches type-2 system configs, discovers C2 CPUs and C2-NRED option modules over KOP UDP 25425, and reads/writes runtime memory over Modbus TCP 502. It does not open the CLICK GUI, decrypt a `.ckp`, or edit `Machine1.ckp`.

```bash
./bin/clickplusplus check examples/end.ladder --json
```

There are no third-party packages. `./bin/clickplusplus` and `PYTHONPATH=src python3 -m clickplusplus` are the same command. A virtualenv can also `pip install -e .` and put `clickplusplus` on `PATH`. This machine's system Python is externally managed, so that install belongs in a venv. Pass `--json` before or after the subcommand. Exit 0 is success, exit 1 is an error, and exit 2 is a CPU write refused because `--commit` was missing.

## Ladder

One instruction per line. A blank line separates rungs. `COPY` and `BCPY` are the only instruction on their rung. `#` starts a comment.

```
LD.X X105
SET C320

COPY Y313 C313

TMR T1 250
UCNT CT1 DS401
UCNT.D CT2 32000
BOUT.Y Y1 Y8
ORB
LDFP
END
EOP bare
```

`EOP` with no operand stores the opcode plus `FFFF`. `EOP bare` is the single word at the end of the bench CPU file. The CPU accepted both.

`clickplusplus instructions` lists every mnemonic this encoder emits. `clickplusplus families` lists the CLICK editor menu. Those menu names are not opcodes. `clickplusplus addresses` lists the CLICK memory map, and `clickplusplus address SC11` explains one address or system nickname. `clickplusplus coverage` says what is encoded, what is only catalogued, and what is still closed.

A project is a directory, not a `.ckp`. It holds the ladder and address rows (nickname, comment, initial value, retentive). `import-addresses` copies `Use` 1 rows from a CLICK `Address.csv` and skips `Use` 0 system rows. A nickname in the ladder is rewritten to its address before encode.

```bash
clickplusplus project init pump
clickplusplus project address pump C321 --nickname RunPermit
clickplusplus project import-addresses pump Address.csv
clickplusplus project check pump --json
```

All 16 CLICK memory classes (`DS`, `DD`, `DH`, `DF`, `SD`, `SC`, `TD`, `CTD`, `TXT`, `XD`, `YD`, `X`, `Y`, `T`, `CT`, `C`) bijectively encode to ladder address words matching CLICK 3.92 `Compile.dll`. `clickplusplus setup` lists the English software-setup template key names. `clickplusplus config` reads, inspects, patches Ethernet Port 1 settings (recomputing IEEE CRC-32), and writes validated type-2 system configs. `clickplusplus modbus` reads and writes runtime PLC memory over Modbus TCP port 502. Firmware (`0x05`), factory hardware blocks (`0x06`), and `.ckp` files stay out of this tool.

`clickplusplus modules` lists the six C2 CPUs and the C2 option modules from the CLICK 3.92 module table. A project can record that hardware. The record stays in the project directory.

```bash
clickplusplus project init pump --cpu C2-01CPU-2
clickplusplus project slot pump 1 C2-14D1
clickplusplus module C2-14D1 --json
```

`C2-01CPU` has no option slots. The `-2` CPUs have two, which is the count written in those CPU descriptions. Recording a slot does not download a slot configuration.

From Python:

```python
from clickplusplus import load_ladder, type1_image

image = type1_image(load_ladder("program.ladder"))
```

JSON input is `{"rungs": [[{"mnemonic": "LD", "operand": "C1"}]]}`.

## Addresses

- `DS1`–`DS4500`: `n - 1` (`0x0000`–`0x1193`)
- `DD1`–`DD1000`: `4500 + 2 * (n - 1)` (`0x1194`–`0x1962`)
- `DH1`–`DH500`: `6500 + (n - 1)` (`0x1964`–`0x1B57`)
- `DF1`–`DF500`: `7000 + 2 * (n - 1)` (`0x1B58`–`0x1F3E`)
- `SD1`–`SD1000`: `0x5000 + (n - 1)`; `TD1`–`TD500`: `0x6000 + (n - 1)`; `CTD1`–`CTD250`: `0x6800 + 2 * (n - 1)`; `TXT1`–`TXT1000`: `0x7000 + (n - 1)`
- `XD0`–`XD8u`: `0x7C00 + 2 * slot + u`; `YD0`–`YD8u`: `0x7C40 + 2 * slot + u`
- `X` and `Y` slot banks (`1`–`16`, `21`–`36`, `101`–`116`…`801`–`816`): `base + (k // 100) * 32 + (k % 100)` (`base = 0xC000` for `X`, `0xC400` for `Y`, `k = n - 1`, `k -= 4` for `20 <= k <= 35`)
- `T1`–`T500`: `0xC800 + (n - 1)`; `CT1`–`CT250`: `0xCC00 + (n - 1)`; `C1`–`C2000`: `0xD000 | (n - 1)`; `SC1`–`SC1000`: `0xF000 + (n - 1)`

Timers (`TMR`/`TMRI`/`ATMR`/`ATMRI` × ms/`.S`/`.M`/`.H`/`.D`) and counters (`UCNT`/`DCNT`/`UDCNT`) use the even opcode for register setpoints (e.g., `UCNT CT1 DS401` → `0x0080`) and the odd opcode (`| 1`) for constant presets (e.g., `TMR T1 250` → `0x0051`, `UCNT.D CT2 32000` → `0x0081`). Block coils (`BOUT`/`BSET`/`BRST` + `.Y`/`P`) and `SR` encode as `[opcode, start, 0xFFFF, end]`. Compare contacts, math, drum, search, send/receive, motion, and email are not encoded yet.

## USB & Ethernet

Default port `/dev/ttyACM0` on Linux; on Windows pass `--port COM4` (use `.\bin\clickplusplus ports --json` to list detected ports). For Ethernet KOP UDP `25425`, pass `--host <IP>` instead of `--port`. Close CLICK Programming Software before opening a USB COM port.

| Command | Effect |
| --- | --- |
| `ports --json` | List available USB serial ports. |
| `discover --json` | Broadcast KOP UDP 25425 discovery for C2 CPUs and C2-NRED option modules. |
| `slots --host IP --json` | Read live installed option-slot modules in RUN mode (`0x43 0x0C30`). |
| `identity [--port COM4 \| --host IP] --json` | Read 46-byte CPU identity. Byte 5 `0x7D` means transfer mode. |
| `read --out cpu.bin [--user U --password P] --json` | Read the type-1 file (in transfer mode, or in RUN mode with `--user`/`--password`). |
| `write program.ladder --commit --json` | Download ladder (preserving the CPU's 16-byte flash bank header) and require exact readback match. |
| `transfer --commit --json` | Enter transfer mode (`0x10 0xFE`). Sends nothing when byte 5 is already `0x7D`. |
| `reset --commit --json` | Reboot out of transfer mode back to normal RUN/STOP mode (`0x0F 0x00`). |
| `config read/inspect/set-ethernet/write` | Read, inspect, patch Ethernet Port 1 settings, or write validated type-2 system configs (`--commit`). |
| `modbus read/write --host IP ADDR` | Read or write (`--commit`) runtime PLC memory over Modbus TCP port 502. |

`transfer` resets the USB link when it sends. Writes are hard-restricted to file types `0x01` (ladder) and `0x02` (system config); there is no firmware (`0x05`), factory block (`0x06`), factory-default, or clear-memory command.

## What was checked

- `examples/bench.ladder`: reproduces the 922-byte bench `C2-01CPU` type-1 image (`sha256` `763ef4514a3d529704549ae802834d14f8c47556c94b0d97a0d93f54228e7c84`, CRC-32 `0xE284459D`), live-verified for read/write over both Windows USB (`COM4`) and Ethernet KOP UDP 25425.
- `examples/machine1_prod.ladder`: captured read-only in RUN mode from a production `C2-01CPU-2` (Slot 1 `C2-14D1`, Slot 2 `C2-NRED`), re-encoded bit-for-bit (`CRC-32` `0xB2D8DAC7`, 924-byte Type-1 `sha256` `27cea7d80fdcbed084f8cabb2542a6c1f7d4a488ee6d2ca412791314b076bb50`), live-verified for write + readback + `reset` + dynamic-preamble modified write (`0x872C4403`) + exact restore on 2026-12-09.
- `unittest` (54 tests) and `mypy src` (0 errors) cover the encoder, dynamic preamble, type-2 config, KOP Ethernet, Modbus TCP, Win32 serial backend, and scripted downloads offline.
