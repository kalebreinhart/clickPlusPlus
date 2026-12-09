# clickPlusPlus

Author AutomationDirect CLICK PLUS (`C2`) ladder logic, Type-2 system configurations, and `C2-NRED` Node-RED flows from code and deploy them over USB or Ethernet without third-party runtime packages or CLICK Programming Software. The command is `clickplusplus`. It encodes the type-1 mnemonic image (with dynamically computed IEEE CRC-32, byte length, and step count), synthesizes and patches type-2 system configurations (`CPU`, C2 option slots, C0 expansion I/O slots, Serial Port 2/3, and Ethernet Port 1), discovers C2 CPUs and C2-NRED option modules over KOP UDP 25425, reads live PLC diagnostics & RTC clock, switches RUN/STOP mode, authors/validates/diffs/deploys `C2-NRED` Node-RED flows over HTTP 1880, and reads/writes runtime memory over Modbus TCP 502. It does not open the CLICK GUI, decrypt a `.ckp`, or edit `Machine1.ckp`.

```bash
./bin/clickplusplus check examples/end.ladder --json
```

There are zero third-party runtime dependencies (Python stdlib `>=3.11`). `./bin/clickplusplus` (or `.\bin\clickplusplus.cmd` on Windows) and `PYTHONPATH=src python3 -m clickplusplus` are the same command. Pass `--json` before or after the subcommand. Exit 0 is success, exit 1 is an error, and exit 2 is a CPU write refused because `--commit` was missing.

## Ladder

One instruction per line. A blank line separates rungs. `#` starts a comment (preserved inside `"..."` string literals).

```
LD.GT DS1 500
AND.NE DH1 0x00FF
OUT C1

LD SC1
MATH DS10 = (DS1 + DS2) * 10 - DS3 / 2
MATHP DF1 = SQRT(DF2 ^ 2 + DF3 ^ 2) + SIN(RAD(45.0)) * PI
LMATH DH5 = (DH1 AND 0x00FF) OR (DH2 LSH 4)
FILL DS20 DS29 0
PACK DH1 C1 C16
UNPACK C101 C116 DH1

LD X1
CALL 1

LD SC1
FOR 5
  COPY DS100 42
NEXT

TMR T1 250
UCNT CT1 DS401
UCNT.D CT2 32000
BOUT.Y Y1 Y8
END
SLBL 1
LD SC1
OUT C2
SRET
ENDS
EOP bare
```

- **Contacts & Coils**: `LD`/`AND`/`OR` (+ `I`, `.X`, `P`, `F`), `OUT`/`PLS`/`SET`/`RST` (+ `.Y`, `P`), block coils (`BOUT`/`BPLS`/`BSET`/`BRST` + `.Y`, `P`), `SR`, stack/control (`NOP`, `INV`, `ANDB`, `ORB`, `MPS`, `MRD`, `MPP`, `LDFP`, `MLS`, `MLR`, `END`, `ENDS`, `ENDI`, `EOP`).
- **Compare Contacts (18 opcodes)**: `LD.EQ`/`NE`/`GT`/`GE`/`LT`/`LE`, `AND.*`, `OR.*` supporting register, signed int16/int32, hex uint16/uint32 (`0x...`), IEEE float32 (`3.5`), and ASCII string (`"HELLO"`) operands.
- **Math Formulas (`MATH`, `MATHP`, `LMATH`, `LMATHP`)**: compiles infix expressions into CLICK C2 32-bit RPN bytecode (`+ - * / MOD ^ AND OR XOR LSH RSH LRO RRO SQRT SIN COS TAN ASIN ACOS ATAN LN LOG RAD DEG PI SUM(start:end)`) and decodes C2 RPN back to readable infix (including CLICK-compiled reversed-operand opcodes).
- **Subroutines & Loops**: `CALL 1..64` (automatically backpatched to `SLBL` byte offset), `SLBL 1..64`, `ILBL 1..8`, `SRET`, `IRET`, `FOR`/`FORP` (`reg | count`) with automatic `loop_body_steps` backpatching to matching `NEXT` (including nested loops).
- **Data Moves & Search**: `COPY`/`COPYP` (standalone or conditional, register or int16/int32/hex/float/string constant), `BCPY`/`BCPYP` (standalone or conditional), `FILL`/`FILLP` (register or constant/string), `PACK`/`PACKP`, `UNPACK`/`UNPACKP`, and all 12 Search boxes (`SER.EQ`..`SER.LE`, `SERP.EQ`..`SERP.LE` with optional found-flag bit and `CONT`).
- **Timers & Counters**: all 20 timer variants (`TMR`/`TMRI`/`ATMR`/`ATMRI` × ms/`.S`/`.M`/`.H`/`.D`) and 3 counter families (`UCNT`/`DCNT`/`UDCNT`, register or 32-bit constant).

`clickplusplus instructions` lists every mnemonic this encoder emits. `clickplusplus coverage` reports what is proven, partial, catalogued, closed, or refused.

## Projects & Type-2 System Config

A project directory is the source of truth for both ladder logic and Type-2 (`0x02`) hardware/network configuration (it is not a `.ckp`):

```bash
clickplusplus project init cell --cpu C2-01CPU-2
clickplusplus project slot cell 1 C2-14D1
clickplusplus project slot cell 2 C2-NRED
clickplusplus project io-slot cell 1 C0-16NE3
clickplusplus project ethernet cell --ip 192.168.1.10 --mask 255.255.255.0 --gateway 0.0.0.0 --name Machine1
clickplusplus project serial cell --port-num 3 --protocol modbus --baud 38400 --parity odd --node 1
clickplusplus project nodered-init cell --host 192.168.1.11
clickplusplus project address cell DS1 --nickname Speed
clickplusplus project import-addresses cell Address.csv
clickplusplus project check cell --json
clickplusplus project build-config cell --out system.bin --json
clickplusplus project deploy cell --port COM4 --with-config --with-nodered --commit --json
```

Standalone Type-2 (`0x02`) config synthesis and patching (zero CLICK GUI required):

```bash
clickplusplus config build --out cfg.bin --cpu C2-01CPU-2 --ip 192.168.1.10 --option-slot 1=C2-14D1 --option-slot 2=C2-NRED --io-slot 1=C0-16NE3 --json
clickplusplus config set-slots cfg.bin --out cfg2.bin --option-slot 1=C2-14D2 --json
clickplusplus config set-serial cfg2.bin --out cfg3.bin --port-num 3 --protocol modbus --baud 19200 --parity even --node 5 --timeout-ms 500 --json
clickplusplus config set-ethernet cfg3.bin --out cfg4.bin --ip 192.168.1.20 --name Cell2 --json
clickplusplus config inspect cfg4.bin --json
clickplusplus config write cfg4.bin --port COM4 --commit --json
```

## Addresses

All 16 CLICK memory classes bijectively encode to ladder address words matching CLICK 3.92 `Compile.dll`:

- `DS1`–`DS4500`: `n - 1` (`0x0000`–`0x1193`)
- `DD1`–`DD1000`: `4500 + 2 * (n - 1)` (`0x1194`–`0x1962`)
- `DH1`–`DH500`: `6500 + (n - 1)` (`0x1964`–`0x1B57`)
- `DF1`–`DF500`: `7000 + 2 * (n - 1)` (`0x1B58`–`0x1F3E`)
- `SD1`–`SD1000`: `0x5000 + (n - 1)`; `TD1`–`TD500`: `0x6000 + (n - 1)`; `CTD1`–`CTD250`: `0x6800 + 2 * (n - 1)`; `TXT1`–`TXT1000`: `0x7000 + (n - 1)`
- `XD0`–`XD8u`: `0x7C00 + 2 * slot + u`; `YD0`–`YD8u`: `0x7C40 + 2 * slot + u`
- `X` and `Y` slot banks (`1`–`16`, `21`–`36`, `101`–`116`…`801`–`816`): `base + (k // 100) * 32 + (k % 100)` (`base = 0xC000` for `X`, `0xC400` for `Y`, `k = n - 1`, `k -= 4` for `20 <= k <= 35`)
- `T1`–`T500`: `0xC800 + (n - 1)`; `CT1`–`CT250`: `0xCC00 + (n - 1)`; `C1`–`C2000`: `0xD000 | (n - 1)`; `SC1`–`SC1000`: `0xF000 + (n - 1)`

## USB, Ethernet, Modbus & Node-RED

Default port `/dev/ttyACM0` on Linux; on Windows pass `--port COM4` (`.\bin\clickplusplus ports --json`). For Ethernet KOP UDP `25425`, pass `--host <IP>`. Close CLICK Programming Software before opening a USB COM port.

| Command | Effect |
| --- | --- |
| `ports --json` | List available USB serial ports. |
| `discover --json` | Broadcast KOP UDP 25425 discovery for C2 CPUs and C2-NRED option modules. |
| `slots --host IP --json` | Read live installed option-slot modules in RUN mode (`0x43 0x0C30`). |
| `status --host IP --json` | Read live PLC diagnostics: RUN/STOP mode, firmware, `SD1` error code + active `SC` error flags, scan time, RTC, Port 1 IP/MAC/link, and installed option slots. |
| `rtc get\|set --host IP [--now \| --datetime ISO] [--commit] --json` | Read (`SD19..26`) or set (`SD29..36` + `SC53`/`SC55`) the PLC Real-Time Clock over Modbus TCP. |
| `identity [--port COM4 \| --host IP] --json` | Read 46-byte CPU identity (`mode_name`: `stop`, `run`, or `transfer`). |
| `mode run\|stop --commit --json` | Switch PLC operating mode (`0x65 0x10 0x82` RUN / `0x80` STOP). |
| `read --out cpu.bin [--user U --password P] --json` | Read the type-1 file (in transfer mode, or in RUN mode with `--user`/`--password`). |
| `write program.ladder --commit --json` | Download ladder (preserving the CPU's 16-byte flash bank header) and require exact readback match. |
| `transfer --commit --json` | Auto-stop RUN if needed and enter transfer mode (`0x10 0xFE`). Sends nothing when already `0x7D`. |
| `reset --commit --json` | Reboot out of transfer mode back to normal RUN/STOP mode (`0x0F 0x00`). |
| `config read/inspect/build/set-ethernet/set-slots/set-serial/write` | Read, inspect, synthesize from scratch, patch, or write validated type-2 system configs (`--commit`). |
| `modbus read/write --host IP ADDR` | Read or write (`--commit`) runtime PLC memory over Modbus TCP port 502. |
| `nodered status/pull/inspect/validate/diff/scaffold/push` | Full `C2-NRED` Node-RED flow lifecycle over HTTP 1880 (native `CLICK Read`/`Write`/`SystemInfo`, safety validator refusing direct `Y`/`X` writes, pre-deploy backup, and readback ID verification). |

Writes are hard-restricted to file types `0x01` (ladder) and `0x02` (system config); there is no firmware (`0x05`), factory block (`0x06`), factory-default, or clear-memory command.

## What was checked

- `examples/bench.ladder`: reproduces the 922-byte bench `C2-01CPU` type-1 image (`sha256` `763ef4514a3d529704549ae802834d14f8c47556c94b0d97a0d93f54228e7c84`, CRC-32 `0xE284459D`), live-verified over Windows USB (`COM4`) and Ethernet KOP UDP 25425.
- `examples/machine1_prod.ladder`: reproduces the live production `C2-01CPU-2` program bit-for-bit (`CRC-32` `0xB2D8DAC7`), live-verified via one-command `project deploy --with-config --commit` from RUN mode with exact readback match.
- **Live Silicon Execution (`C2-01CPU-2` + `C2-14D1` + `C2-NRED`)**: verified real PLC scan execution over Modbus TCP for `COPY` constants, `MATH` integer & float32 (`SQRT(16.0) + 2.5 = 6.5`), `LMATH` hex/bitwise, Compare contacts (`LD.EQ` + `AND.GT`), `FILL`, `SER.EQ`, `PACK`/`UNPACK`, `FOR`/`NEXT`, `CALL`/`SLBL`/`SRET`, `rtc set --now`, `mode stop`/`mode run` (`0x80`/`0x82`), synthesized Type-2 config clearing `SD1=102`, and `C2-NRED` scaffold/validate/push/HTTP API readback/restore.
- `build_config(...)`: synthesizes a clean 120,144-byte Type-2 system config from scratch that reproduces the live production `C2-01CPU-2` Type-2 body (`120,128` bytes, CRC-32 `0x93A12BC1`) bit-for-bit.
- `unittest` (78 tests) and `mypy src` (0 errors) cover all instructions, Math RPN compilation/decompilation, Compare, Search, `CALL`/`SLBL` & `FOR`/`NEXT` backpatching, Type-2 config synthesis, diagnostics/RTC, Node-RED authoring/validation/deployment, project deploy, KOP Ethernet, Modbus TCP, and Win32 serial transport.
