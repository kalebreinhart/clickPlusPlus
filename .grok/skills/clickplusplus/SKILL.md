---
name: clickplusplus
description: >
  Encode, decode, and download AutomationDirect CLICK PLUS (C2) ladder logic,
  Type-2 system configurations, and C2-NRED Node-RED flows over USB or Ethernet
  without the CLICK GUI, and manage clickplusplus projects, PLC diagnostics/RTC/mode,
  and Modbus TCP runtime data.
  Use when the user says clickPlusPlus, /clickplusplus, write ladder to the
  CLICK CPU, nickname, address catalog, module catalog, type-1 mnemonic, type-2 config,
  or the clickplusplus command.
---

# clickPlusPlus

Author CLICK PLUS (`C2`) ladder logic and Type-2 system configs with the `clickplusplus` command (zero third-party runtime dependencies, Python `>=3.11`). On Windows run `.\bin\clickplusplus.cmd`; on Linux run `./bin/clickplusplus` (or `python -m clickplusplus`).

Pass `--json`. Exit 0 is success, exit 1 is an error, exit 2 is a write refused without `--commit`. A CPU write is finished only when the JSON says `"match": true`.

## Write a ladder

One instruction per line. A blank line separates rungs. `#` starts a comment (preserved inside `"..."`).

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

LD SC1
FOR 5
  COPY DS100 42
NEXT

TMR T1 250
UCNT CT1 DS401
UCNT.D CT2 32000
END
EOP bare
```

- All 16 memory classes (`DS`, `DD`, `DH`, `DF`, `SD`, `SC`, `TD`, `CTD`, `TXT`, `XD`, `YD`, `X1`–`X816`, `Y1`–`Y816`, `T`, `CT`, `C`) bijectively encode matching CLICK 3.92 `Compile.dll`.
- Supported instructions: all bit contacts/coils, all 18 compare contacts (`LD`/`AND`/`OR` × `EQ`/`NE`/`GT`/`GE`/`LT`/`LE` with register/int16/int32/hex/float/string), block coils (`BOUT`/`BPLS`/`BSET`/`BRST`), `SR`, all 20 timer variants (`TMR`/`TMRI`/`ATMR`/`ATMRI` × ms/`.S`/`.M`/`.H`/`.D`), counters (`UCNT`/`DCNT`/`UDCNT`), data moves (`COPY`/`COPYP`, `BCPY`/`BCPYP`, `FILL`/`FILLP`, `PACK`/`PACKP`, `UNPACK`/`UNPACKP`), all 12 Search boxes (`SER.*`/`SERP.*`), math (`MATH`/`MATHP`/`LMATH`/`LMATHP` infix formulas), subroutines (`CALL`/`SLBL`/`ILBL`/`SRET`/`IRET` with automatic byte-offset backpatching), and loops (`FOR`/`FORP`/`NEXT` with automatic step-count backpatching).
- `clickplusplus instructions --json` lists every supported mnemonic. `clickplusplus coverage --json` reports proven vs closed areas.

## Project and Type-2 System Config

A project directory holds ladder, addresses, CPU, C2 option slots (1–2), C0 expansion I/O slots (1–8), Ethernet Port 1, Serial Port 2/3, and optional C2-NRED `flows.json`. It is not a `.ckp`.

```bash
clickplusplus project init DIR --cpu C2-01CPU-2
clickplusplus project slot DIR 1 C2-14D1 --json
clickplusplus project slot DIR 2 C2-NRED --json
clickplusplus project io-slot DIR 1 C0-16NE3 --json
clickplusplus project ethernet DIR --ip 192.168.1.10 --mask 255.255.255.0 --gateway 0.0.0.0 --name Machine1 --json
clickplusplus project serial DIR --port-num 3 --protocol modbus --baud 38400 --parity odd --node 1 --json
clickplusplus project nodered-init DIR --host 192.168.1.11 --json
clickplusplus project address DIR DS1 --nickname Speed --json
clickplusplus project import-addresses DIR Address.csv --json
clickplusplus project check DIR --json
clickplusplus project build-config DIR --out system.bin --json
clickplusplus project deploy DIR --port COM4 --with-config --with-nodered --commit --json
```

Standalone Type-2 (`0x02`) config commands:

```bash
clickplusplus config build --out cfg.bin --cpu C2-01CPU-2 --ip 192.168.1.10 --option-slot 1=C2-14D1 --option-slot 2=C2-NRED --json
clickplusplus config set-slots cfg.bin --out cfg2.bin --io-slot 1=C0-16NE3 --json
clickplusplus config set-serial cfg2.bin --out cfg3.bin --port-num 3 --node 5 --timeout-ms 500 --json
clickplusplus config set-ethernet cfg3.bin --out cfg4.bin --ip 192.168.1.20 --name Cell2 --json
clickplusplus config inspect cfg4.bin --json
clickplusplus config write cfg4.bin --port COM4 --commit --json
```

## Talk to the CPU

Pass `--port COM4` (Windows) / `--port /dev/ttyACM0` (Linux) for USB, or `--host <IP>` for Ethernet KOP UDP 25425.

```bash
clickplusplus ports --json
clickplusplus discover --json
clickplusplus status --host 192.168.1.10 --json
clickplusplus rtc get --host 192.168.1.10 --json
clickplusplus rtc set --host 192.168.1.10 --now --commit --json
clickplusplus slots --host 192.168.1.10 --json
clickplusplus identity --port COM4 --json
clickplusplus mode stop --port COM4 --commit --json
clickplusplus mode run --port COM4 --commit --json
clickplusplus transfer --port COM4 --commit --json
clickplusplus read --port COM4 --out cpu.bin --json
clickplusplus write PROGRAM.ladder --port COM4 --commit --json
clickplusplus reset --port COM4 --commit --json
clickplusplus modbus read --host 192.168.1.10 DS100 --json
clickplusplus nodered status --host 192.168.1.11 --json
clickplusplus nodered pull --host 192.168.1.11 --out flows.json --json
clickplusplus nodered scaffold --out app.json --read X101:8:Inputs --write C301:Start --json
clickplusplus nodered validate app.json --json
clickplusplus nodered diff app.json --host 192.168.1.11 --json
clickplusplus nodered push app.json --host 192.168.1.11 --backup prev.json --commit --json
```

- `write`, `config write`, `project deploy`, `transfer`, `reset`, `mode`, `rtc set`, `modbus write`, and `nodered push` refuse without `--commit`.
- `nodered validate` / `nodered push` refuse direct writes to `Y` outputs (and `X` inputs) by default so CPU ladder arbitrates physical outputs; Node-RED writes `C`/`DS`/`DD`/`DF`/`DH`.
- Writes are hard-restricted to file types `0x01` (ladder) and `0x02` (system config). Never flash firmware (`0x05`), touch factory blocks (`0x06`), factory-default, clear memory, or edit `.ckp` files.

## Python

```python
from clickplusplus import FlowBuilder, build_config, load_ladder, type1_image, validate_flows

ladder_img = type1_image(load_ladder("PROGRAM.ladder"))
config_img = build_config(cpu="C2-01CPU-2", ip="192.168.1.10", option_slots={1: "C2-14D1", 2: "C2-NRED"})
```
