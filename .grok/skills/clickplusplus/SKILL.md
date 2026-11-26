---
name: clickplusplus
description: >
  Encode, decode, and download AutomationDirect CLICK C2 ladder over USB
  without the CLICK GUI, and name addresses and C2 modules in a clickplusplus project.
  Use when the user says clickPlusPlus, /clickplusplus, write ladder to the
  CLICK CPU, nickname, address catalog, module catalog, type-1 mnemonic, or the clickplusplus command.
---

# clickPlusPlus

Author CLICK C2 ladder with the `clickplusplus` command. The package lives at `/home/kaleb/clickPlusPlus`. Run `/home/kaleb/clickPlusPlus/bin/clickplusplus`. The commands below use that program; call it by that path when `clickplusplus` is not on `PATH`. There are no third-party packages. Do not `pip install` into the system Python; it is externally managed.

Pass `--json`. Exit 0 is success. A write is finished only when the JSON says `"match": true`.

## Write a ladder

One instruction per line. A blank line separates rungs. `COPY` and `BCPY` are the only instruction on their rung.

```
LD.X X105
SET C320

COPY Y313 C313

TMR T1 250
UCNT CT1 400
UCNT.D CT2 32000
LDFP
END
EOP bare
```

`clickplusplus instructions --json` lists every mnemonic and its operand. `clickplusplus families --json` lists the CLICK editor menu (names and help text, not opcodes). An illegal address raises an error that names the legal range. Slot-card outputs `Y1`–`Y16` encode; `Y1`, `Y2`, `Y5`, and `Y6` are in that bank. `Y1` is word `0xC400`. `DS`, `SD`, `SC`, `TD`, `CTD`, and `TXT` encode. `DD`, `DF`, `DH`, `XD`, and `YD` do not. `SR start end` is the four-word shift (`0x00B0`, start, `FFFF`, end). Do not invent compare, math, drum, block-coil, or other timer time-base instructions. `TMR` is the stored `0x0051` form.

## Project and addresses

A project directory is the agent’s document. It is not a `.ckp`. CLICK will not open it.

```bash
clickplusplus project init DIR
clickplusplus project address DIR C321 --nickname RunPermit --json
clickplusplus project import-addresses DIR Address.csv --json
clickplusplus project check DIR --json
clickplusplus address _PLC_Mode --json
clickplusplus modules --kind cpu --json
clickplusplus project cpu DIR C2-01CPU-2
clickplusplus project slot DIR 1 C2-14D1 --json
clickplusplus coverage --json
```

`project import-addresses` copies `Use` 1 rows from a CLICK `Address.csv`. `Use` 0 system rows are skipped. `AddrKey` and `DataType` are not interpreted. `project check` rewrites nicknames to addresses and encodes. Its `missing_addresses` list is ladder addresses with no project row. The ladder still encodes. `clickplusplus setup` lists English software-setup template key names. It does not decode a `Project.ini` and it does not write those settings. `coverage` is the list of what is proven, only catalogued, closed, or refused. Do not invent a data read or a setup-value write. Do not open or write a `.ckp`.

`modules` lists C2 CPUs and option modules. `project cpu` and `project slot` record that choice in the project directory. A slot record is not a download. `C2-01CPU` has no option slots. A `-2` CPU has two.

Check a bare ladder before any USB use:

```bash
clickplusplus check PROGRAM.ladder --json
```

`examples/bench.ladder` is the bench CPU program that already round-tripped. `examples/end.ladder` is only `LDFP` / `END` / `EOP`.

## Talk to the CPU

Default port is `/dev/ttyACM0`. Pass `--port` for another device. One process may open it. This skill does not open the CLICK GUI.

```bash
clickplusplus identity --json
clickplusplus read --out cpu.bin --json
clickplusplus write PROGRAM.ladder --commit --json
```

- `write` and `transfer` refuse without `--commit`. Pass `--commit` only after the user asked for that USB operation.
- `write` requires transfer mode (identity byte 5 is `0x7D`). If it is not, stop and say so. `clickplusplus transfer --commit --json` enters transfer mode and resets USB. It sends nothing when byte 5 is already `0x7D`.
- Do not factory-default, clear memory, or flash firmware. This tool has no command for those.
- Leave `Machine1.ckp` and other CLICK project files alone.

## Python

```python
from clickplusplus import load_ladder, type1_image

image = type1_image(load_ladder("PROGRAM.ladder"))
```
