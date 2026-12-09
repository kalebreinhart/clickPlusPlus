# clickPlusPlus

Author AutomationDirect CLICK C2 ladder and download it over USB. The command is `clickplusplus`. It encodes the mnemonic image this CPU stores and writes that type-1 file. It does not open the CLICK GUI, decrypt a `.ckp`, or edit `Machine1.ckp`.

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
UCNT CT1 400
UCNT.D CT2 32000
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

`DS`, `SD`, `SC`, `TD`, `CTD`, and `TXT` encode to ladder address words. `DD`, `DF`, `DH`, `XD`, and `YD` are named and are not encoded. `clickplusplus setup` lists the English software-setup template key names, including PID, PWM, and PTO. Those names are not written, and a `SecN` / `KeyN` project file is not decoded. Runtime data reads are not wired. Firmware and `.ckp` files stay out of this tool.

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

`C1`–`C2000`, `T1`–`T500`, `CT1`–`CT250`, `X69`–`X1187`, `X1320`–`X2000`, `Y1`–`Y16`, `Y21`–`Y36`, `Y101`–`Y116`, `Y201`–`Y216`, `Y300`–`Y332`, `Y401`–`Y499`, and `Y801`–`Y816`. `Y1` is word `0xC400`, so `Y2` is `0xC401`, `Y5` is `0xC404`, and `Y6` is `0xC405`. `DS1`–`DS4500` is `n-1`. `SD1`–`SD1000` is `0x5000+n-1`. `SC1`–`SC1000` is `0xF000+n-1`. `TD1`–`TD500` is `0x6000+n-1`. `CTD1`–`CTD250` is `0x6800+2*(n-1)`. `TXT1`–`TXT1000` is `0x7000+n-1`. Other X and Y numbers alias a coil or do not match this CPU's address words, and the encoder rejects them. `DD`, `DF`, `DH`, `XD`, and `YD` are named and are not encoded.

`TMR` is stored as opcode `0x0051` (the compiler table's TMR word is `0x0050`). `UCNT` is `0x0080`. `UCNT.D` is `0x0081`. `SR start end` is opcode `0x00B0`, the start address, `FFFF`, and the end address.

Compare contacts, block coils, math, drum, and the other timer time bases are not encoded. This CPU's program does not use them.

## USB

Default port `/dev/ttyACM0` on Linux; on Windows pass `--port COM3` (use `clickplusplus ports --json` to list detected ports, and `.\bin\clickplusplus` to run from a checkout). 38400 8O1, station 1. One process may own the port; close CLICK Programming Software before opening the port.

| Command | Effect |
| --- | --- |
| `ports --json` | List available USB serial ports (`COMx` on Windows, `/dev/ttyACM*` / `/dev/ttyUSB*` on Linux). |
| `identity --json` | Read identity. Byte 5 `0x7D` means transfer mode. |
| `read --out cpu.bin --json` | Read the type-1 file. |
| `write program.ladder --commit --json` | Download and require the readback to match. |
| `transfer --commit --json` | Enter transfer mode. Sends nothing when byte 5 is already `0x7D`. |

`transfer` resets the USB link when it does send. File read and write on this CPU answered in transfer mode. There is no firmware, factory-default, or clear-memory command.

## What was checked

`examples/bench.ladder` is the program read off the bench C2-CPU. `type1_image` of that ladder is the 922-byte file the CPU stored (sha256 `763ef4514a3d529704549ae802834d14f8c47556c94b0d97a0d93f54228e7c84`). On 2026-11-25 that image was written back and the readback matched. `examples/machine1.ladder` reproduces the Machine1 mnemonic compile, including the C321 to C322 edit. `unittest` covers the encoder, the frame bytes, and a scripted download. It does not open the serial port.
