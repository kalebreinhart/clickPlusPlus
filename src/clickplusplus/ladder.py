"""Ladder text and JSON for an agent to read and write.

A blank line separates rungs. ``COPY`` and ``BCPY`` are the only
instruction on their rung. ``#`` and ``;`` start a comment.

```
LD.X X105
SET C320

COPY Y313 C313

TMR T1 250
EOP bare
```

JSON is either ``{"rungs": [[{"mnemonic": "LD", "operand": "C1"}]]}``
or a bare list of those rungs.
"""

from __future__ import annotations

import json
from pathlib import Path

from .mnemonic import BOXES, FFFF, OP, Rungs

KNOWN = set(OP) | BOXES


class LadderError(ValueError):
    pass


def parse_ladder(text: str) -> Rungs:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return _parse_json(stripped)
    rungs: Rungs = []
    current: list[tuple[str, str]] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        instruction = _parse_line(raw, number)
        if instruction is None:
            if current:
                rungs.append(current)
                current = []
            continue
        current.append(instruction)
    if current:
        rungs.append(current)
    if not rungs:
        raise LadderError("ladder has no instructions")
    return rungs


def load_ladder(path: str | Path) -> Rungs:
    file = Path(path)
    try:
        text = file.read_text(encoding="utf-8")
    except OSError as exc:
        raise LadderError(f"cannot read {file}: {exc.strerror}") from exc
    return parse_ladder(text)


def instruction_count(rungs: Rungs) -> int:
    return sum(len(rung) for rung in rungs)


def format_ladder(rungs: Rungs) -> str:
    lines: list[str] = []
    for rung in rungs:
        for mnemonic, operand in rung:
            lines.append(f"{mnemonic} {operand}".rstrip())
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _parse_line(raw: str, number: int) -> tuple[str, str] | None:
    line = raw.split("#", 1)[0].strip()
    if not line or line.startswith(";"):
        return None
    parts = line.split(None, 1)
    mnemonic = parts[0].upper()
    operand = parts[1].strip() if len(parts) > 1 else ""
    if operand.lower() == "bare":
        operand = "bare"
    else:
        operand = operand.upper()
    if mnemonic not in KNOWN:
        raise LadderError(f"line {number}: unknown mnemonic {mnemonic}")
    if mnemonic in FFFF and mnemonic != "EOP" and operand:
        raise LadderError(f"line {number}: {mnemonic} takes no operand")
    if mnemonic == "EOP" and operand not in ("", "bare"):
        raise LadderError(f"line {number}: EOP operand is empty or 'bare'")
    return mnemonic, operand


def _parse_json(text: str) -> Rungs:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LadderError(f"ladder JSON: {exc}") from exc
    if isinstance(data, dict):
        data = data.get("rungs")
    if not isinstance(data, list) or not data:
        raise LadderError("ladder JSON needs a non-empty rungs list")
    rungs: Rungs = []
    for rung in data:
        if not isinstance(rung, list) or not rung:
            raise LadderError("each rung is a non-empty list of instructions")
        instructions: list[tuple[str, str]] = []
        for item in rung:
            if not isinstance(item, dict) or "mnemonic" not in item:
                raise LadderError("each instruction needs a mnemonic")
            mnemonic = str(item["mnemonic"]).upper()
            operand = str(item.get("operand", ""))
            if operand.lower() == "bare":
                operand = "bare"
            else:
                operand = operand.upper()
            if mnemonic not in KNOWN:
                raise LadderError(f"unknown mnemonic {mnemonic}")
            instructions.append((mnemonic, operand))
        rungs.append(instructions)
    return rungs
