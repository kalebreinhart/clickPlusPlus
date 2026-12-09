"""C2-NRED Node-RED flow authoring, validation, inspection, diffing, and safe deployment.

Zero third-party dependencies (uses Python stdlib ``urllib.request`` and ``json``).
Matches the native ``click-node`` schemas installed on AutomationDirect ``C2-NRED``
modules (``CLICK Read``, ``CLICK Write``, ``CLICK SystemInfo Read``) as well as
standard Node-RED 3.x and ``node-red-dashboard`` nodes.

Safety policy:
- ``CLICK Write`` nodes targeting read-only ``X`` inputs are always rejected.
- ``CLICK Write`` nodes targeting physical ``Y`` outputs are rejected by default
  (write to ``C`` control relays or ``DS``/``DD``/``DF``/``DH`` registers and let
  CPU ladder logic drive ``Y`` outputs safely).
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

from .catalog import CatalogError, describe, parse_address

NODERED_PORT = 1880

CLICK_READ_TYPES = frozenset({"X", "Y", "C", "T", "CT", "SC", "DS", "DD", "DH", "DF", "XD", "YD", "TD", "CTD", "SD", "TXT"})
CLICK_WRITE_TYPES = frozenset({"C", "DS", "DD", "DH", "DF", "TD", "CTD", "SD", "SC", "TXT", "YD", "Y"})
CLICK_SYSINFO_TYPES = frozenset({"SC", "SD"})
_GLOBAL_NODE_TYPES = frozenset({
    "tab", "subflow", "mqtt-broker", "ui_base", "ui_tab", "ui_group",
    "tls-config", "http proxy", "websocket-listener", "websocket-client",
})


class NodeRedError(ValueError):
    pass


def _deterministic_id(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def _split_click_address(address: str) -> tuple[str, str]:
    parsed = parse_address(address.strip())
    if parsed is None:
        raise NodeRedError(f"invalid CLICK address {address!r}")
    mem, num = parsed
    # Validate full span via catalog
    try:
        describe(f"{mem}{num}")
    except CatalogError as exc:
        raise NodeRedError(str(exc)) from exc
    return mem, str(num)


class FlowBuilder:
    """Programmatic builder for C2-NRED Node-RED flows with auto-layout and safety checks."""

    def __init__(self, namespace: str = "clickplusplus") -> None:
        self._ns = namespace
        self._nodes: list[dict[str, Any]] = []
        self._by_id: dict[str, dict[str, Any]] = {}
        self._counter = 0
        self._y_cursor: dict[str, int] = {}

    def _next_id(self, hint: str, explicit_id: str = "") -> str:
        if explicit_id:
            if explicit_id in self._by_id:
                raise NodeRedError(f"duplicate node id {explicit_id!r}")
            return explicit_id
        self._counter += 1
        candidate = _deterministic_id(f"{self._ns}:{self._counter}:{hint}")
        while candidate in self._by_id:
            self._counter += 1
            candidate = _deterministic_id(f"{self._ns}:{self._counter}:{hint}")
        return candidate

    def _next_y(self, tab_id: str, y: int | None) -> int:
        if y is not None:
            self._y_cursor[tab_id] = max(self._y_cursor.get(tab_id, 60), y + 60)
            return y
        cur = self._y_cursor.get(tab_id, 80)
        self._y_cursor[tab_id] = cur + 60
        return cur

    def add_node(self, node: dict[str, Any]) -> str:
        nid = str(node.get("id") or "")
        if not nid:
            nid = self._next_id(str(node.get("type", "node")))
            node = {**node, "id": nid}
        elif nid in self._by_id:
            raise NodeRedError(f"duplicate node id {nid!r}")
        self._nodes.append(node)
        self._by_id[nid] = node
        return nid

    def add_tab(
        self,
        label: str,
        *,
        info: str = "",
        disabled: bool = False,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"tab:{label}", node_id)
        return self.add_node({
            "id": nid,
            "type": "tab",
            "label": label,
            "disabled": disabled,
            "info": info,
        })

    def add_comment(self, tab_id: str, name: str, *, info: str = "", x: int = 160, y: int | None = None, node_id: str = "") -> str:
        nid = self._next_id(f"comment:{name}", node_id)
        return self.add_node({
            "id": nid,
            "type": "comment",
            "z": tab_id,
            "name": name,
            "info": info,
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [],
        })

    def add_click_read(
        self,
        tab_id: str,
        address: str,
        *,
        size: int = 1,
        name: str = "",
        wswap: str = "OFF",
        show_err: bool = True,
        x: int = 420,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        mem, num = _split_click_address(address)
        if mem not in CLICK_READ_TYPES:
            raise NodeRedError(f"CLICK Read does not support memory type {mem!r}")
        if size < 1 or size > 125:
            raise NodeRedError(f"CLICK Read size {size} outside 1..125")
        nid = self._next_id(f"click_read:{mem}{num}:{size}", node_id)
        return self.add_node({
            "id": nid,
            "type": "CLICK Read",
            "z": tab_id,
            "name": name or f"Read {mem}{num}",
            "memorytype": mem,
            "memoryaddress": num,
            "memorysize": str(size),
            "wswap": wswap,
            "showErrCode": 1 if show_err else 0,
            "showErrText": 1 if show_err else 0,
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [[]],
        })

    def add_click_write(
        self,
        tab_id: str,
        address: str,
        *,
        size: int = 1,
        name: str = "",
        wswap: str = "OFF",
        show_err: bool = True,
        allow_y_write: bool = False,
        x: int = 640,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        mem, num = _split_click_address(address)
        if mem == "X":
            raise NodeRedError(f"refusing CLICK Write to read-only input {mem}{num}")
        if mem in ("Y", "YD") and not allow_y_write:
            raise NodeRedError(
                f"refusing direct CLICK Write to physical output {mem}{num}; "
                "write to a C relay or DS/DD/DF/DH register and let CPU ladder drive Y"
            )
        if mem not in CLICK_WRITE_TYPES:
            raise NodeRedError(f"CLICK Write does not support memory type {mem!r}")
        if size < 1 or size > 125:
            raise NodeRedError(f"CLICK Write size {size} outside 1..125")
        nid = self._next_id(f"click_write:{mem}{num}:{size}", node_id)
        return self.add_node({
            "id": nid,
            "type": "CLICK Write",
            "z": tab_id,
            "name": name or f"Write {mem}{num}",
            "memorytype": mem,
            "memoryaddress": num,
            "memorysize": str(size),
            "wswap": wswap,
            "showErrCode": 1 if show_err else 0,
            "showErrText": 1 if show_err else 0,
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [[]],
        })

    def add_click_sysinfo(
        self,
        tab_id: str,
        address: str,
        *,
        size: int = 1,
        name: str = "",
        wswap: str = "OFF",
        show_err: bool = True,
        x: int = 420,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        mem, num = _split_click_address(address)
        if mem not in CLICK_SYSINFO_TYPES:
            raise NodeRedError(f"CLICK SystemInfo Read requires SC or SD address, got {mem}{num}")
        nid = self._next_id(f"click_sys:{mem}{num}:{size}", node_id)
        return self.add_node({
            "id": nid,
            "type": "CLICK SystemInfo Read",
            "z": tab_id,
            "name": name or f"SysInfo {mem}{num}",
            "memorytype": mem,
            "memoryaddress": num,
            "memorysize": str(size),
            "wswap": wswap,
            "showErrCode": 1 if show_err else 0,
            "showErrText": 1 if show_err else 0,
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [[]],
        })

    def add_inject(
        self,
        tab_id: str,
        *,
        name: str = "",
        payload: str = "",
        payload_type: str = "date",
        topic: str = "",
        repeat: str = "",
        once: bool = False,
        once_delay: float = 0.1,
        x: int = 160,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"inject:{name or topic}", node_id)
        return self.add_node({
            "id": nid,
            "type": "inject",
            "z": tab_id,
            "name": name,
            "props": [{"p": "payload"}, {"p": "topic", "vt": "str"}],
            "repeat": str(repeat),
            "crontab": "",
            "once": once,
            "onceDelay": once_delay,
            "topic": topic,
            "payload": payload,
            "payloadType": payload_type,
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [[]],
        })

    def add_function(
        self,
        tab_id: str,
        func: str,
        *,
        name: str = "",
        outputs: int = 1,
        x: int = 420,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"fn:{name}", node_id)
        return self.add_node({
            "id": nid,
            "type": "function",
            "z": tab_id,
            "name": name,
            "func": func,
            "outputs": outputs,
            "timeout": 0,
            "noerr": 0,
            "initialize": "",
            "finalize": "",
            "libs": [],
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [[] for _ in range(outputs)],
        })

    def add_http_in(
        self,
        tab_id: str,
        url: str,
        *,
        method: str = "get",
        name: str = "",
        x: int = 160,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        if not url.startswith("/"):
            raise NodeRedError(f"http in url must start with '/', got {url!r}")
        nid = self._next_id(f"http_in:{method}:{url}", node_id)
        return self.add_node({
            "id": nid,
            "type": "http in",
            "z": tab_id,
            "name": name or f"{method.upper()} {url}",
            "url": url,
            "method": method.lower(),
            "upload": False,
            "swaggerDoc": "",
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [[]],
        })

    def add_http_response(
        self,
        tab_id: str,
        *,
        name: str = "HTTP Response",
        status_code: str = "",
        headers: dict[str, str] | None = None,
        x: int = 860,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"http_resp:{name}", node_id)
        return self.add_node({
            "id": nid,
            "type": "http response",
            "z": tab_id,
            "name": name,
            "statusCode": status_code,
            "headers": headers or {},
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [],
        })

    def add_template(
        self,
        tab_id: str,
        template: str,
        *,
        name: str = "",
        field: str = "payload",
        syntax: str = "plain",
        output: str = "str",
        x: int = 420,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"tpl:{name}", node_id)
        return self.add_node({
            "id": nid,
            "type": "template",
            "z": tab_id,
            "name": name,
            "field": field,
            "fieldType": "msg",
            "format": "html",
            "syntax": syntax,
            "template": template,
            "output": output,
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [[]],
        })

    def add_debug(
        self,
        tab_id: str,
        *,
        name: str = "",
        active: bool = True,
        x: int = 860,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"debug:{name}", node_id)
        return self.add_node({
            "id": nid,
            "type": "debug",
            "z": tab_id,
            "name": name,
            "active": active,
            "tosidebar": True,
            "console": False,
            "tostatus": False,
            "complete": "payload",
            "targetType": "msg",
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [],
        })

    def add_mqtt_broker(
        self,
        name: str,
        broker: str,
        *,
        port: int = 1883,
        client_id: str = "",
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"mqtt_broker:{broker}:{port}", node_id)
        return self.add_node({
            "id": nid,
            "type": "mqtt-broker",
            "name": name,
            "broker": broker,
            "port": str(port),
            "clientid": client_id,
            "autoConnect": True,
            "usetls": False,
            "protocolVersion": "4",
            "keepalive": "60",
            "cleansession": True,
        })

    def add_mqtt_out(
        self,
        tab_id: str,
        broker_id: str,
        topic: str,
        *,
        name: str = "",
        qos: str = "0",
        retain: str = "false",
        x: int = 860,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"mqtt_out:{topic}", node_id)
        return self.add_node({
            "id": nid,
            "type": "mqtt out",
            "z": tab_id,
            "name": name or topic,
            "topic": topic,
            "qos": qos,
            "retain": retain,
            "broker": broker_id,
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [],
        })

    def add_ui_tab(self, name: str, *, icon: str = "dashboard", order: int = 1, node_id: str = "") -> str:
        nid = self._next_id(f"ui_tab:{name}", node_id)
        return self.add_node({
            "id": nid,
            "type": "ui_tab",
            "name": name,
            "icon": icon,
            "order": order,
            "disabled": False,
            "hidden": False,
        })

    def add_ui_group(
        self,
        name: str,
        ui_tab_id: str,
        *,
        order: int = 1,
        width: int = 6,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"ui_group:{name}", node_id)
        return self.add_node({
            "id": nid,
            "type": "ui_group",
            "name": name,
            "tab": ui_tab_id,
            "order": order,
            "disp": True,
            "width": str(width),
            "collapse": False,
        })

    def add_ui_button(
        self,
        tab_id: str,
        group_id: str,
        label: str,
        *,
        payload: str = "true",
        payload_type: str = "bool",
        topic: str = "",
        x: int = 160,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"ui_button:{label}", node_id)
        return self.add_node({
            "id": nid,
            "type": "ui_button",
            "z": tab_id,
            "name": label,
            "group": group_id,
            "order": 0,
            "width": 0,
            "height": 0,
            "passthru": False,
            "label": label,
            "tooltip": "",
            "color": "",
            "bgcolor": "",
            "icon": "",
            "payload": payload,
            "payloadType": payload_type,
            "topic": topic,
            "topicType": "str",
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [[]],
        })

    def add_ui_text(
        self,
        tab_id: str,
        group_id: str,
        label: str,
        *,
        fmt: str = "{{msg.payload}}",
        x: int = 640,
        y: int | None = None,
        node_id: str = "",
    ) -> str:
        nid = self._next_id(f"ui_text:{label}", node_id)
        return self.add_node({
            "id": nid,
            "type": "ui_text",
            "z": tab_id,
            "group": group_id,
            "order": 0,
            "width": 0,
            "height": 0,
            "name": label,
            "label": label,
            "format": fmt,
            "layout": "row-spread",
            "x": x,
            "y": self._next_y(tab_id, y),
            "wires": [],
        })

    def wire(self, src_id: str, dst_id: str, *, port: int = 0) -> None:
        if src_id not in self._by_id:
            raise NodeRedError(f"unknown source node id {src_id!r}")
        if dst_id not in self._by_id:
            raise NodeRedError(f"unknown destination node id {dst_id!r}")
        node = self._by_id[src_id]
        wires = node.setdefault("wires", [])
        while len(wires) <= port:
            wires.append([])
        if dst_id not in wires[port]:
            wires[port].append(dst_id)

    def build(self, *, allow_y_writes: bool = False) -> list[dict[str, Any]]:
        flows = list(self._nodes)
        report = validate_flows(flows, allow_y_writes=allow_y_writes)
        if not report["valid"]:
            raise NodeRedError("; ".join(report["errors"]))
        return flows


def scaffold_plc_dashboard(
    *,
    tab_name: str = "PLC Control",
    reads: list[tuple[str, int, str]] | None = None,
    writes: list[tuple[str, str]] | None = None,
    poll_seconds: float = 1.0,
) -> list[dict[str, Any]]:
    """Generate a validated starter C2-NRED flow with Dashboard widgets + JSON HTTP API.

    - ``reads``: list of ``(address, count, label)``, e.g. ``[("X101", 8, "Inputs"), ("DS1", 4, "Counters")]``
    - ``writes``: list of ``(address, label)``, e.g. ``[("C301", "Start Cycle"), ("C302", "Stop Cycle")]``
      (physical ``Y`` outputs are refused; use ``C`` relays or ``DS`` registers).
    """
    reads = reads or [("X101", 8, "Inputs X101"), ("DS1", 1, "Status DS1")]
    writes = writes or [("C301", "Command C301")]
    fb = FlowBuilder(namespace=f"scaffold:{tab_name}")
    tab = fb.add_tab(
        tab_name,
        info="Generated by clickPlusPlus. Writes target C/DS registers only; CPU ladder drives physical Y outputs.",
    )
    ui_tab = fb.add_ui_tab(tab_name)
    read_grp = fb.add_ui_group("Status", ui_tab, order=1)
    cmd_grp = fb.add_ui_group("Commands", ui_tab, order=2)

    poller = fb.add_inject(
        tab,
        name=f"Poll {poll_seconds}s",
        repeat=str(poll_seconds),
        once=True,
        x=140,
        y=80,
    )
    for idx, (addr, size, label) in enumerate(reads):
        row_y = 80 + idx * 60
        rd = fb.add_click_read(tab, addr, size=size, name=label, x=380, y=row_y)
        txt = fb.add_ui_text(tab, read_grp, label, x=640, y=row_y)
        fb.wire(poller, rd)
        fb.wire(rd, txt)

    base_y = 80 + len(reads) * 60 + 40
    for idx, (addr, label) in enumerate(writes):
        row_y = base_y + idx * 60
        btn = fb.add_ui_button(tab, cmd_grp, label, payload="true", payload_type="bool", x=140, y=row_y)
        wr = fb.add_click_write(tab, addr, size=1, name=label, x=420, y=row_y)
        fb.wire(btn, wr)

    # Read-only JSON health/status endpoint on /api/plc
    api_y = base_y + len(writes) * 60 + 40
    http_in = fb.add_http_in(tab, "/api/plc", method="get", x=140, y=api_y)
    sys_rd = fb.add_click_sysinfo(tab, "SD1", size=12, name="Read SD1..SD12", x=380, y=api_y)
    fmt_fn = fb.add_function(
        tab,
        "msg.headers = {'Content-Type': 'application/json'};\n"
        "msg.payload = {ok: true, sd1_12: msg.payload};\n"
        "return msg;\n",
        name="Format JSON",
        x=620,
        y=api_y,
    )
    http_out = fb.add_http_response(tab, x=840, y=api_y)
    fb.wire(http_in, sys_rd)
    fb.wire(sys_rd, fmt_fn)
    fb.wire(fmt_fn, http_out)
    return fb.build()


def inspect_flows(flows: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize a Node-RED flows array (tabs, node counts, CLICK reads/writes, HTTP/MQTT)."""
    if not isinstance(flows, list):
        raise NodeRedError("flows document must be a JSON list of node objects")
    tabs = [
        {"id": n.get("id", ""), "label": n.get("label", ""), "disabled": bool(n.get("disabled", False))}
        for n in flows
        if isinstance(n, dict) and n.get("type") == "tab"
    ]
    type_counts = Counter(str(n.get("type", "")) for n in flows if isinstance(n, dict))
    click_reads: list[dict[str, Any]] = []
    click_writes: list[dict[str, Any]] = []
    http_endpoints: list[dict[str, str]] = []
    mqtt_topics: list[dict[str, str]] = []
    y_write_warnings: list[str] = []

    for n in flows:
        if not isinstance(n, dict):
            continue
        ntype = str(n.get("type", ""))
        if ntype in ("CLICK Read", "CLICK SystemInfo Read"):
            mem = str(n.get("memorytype", "")).upper()
            addr = str(n.get("memoryaddress", ""))
            size = str(n.get("memorysize", "1"))
            click_reads.append({
                "id": n.get("id", ""),
                "name": n.get("name", ""),
                "node_type": ntype,
                "address": f"{mem}{addr}",
                "size": int(size) if size.isdigit() else size,
            })
        elif ntype == "CLICK Write":
            mem = str(n.get("memorytype", "")).upper()
            addr = str(n.get("memoryaddress", ""))
            size = str(n.get("memorysize", "1"))
            click_writes.append({
                "id": n.get("id", ""),
                "name": n.get("name", ""),
                "address": f"{mem}{addr}",
                "size": int(size) if size.isdigit() else size,
            })
            if mem in ("Y", "YD"):
                y_write_warnings.append(f"node {n.get('id')} ({n.get('name', '')}) writes directly to {mem}{addr}")
        elif ntype == "http in":
            http_endpoints.append({
                "method": str(n.get("method", "get")).upper(),
                "url": str(n.get("url", "")),
                "name": str(n.get("name", "")),
            })
        elif ntype in ("mqtt in", "mqtt out"):
            mqtt_topics.append({
                "direction": "in" if ntype == "mqtt in" else "out",
                "topic": str(n.get("topic", "")),
                "name": str(n.get("name", "")),
            })

    return {
        "nodes": len(flows),
        "tabs": tabs,
        "type_counts": dict(type_counts.most_common()),
        "click_reads": click_reads,
        "click_writes": click_writes,
        "http_endpoints": http_endpoints,
        "mqtt_topics": mqtt_topics,
        "y_write_warnings": y_write_warnings,
    }


def validate_flows(
    flows: list[dict[str, Any]],
    *,
    allow_y_writes: bool = False,
) -> dict[str, Any]:
    """Validate structure, wiring, CLICK addresses, and Y-output safety of a Node-RED flows array."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(flows, list):
        return {"valid": False, "errors": ["flows must be a JSON array"], "warnings": []}

    ids: set[str] = set()
    containers: set[str] = set()
    for idx, node in enumerate(flows):
        if not isinstance(node, dict):
            errors.append(f"item {idx} is not a JSON object")
            continue
        nid = node.get("id")
        ntype = node.get("type")
        if not isinstance(nid, str) or not nid.strip():
            errors.append(f"item {idx} is missing a string 'id'")
            continue
        if nid in ids:
            errors.append(f"duplicate node id {nid!r}")
        ids.add(nid)
        if not isinstance(ntype, str) or not ntype.strip():
            errors.append(f"node {nid!r} is missing a string 'type'")
        elif ntype in ("tab", "subflow"):
            containers.add(nid)

    for node in flows:
        if not isinstance(node, dict):
            continue
        nid = str(node.get("id", ""))
        ntype = str(node.get("type", ""))
        z = node.get("z")
        if z and isinstance(z, str) and z not in containers:
            errors.append(f"node {nid!r} ({ntype}) references missing tab/subflow {z!r}")
        if (
            not z
            and ntype not in _GLOBAL_NODE_TYPES
            and not ntype.startswith("subflow:")
            and "wires" in node
        ):
            # Config nodes often omit 'z' and have no 'wires'; flag only wired nodes missing 'z'
            warnings.append(f"node {nid!r} ({ntype}) has no parent tab 'z'")

        wires = node.get("wires")
        if wires is not None:
            if not isinstance(wires, list):
                errors.append(f"node {nid!r} has non-list 'wires'")
            else:
                for port_idx, targets in enumerate(wires):
                    if not isinstance(targets, list):
                        errors.append(f"node {nid!r} wires[{port_idx}] is not a list")
                        continue
                    for target in targets:
                        if not isinstance(target, str) or target not in ids:
                            errors.append(f"node {nid!r} wire port {port_idx} points to missing node {target!r}")

        if ntype in ("CLICK Read", "CLICK Write", "CLICK SystemInfo Read"):
            mem = str(node.get("memorytype", "")).strip().upper()
            addr = str(node.get("memoryaddress", "")).strip()
            size_raw = str(node.get("memorysize", "1")).strip()
            if not mem or not addr:
                errors.append(f"node {nid!r} ({ntype}) is missing memorytype or memoryaddress")
            else:
                try:
                    describe(f"{mem}{addr}")
                except CatalogError as exc:
                    errors.append(f"node {nid!r} ({ntype}): {exc}")
            if size_raw and (not size_raw.isdigit() or int(size_raw) < 1):
                errors.append(f"node {nid!r} ({ntype}) has invalid memorysize {size_raw!r}")
            if ntype == "CLICK Write":
                if mem == "X":
                    errors.append(f"node {nid!r} (CLICK Write) cannot write read-only input {mem}{addr}")
                elif mem in ("Y", "YD"):
                    msg = f"node {nid!r} (CLICK Write) writes directly to physical output {mem}{addr}"
                    if allow_y_writes:
                        warnings.append(msg)
                    else:
                        errors.append(msg)
            elif ntype == "CLICK SystemInfo Read" and mem not in CLICK_SYSINFO_TYPES:
                errors.append(f"node {nid!r} (CLICK SystemInfo Read) requires SC or SD, got {mem}{addr}")

    summary = inspect_flows(flows) if not errors else {}
    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "nodes": len(flows),
        "tabs": len(containers),
        "click_reads": len(summary.get("click_reads", [])),
        "click_writes": len(summary.get("click_writes", [])),
    }


def diff_flows(local_flows: list[dict[str, Any]], remote_flows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare two Node-RED flows arrays by node ID."""
    local_map = {str(n["id"]): n for n in local_flows if isinstance(n, dict) and "id" in n}
    remote_map = {str(n["id"]): n for n in remote_flows if isinstance(n, dict) and "id" in n}
    added = sorted(set(local_map) - set(remote_map))
    removed = sorted(set(remote_map) - set(local_map))
    modified: list[dict[str, Any]] = []
    unchanged = 0
    for nid in sorted(set(local_map) & set(remote_map)):
        loc = local_map[nid]
        rem = remote_map[nid]
        if loc == rem:
            unchanged += 1
        else:
            changed_keys = sorted(k for k in set(loc) | set(rem) if loc.get(k) != rem.get(k))
            modified.append({"id": nid, "type": loc.get("type", ""), "name": loc.get("name", ""), "changed_keys": changed_keys})
    return {
        "identical": not added and not removed and not modified,
        "added": [{"id": i, "type": local_map[i].get("type", ""), "name": local_map[i].get("name", "")} for i in added],
        "removed": [{"id": i, "type": remote_map[i].get("type", ""), "name": remote_map[i].get("name", "")} for i in removed],
        "modified": modified,
        "unchanged": unchanged,
    }


def load_flows(path: str | Path) -> list[dict[str, Any]]:
    file = Path(path)
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise NodeRedError(f"cannot read flows file {file}: {exc}") from exc
    if isinstance(data, dict) and isinstance(data.get("flows"), list):
        data = data["flows"]
    if not isinstance(data, list):
        raise NodeRedError(f"{file} must contain a JSON array of Node-RED nodes")
    return data


def save_flows(path: str | Path, flows: list[dict[str, Any]]) -> bytes:
    encoded = (json.dumps(flows, indent=2) + "\n").encode("utf-8")
    Path(path).write_bytes(encoded)
    return encoded


class NodeRedClient:
    """Stdlib HTTP client for C2-NRED Admin API (default port 1880)."""

    def __init__(self, host: str, *, port: int = NODERED_PORT, timeout: float = 5.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.base_url = f"http://{host}:{port}"

    def _request_json(
        self,
        path: str,
        *,
        method: str = "GET",
        body: object | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        hdrs = {"Accept": "application/json", **(headers or {})}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise NodeRedError(f"Node-RED {method} {url} failed: {exc}") from exc
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NodeRedError(f"invalid JSON from {url}: {exc}") from exc

    def status(self) -> dict[str, Any]:
        settings = self._request_json("/settings")
        state = self._request_json("/flows/state")
        nodes = self._request_json("/nodes")
        click_types: list[str] = []
        dashboard_types: list[str] = []
        if isinstance(nodes, list):
            for mod in nodes:
                if not isinstance(mod, dict):
                    continue
                mid = str(mod.get("id", ""))
                types = [str(t) for t in mod.get("types") or []]
                if mid.startswith("click-node/"):
                    click_types.extend(types)
                elif mid.startswith("node-red-dashboard/"):
                    dashboard_types.extend(types)
        return {
            "url": self.base_url,
            "version": settings.get("version", ""),
            "flow_state": state.get("state", ""),
            "click_nodes": sorted(click_types),
            "dashboard_nodes": len(dashboard_types),
            "total_node_sets": len(nodes) if isinstance(nodes, list) else 0,
        }

    def get_flows(self) -> list[dict[str, Any]]:
        data = self._request_json("/flows")
        if isinstance(data, dict) and isinstance(data.get("flows"), list):
            return data["flows"]
        if isinstance(data, list):
            return data
        raise NodeRedError(f"unexpected /flows payload from {self.base_url}")

    def deploy_flows(
        self,
        flows: list[dict[str, Any]],
        *,
        backup_path: str | Path | None = None,
        allow_y_writes: bool = False,
        deployment_type: str = "full",
    ) -> dict[str, Any]:
        report = validate_flows(flows, allow_y_writes=allow_y_writes)
        if not report["valid"]:
            raise NodeRedError("refusing to deploy invalid flow: " + "; ".join(report["errors"]))
        backup_saved = ""
        if backup_path is not None:
            existing = self.get_flows()
            save_flows(backup_path, existing)
            backup_saved = str(backup_path)
        self._request_json(
            "/flows",
            method="POST",
            body=flows,
            headers={"Node-RED-Deployment-Type": deployment_type},
        )
        readback = self.get_flows()
        expected_ids = {str(n["id"]) for n in flows}
        actual_ids = {str(n["id"]) for n in readback if isinstance(n, dict) and "id" in n}
        if expected_ids != actual_ids:
            raise NodeRedError(
                f"Node-RED readback node IDs mismatch (sent {len(expected_ids)}, got {len(actual_ids)})"
            )
        return {
            "url": self.base_url,
            "deployed_nodes": len(flows),
            "readback_match": True,
            "backup_path": backup_saved,
            "deployment_type": deployment_type,
        }
