"""Author CLICK C2 ladder, system config, and projects, and deploy over USB or Ethernet."""

from .catalog import describe
from .config import (
    build_config,
    parse_config,
    patch_cpu,
    patch_ethernet,
    patch_io_slots,
    patch_option_slots,
    patch_serial_port,
)
from .diagnostics import read_rtc, read_status, write_rtc
from .ethernet import KopEthernetTransport, ModbusTcpClient, discover_plcs
from .image import decode_image, type1_image, type1_preamble
from .ladder import format_ladder, load_ladder, parse_ladder
from .math_expr import decode_math_expr, encode_math_expr
from .mnemonic import encode_file
from .nodered import (
    FlowBuilder,
    NodeRedClient,
    diff_flows,
    inspect_flows,
    scaffold_plc_dashboard,
    validate_flows,
)
from .project import (
    check_project,
    init_project,
    init_project_nodered,
    load_project,
    project_config,
    project_image,
    project_nodered_flows,
    set_serial,
)

__version__ = "1.0.0"

__all__ = [
    "FlowBuilder",
    "KopEthernetTransport",
    "ModbusTcpClient",
    "NodeRedClient",
    "__version__",
    "build_config",
    "check_project",
    "decode_image",
    "decode_math_expr",
    "describe",
    "diff_flows",
    "discover_plcs",
    "encode_file",
    "encode_math_expr",
    "format_ladder",
    "init_project",
    "init_project_nodered",
    "inspect_flows",
    "load_ladder",
    "load_project",
    "parse_config",
    "parse_ladder",
    "patch_cpu",
    "patch_ethernet",
    "patch_io_slots",
    "patch_option_slots",
    "patch_serial_port",
    "project_config",
    "project_image",
    "project_nodered_flows",
    "read_rtc",
    "read_status",
    "scaffold_plc_dashboard",
    "set_serial",
    "type1_image",
    "type1_preamble",
    "validate_flows",
    "write_rtc",
]
