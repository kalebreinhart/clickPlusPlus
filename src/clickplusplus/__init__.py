"""Author CLICK C2 ladder, name addresses, and build the type-1 file the CPU stores."""

from .catalog import describe
from .config import parse_config, patch_ethernet
from .ethernet import KopEthernetTransport, ModbusTcpClient, discover_plcs
from .image import decode_image, type1_image, type1_preamble
from .ladder import format_ladder, load_ladder, parse_ladder
from .mnemonic import encode_file
from .project import init_project, load_project, project_image

__version__ = "0.8.0"

__all__ = [
    "KopEthernetTransport",
    "ModbusTcpClient",
    "__version__",
    "decode_image",
    "describe",
    "discover_plcs",
    "encode_file",
    "format_ladder",
    "init_project",
    "load_ladder",
    "load_project",
    "parse_config",
    "parse_ladder",
    "patch_ethernet",
    "project_image",
    "type1_image",
    "type1_preamble",
]
