

from __future__ import annotations
from .deps import Any, datetime, os, sys
from .constants import SIGNATURE, VERSION, WEBSITE

# ═══════════════════════════════════════════════════════════════
#   COLORS & ICONS
# ═══════════════════════════════════════════════════════════════

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    ITALIC  = "\033[3m"
    RESET   = "\033[0m"
    ORANGE  = "\033[38;5;208m"
    GRAY    = "\033[38;5;245m"

    @staticmethod
    def rgb(r: int, g: int, b: int) -> str:
        return f"\033[38;2;{r};{g};{b}m"

_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()

def color(text: Any, *styles: str) -> str:
    if _NO_COLOR:
        return str(text)
    return "".join(styles) + str(text) + C.RESET

def set_no_color() -> None:
    global _NO_COLOR
    _NO_COLOR = True

def cprint(text: str, *styles: str):
    print(color(text, *styles))

# ─── UI helpers ──────────────────────────────────────────────
def ok(msg: str):
    print("  " + color("✔", C.GREEN, C.BOLD) + "  " + color(msg, C.WHITE))

def err(msg: str):
    print("  " + color("✘", C.RED, C.BOLD) + "  " + color(msg, C.RED))

def warn(msg: str):
    print("  " + color("!", C.ORANGE, C.BOLD) + "  " + color(msg, C.YELLOW))

def nfo(msg: str):
    print("  " + color("*", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))

def _hline(ch: str = "─", width: int = 68, clr: str = C.CYAN):
    print(color(ch * width, clr))

def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val: Any, width: int = 24, val_color: str = C.WHITE):
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), val_color))

def print_header(title: str):
    print()
    _hline()
    print(color("  ◈  " + title, C.BOLD + C.CYAN))
    _hline()

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")

def pause():
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))

def clean(text: str) -> str:
    """Text of a scanned host without control characters."""
    return "".join(c if c.isprintable() or c in "\r\n\t" else "." for c in text)

def _prompt(label: str, default: str = "") -> str:
    hint = f" [{color(default, C.GRAY)}]" if default else ""
    val  = input(color("  [»] ", C.YELLOW) +
                 color(f"{label}{hint}: ", C.WHITE)).strip()
    return val if val else default

def _prompt_int(label: str, default: int) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(1, int(raw))
    except ValueError:
        return default

def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    raw = input(color("  [»] ", C.YELLOW) +
                color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    if not raw: return default
    return raw in ("y", "yes", "1", "true")

# ═══════════════════════════════════════════════════════════════
#   BANNER
# ═══════════════════════════════════════════════════════════════

def banner():
    art = r"""
  ██████╗ ███████╗████████╗ █████╗ ███╗   ███╗██████╗
 ██╔═══██╗██╔════╝╚══██╔══╝██╔══██╗████╗ ████║██╔══██╗
 ██║   ██║███████╗   ██║   ███████║██╔████╔██║██████╔╝
 ██║   ██║╚════██║   ██║   ██╔══██║██║╚██╔╝██║██╔═══╝
 ╚██████╔╝███████║   ██║   ██║  ██║██║ ╚═╝ ██║██║
  ╚═════╝ ╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝"""
    print(color(art, C.CYAN))
    print()
    print(color(f"  Advanced Service & Application Fingerprinting  v{VERSION}", C.MAGENTA + C.BOLD))
    print(color("  TCP · UDP · TLS · Banner · Dynamic Scoring · Async Engine", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM + C.WHITE) + color(SIGNATURE, C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color(WEBSITE, C.CYAN))
    _hline()
    print()
