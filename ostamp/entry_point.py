from __future__ import annotations

from .deps import atexit, signal, sys, threading
from .cli import _cli_main
from .constants import WEBSITE
from .menu import main_menu
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
#   ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def main_guard():
    single_interrupt()
    argv = sys.argv[1:]
    if argv[:1] == ["--cli"]:
        argv = argv[1:]
    try:
        if len(sys.argv) > 1:
            sys.exit(_cli_main(argv))
        main_menu()
    except KeyboardInterrupt:
        print(color(f"\n\n  [✔] Terminated — {WEBSITE}  🦉\n", C.YELLOW))
        sys.exit(130)
