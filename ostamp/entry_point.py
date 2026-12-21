from __future__ import annotations

from .deps import signal, sys
from .cli import _cli_main, run_self_test
from .constants import WEBSITE
from .menu import main_menu
from .ui import C, banner, color, err
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
#   ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def _sigint_handler(sig, frame):
    print(color(f"\n\n  [!] Interrupted — {WEBSITE}  🦉\n", C.YELLOW))
    sys.exit(0)

def main_guard():
    signal.signal(signal.SIGINT, _sigint_handler)

    try:
        if len(sys.argv) > 1 and sys.argv[1] in ("--self-test", "-T"):
            banner(); sys.exit(run_self_test())
        if len(sys.argv) > 1 and sys.argv[1] == "--cli":
            _cli_main()
        else:
            main_menu()
    except KeyboardInterrupt:
        print(color(f"\n\n  [✔] Terminated — {WEBSITE}  🦉\n", C.YELLOW))
    except SystemExit:
        pass
    except Exception as e:
        err(f"Fatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
