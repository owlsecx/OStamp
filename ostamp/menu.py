

from __future__ import annotations
from .deps import sys
from .constants import WEBSITE
from .help import show_help
from .modules import module_cidr_scan, module_compare, module_export, module_full_scan, module_last_results, module_quick_scan, module_tls_scan, module_udp_scan
from .ui import C, _hline, banner, clear_screen, color, err, now_str, pause

# ═══════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════

def main_menu():
    while True:
        clear_screen()
        banner()
        print(color("  " + now_str(), C.DIM + C.GRAY))
        print()

        items = [
            ("1", "Quick Scan   ", "Top 35 ports — fast recon",           C.GREEN),
            ("2", "Full Scan    ", "Custom ports + all options",           C.CYAN),
            ("3", "TLS Scan     ", "SSL/TLS cert analysis + intel",        C.MAGENTA),
            ("4", "UDP Scan     ", "DNS · NTP · SNMP · SSDP · mDNS",     C.YELLOW),
            ("5", "CIDR Scan    ", "Full subnet sweep",                    C.BLUE),
            ("6", "Last Results ", "View last scan output in memory",      C.BLUE),
            ("7", "Export       ", "Save JSON / CSV / TXT / HTML",         C.ORANGE),
            ("8", "Compare      ", "What changed between two scans",       C.ORANGE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr + C.BOLD) + "  " +
                  color(name, C.WHITE + C.BOLD) +
                  color(" ─ " + desc, C.DIM))

        print()
        print("  " + color("[H]", C.YELLOW + C.BOLD) +
              color("  Help         ", C.WHITE + C.BOLD) +
              color(" ─ Modes, protocols, confidence guide", C.DIM))
        print("  " + color("[0]", C.RED + C.BOLD) +
              color("  Exit", C.WHITE + C.BOLD))
        print()
        _hline()

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW + C.BOLD)).strip().upper()
        except EOFError:
            print(color(f"\n\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN))
            sys.exit(0)

        try:
            _menu_choice(choice)
        except KeyboardInterrupt:
            print()
            err("Cancelled.")
            pause()
        except EOFError:
            print(color(f"\n\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN))
            sys.exit(0)

def _menu_choice(choice):
        if choice == "0":
            print(color(f"\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN))
            sys.exit(0)
        elif choice == "H":
            clear_screen(); banner(); show_help(); pause()
        elif choice == "1": module_quick_scan();   pause()
        elif choice == "2": module_full_scan();    pause()
        elif choice == "3": module_tls_scan();     pause()
        elif choice == "4": module_udp_scan();     pause()
        elif choice == "5": module_cidr_scan();    pause()
        elif choice == "6": module_last_results(); pause()
        elif choice == "7": module_export();       pause()
        elif choice == "8": module_compare();      pause()
        else:
            err("Invalid option. Use 0-8 or H.")
            pause()
