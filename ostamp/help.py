

from __future__ import annotations
from .deps import re
from .constants import TOOL_NAME, VERSION
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
#   HELP
# ═══════════════════════════════════════════════════════════════

def show_help():
    W = 66

    def box_line(content: str = "", title: bool = False, fill: bool = False):
        if fill:
            print(color("║", C.CYAN) + " " * W + color("║", C.CYAN))
            return
        clr = C.BOLD + C.WHITE if title else C.WHITE
        raw = re.sub(r'\033\[[0-9;]*m', '', content)
        pad = W - len("  " + raw) - 1
        print(color("║", C.CYAN) + "  " + content + " " * max(pad, 0) + color("║", C.CYAN))

    print()
    print(color("╔" + "═" * W + "╗", C.CYAN))
    box_line(color(f"  ◈  {TOOL_NAME} v{VERSION} — Help & Usage Reference", C.BOLD + C.CYAN), title=True)
    print(color("╠" + "═" * W + "╣", C.CYAN))
    box_line()

    sections = [
        ("DESCRIPTION", [
            color("Advanced async service fingerprinting suite for Debian-based OS.", C.WHITE),
            color("Detects 30+ services via banner grab, TLS intel, probe packets,", C.WHITE),
            color("dynamic confidence scoring and CIDR range expansion.", C.WHITE),
        ]),
        ("SCAN MODES", [
            color("[1]", C.GREEN)   + color(" Quick Scan    ", C.BOLD + C.WHITE) + color("— Top 35 ports, fast recon", C.DIM),
            color("[2]", C.CYAN)    + color(" Full Scan     ", C.BOLD + C.WHITE) + color("— Custom ports + all options", C.DIM),
            color("[3]", C.MAGENTA) + color(" TLS Scan      ", C.BOLD + C.WHITE) + color("— SSL/TLS intel + cert analysis", C.DIM),
            color("[4]", C.YELLOW)  + color(" UDP Scan      ", C.BOLD + C.WHITE) + color("— DNS, NTP, SNMP, SSDP", C.DIM),
            color("[5]", C.BLUE)    + color(" CIDR Scan     ", C.BOLD + C.WHITE) + color("— Full subnet sweep", C.DIM),
            color("[6]", C.BLUE)    + color(" Last Results  ", C.BOLD + C.WHITE) + color("— View previous scan output", C.DIM),
            color("[7]", C.ORANGE)  + color(" Export        ", C.BOLD + C.WHITE) + color("— Save JSON / CSV / TXT / HTML", C.DIM),
            color("[8]", C.ORANGE)  + color(" Compare       ", C.BOLD + C.WHITE) + color("— What changed between two scans", C.DIM),
        ]),
        ("DETECTED SERVICES (30+)", [
            color("Web  : ", C.CYAN)    + "Apache, Nginx, IIS, LiteSpeed, Caddy",
            color("SSH  : ", C.CYAN)    + "OpenSSH, Dropbear, Cowrie (honeypot)",
            color("DB   : ", C.CYAN)    + "MySQL, MariaDB, PostgreSQL, Redis, MongoDB, MSSQL",
            color("Mail : ", C.CYAN)    + "Postfix, Exim, Sendmail, Dovecot",
            color("Net  : ", C.CYAN)    + "DNS, NTP, SNMP, LDAP, SMB, mDNS",
            color("Remote:", C.CYAN)    + "RDP, VNC, Telnet",
            color("Other: ", C.CYAN)    + "Docker, Kubernetes, Elasticsearch, Memcached",
        ]),
        ("CONFIDENCE LEVELS", [
            color("■ CRITICAL", C.RED)    + color("  ≥ 90%  ", C.DIM) + "cert-level identification",
            color("■ HIGH    ", C.ORANGE) + color("  ≥ 70%  ", C.DIM) + "strong multi-evidence match",
            color("■ MEDIUM  ", C.YELLOW) + color("  ≥ 50%  ", C.DIM) + "partial banner / probe match",
            color("■ LOW     ", C.DIM)    + color("  ≥ 30%  ", C.DIM) + "weak port-based heuristic",
            color("? GUESS   ", C.GRAY)   + color("  ≥ 10%  ", C.DIM) + "speculative detection",
        ]),
        ("OUTPUT FORMATS", [
            color(".json", C.CYAN) + "  Full structured data with TLS + CPE + matches",
            color(".csv ", C.CYAN) + "  Flat spreadsheet (host, port, service, conf…)",
            color(".txt ", C.CYAN) + "  Human-readable report",
            color(".html", C.CYAN) + "  One self-contained page with filter",
        ]),
        ("EXPORT PATH SELECTION", [
            color("Interactive: ", C.YELLOW) + "prompted at end of every scan",
            color("Auto-named:  ", C.YELLOW) + "ostamp_YYYYMMDD_HHMMSS.<ext>",
            color("Skip export: ", C.YELLOW) + "press Enter when prompted (blank)",
        ]),
        ("REQUIREMENTS", [
            color("pip install cryptography", C.GRAY) + "   — TLS certificate intel",
            color("Python 3.8+", C.GRAY)              + "            — asyncio required",
        ]),
    ]

    for title_text, lines in sections:
        header = "  ┌─ " + color(title_text, C.YELLOW + C.BOLD)
        raw_h  = "  ┌─ " + title_text
        pad_h  = W - len(raw_h) - 1
        print(color("║", C.CYAN) + header + " " * max(pad_h, 0) + color("║", C.CYAN))
        for line in lines:
            box_line("  │  " + line)
        box_line()

    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()
