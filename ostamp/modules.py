

from __future__ import annotations
from .deps import HAS_CRYPTO
from .constants import DEFAULT_MAX_CONCURRENT, TOP_PORTS
from . import engine
from .compare import compare_scans, load_scan, print_changes, save_changes
from .engine import AsyncServiceDetector
from .helpers import _ask_output, _ask_targets, _run_scan, expand_targets, parse_ports
from .models import ScanConfig
from .ui import C, _prompt, _prompt_bool, _prompt_int, banner, clear_screen, color, err, nfo, print_header, section, warn

# ═══════════════════════════════════════════════════════════════
#   SCAN MODULES
# ═══════════════════════════════════════════════════════════════

def module_quick_scan():
    clear_screen(); banner()
    print_header("Quick Scan — Top Ports")
    print()
    targets = _ask_targets()
    if not targets: return

    concurrent = _prompt_int("Concurrent tasks", DEFAULT_MAX_CONCURRENT)
    show_filt  = _prompt_bool("Show filtered ports", False)

    cfg = ScanConfig(
        targets=targets, ports=TOP_PORTS,
        protocols=["tcp"], timeout=2.0, connect_timeout=1.5,
        max_concurrent=concurrent,
        send_probe=True, show_banner=True,
        show_filtered=show_filt, detailed=True,
    )
    print()
    _run_scan(cfg)

def module_full_scan():
    clear_screen(); banner()
    print_header("Full Scan — Custom Configuration")
    print()
    targets = _ask_targets()
    if not targets: return

    raw_ports = _prompt("Ports", "1-1024")
    try:    ports = parse_ports(raw_ports)
    except ValueError as e: err(str(e)); return

    concurrent  = _prompt_int("Concurrent tasks", DEFAULT_MAX_CONCURRENT)
    tcp_to      = _prompt_int("TCP timeout (s)", 3)
    udp_enable  = _prompt_bool("Enable UDP scan", False)
    ssl_enable  = _prompt_bool("Enable TLS/SSL detection", True)
    show_filt   = _prompt_bool("Show filtered ports", False)
    show_banner = _prompt_bool("Show banners", True)

    protocols = ["tcp"]
    if udp_enable:   protocols.append("udp")
    if ssl_enable:   protocols.append("ssl")

    cfg = ScanConfig(
        targets=targets, ports=ports,
        protocols=protocols,
        timeout=float(tcp_to), connect_timeout=float(max(1, tcp_to - 1)),
        max_concurrent=concurrent,
        send_probe=True, ssl_detect=ssl_enable,
        show_banner=show_banner, show_filtered=show_filt, detailed=True,
    )
    print()
    _run_scan(cfg)

def module_tls_scan():
    clear_screen(); banner()
    print_header("TLS / SSL Intelligence Scan")
    print()
    if not HAS_CRYPTO:
        warn("cryptography library not installed — certificate details unavailable.")
        nfo("Install with:  pip install cryptography")
        print()

    targets = _ask_targets()
    if not targets: return

    raw_ports = _prompt("Ports", "443,8443,993,995,465,636,8444")
    try:    ports = parse_ports(raw_ports)
    except ValueError as e: err(str(e)); return

    cfg = ScanConfig(
        targets=targets, ports=ports,
        protocols=["tcp", "ssl"],
        timeout=4.0, connect_timeout=3.0,
        send_probe=True, ssl_detect=True,
        show_banner=True, detailed=True,
    )
    print()
    _run_scan(cfg)

def module_udp_scan():
    clear_screen(); banner()
    print_header("UDP Service Discovery")
    print()
    targets = _ask_targets()
    if not targets: return

    raw_ports = _prompt("UDP ports", "53,123,161,1900,5353")
    try:    ports = parse_ports(raw_ports)
    except ValueError as e: err(str(e)); return

    udp_to = _prompt_int("UDP timeout (s)", 3)

    cfg = ScanConfig(
        targets=targets, ports=ports,
        protocols=["udp"], udp_timeout=float(udp_to),
        max_concurrent=50, detailed=True,
    )
    print()
    _run_scan(cfg)

def module_cidr_scan():
    clear_screen(); banner()
    print_header("CIDR / Subnet Sweep")
    print()
    raw = _prompt("CIDR notation (e.g. 192.168.1.0/24)")
    if not raw: return
    targets = expand_targets([raw.strip()])
    if not targets: return

    nfo(f"Total hosts: {len(targets)}")
    raw_ports = _prompt("Ports", "22,80,443,3306,5432,6379")
    try:    ports = parse_ports(raw_ports)
    except ValueError as e: err(str(e)); return

    concurrent = _prompt_int("Concurrent tasks", 200)
    ssl_enable = _prompt_bool("Enable TLS detection", False)
    protocols  = ["tcp"]
    if ssl_enable: protocols.append("ssl")

    cfg = ScanConfig(
        targets=targets, ports=ports,
        protocols=protocols,
        timeout=2.0, connect_timeout=1.5,
        max_concurrent=concurrent,
        send_probe=False, show_banner=False,
        show_filtered=False, detailed=False,
        ssl_detect=ssl_enable,
    )
    print()
    _run_scan(cfg)

def module_last_results():
    clear_screen(); banner()
    print_header("Last Scan Results")
    if not engine._LAST_RESULTS:
        warn("No scan results in memory yet.")
        return
    print()
    total_open = sum(len(t.open_ports) for t in engine._LAST_RESULTS)
    nfo(f"Showing results for {len(engine._LAST_RESULTS)} target(s), "
        f"{total_open} open port(s)")
    print()
    for t in engine._LAST_RESULTS:
        section(f"{t.host} ({t.ip})")
        open_ps = t.in_state("open")
        if not open_ps:
            nfo("No open ports found.")
            continue
        for pi in open_ps:
            svc  = pi.service or "Unknown"
            ver  = f" {pi.service_version}" if pi.service_version else ""
            conf = color(f"  {pi.confidence:.0f}%", C.DIM) if pi.confidence else ""
            clvl = pi.confidence_level.color_str() if pi.confidence else ""
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"{pi.port}/{pi.protocol.value.upper()}  ", C.CYAN) +
                  color(svc + ver, C.WHITE) + conf + "  " + clvl)
            if pi.tls_info and pi.tls_info.get("subject"):
                subj = pi.tls_info["subject"][:55]
                days = pi.tls_info.get("days_remaining")
                d_str = color(f"  ({days} days)", C.RED if (days or 0) < 30 else C.DIM)
                print("  " + color("│", C.YELLOW) + "    " +
                      color("TLS: " + subj, C.MAGENTA) + d_str)
            if pi.banner and engine._LAST_CFG and engine._LAST_CFG.show_banner:
                b = pi.banner.replace("\n", " ").replace("\r", "")[:60]
                print("  " + color("│", C.YELLOW) + "    " +
                      color("Banner: " + b, C.DIM))

def module_export():
    clear_screen(); banner()
    print_header("Export Last Results")
    if not engine._LAST_RESULTS:
        warn("No results to export. Run a scan first.")
        return
    print()
    total_open = sum(len(t.open_ports) for t in engine._LAST_RESULTS)
    nfo(f"{len(engine._LAST_RESULTS)} target(s), {total_open} open port(s) in memory")
    output = _ask_output()
    if not output:
        warn("Export cancelled.")
        return
    cfg = engine._LAST_CFG or ScanConfig()
    detector = AsyncServiceDetector(cfg)
    detector.stats["ports_open"] = total_open
    detector.stats["services_identified"] = sum(pi.confidence > 10 for t in engine._LAST_RESULTS for pi in t.ports.values())
    detector.stats["tls_certs"] = sum(
        1 for t in engine._LAST_RESULTS
        for pi in t.ports.values()
        if pi.tls_info and pi.tls_info.get("fingerprint")
    )
    detector._save(engine._LAST_RESULTS, output)


def module_compare():
    clear_screen(); banner()
    print_header("Compare Two Scans")
    print()
    nfo("Both files are JSON reports saved by OStamp.")
    old, new = (_prompt(f"{name} scan").strip("'\"") for name in ("Older", "Newer"))
    try:
        rows = compare_scans(load_scan(old), load_scan(new))
    except ValueError as e:
        err(str(e)); return
    print_changes(rows)
    if rows:
        output = _ask_output()
        if output:
            save_changes(rows, output)
