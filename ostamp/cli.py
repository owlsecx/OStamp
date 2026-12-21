

from __future__ import annotations
from .deps import Path, argparse, asyncio, json, sys
from .constants import DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_CONCURRENT, DEFAULT_TCP_TIMEOUT, DEFAULT_UDP_TIMEOUT, SIGNATURE, VERSION, WEBSITE
from .engine import AsyncServiceDetector
from .fingerprints import FingerprintDatabase
from .helpers import expand_targets, parse_ports
from .models import Protocol, ScanConfig
from . import ui
from .ui import C, banner, color, err, ok

# ═══════════════════════════════════════════════════════════════
#   CLI ENTRY POINT  (python OStamp.py --cli ...)
# ═══════════════════════════════════════════════════════════════


def run_self_test() -> int:
    """Offline fingerprint DB self-test. No network sockets."""
    import tempfile, shutil as _sh
    sandbox = Path(tempfile.mkdtemp(prefix="ostamp_selftest_", dir="/tmp"))
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        mark = color("[ OK ]", C.GREEN) if cond else color("[FAIL]", C.RED)
        print(f"  {mark} {name}")
        if cond: passed += 1
        else:    failed += 1
    print(color("  OStamp Self-Test  (offline / sandboxed)", C.CYAN + C.BOLD))
    try:
        ports = parse_ports("22,80,443,8000-8002")
        check("parse_ports expands lists/ranges", ports == [22, 80, 443, 8000, 8001, 8002])
        targets = expand_targets(["127.0.0.1", "10.0.0.0/30"])
        check("expand_targets keeps IP + expands tiny CIDR", "127.0.0.1" in targets and len(targets) >= 2)

        db = FingerprintDatabase()
        check("FingerprintDatabase loaded signatures", len(db.fingerprints) >= 10)

        ssh_banner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"
        m = None
        for fp in db.fingerprints:
            if fp.port == 22 and fp.name == "OpenSSH":
                m = fp.matches(banner=ssh_banner, response=ssh_banner.encode(), port=22, protocol=Protocol.TCP)
                break
        check("OpenSSH banner matched", m is not None and m.confidence >= 50)
        if m:
            check("OpenSSH version extracted", (m.version or "").startswith("8.9"))

        nginx_banner = "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"
        nm = None
        for fp in db.fingerprints:
            if fp.name == "Nginx" and fp.port == 80:
                nm = fp.matches(banner=nginx_banner, response=b"nginx", port=80, protocol=Protocol.TCP)
                break
        check("Nginx banner matched", nm is not None and nm.confidence >= 50)

        # Persist a tiny offline report under /tmp
        report = {"self_test": True, "signatures": len(db.fingerprints), "ssh_conf": getattr(m, "confidence", None)}
        out = sandbox / "report.json"
        out.write_text(json.dumps(report), encoding="utf-8")
        check("sandbox report written", out.is_file())
    except Exception as e:
        err(f"Self-test crashed: {e}")
        failed += 1
    finally:
        try: _sh.rmtree(sandbox, ignore_errors=True)
        except Exception: pass
    if failed == 0:
        ok(f"ALL {passed} CHECKS PASSED — fingerprint engine healthy.")
        return 0
    err(f"{failed} FAILED, {passed} passed.")
    return 1


def _cli_main():
    parser = argparse.ArgumentParser(
        prog="OStamp",
        description=f"OStamp v{VERSION} — Advanced Service Fingerprinting Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  {sys.argv[0]} --cli 192.168.1.1 -p 1-1000
  {sys.argv[0]} --cli 192.168.1.1 -p 80,443 --ssl --banner
  {sys.argv[0]} --cli 10.0.0.0/24 -p 22,80,443 -o report.json
  {sys.argv[0]} --cli host.example.com -p 1-65535 --udp -t 1

Author : {SIGNATURE}  |  {WEBSITE}
        """
    )
    parser.add_argument("target",  nargs="+",
                        help="Target IP(s), hostname(s) or CIDR notation")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Port range (e.g. 1-1000 or 80,443,8080)")
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TCP_TIMEOUT,
                        help=f"TCP read timeout (default: {DEFAULT_TCP_TIMEOUT}s)")
    parser.add_argument("--connect-timeout", type=float, default=DEFAULT_CONNECT_TIMEOUT,
                        help=f"TCP connect timeout (default: {DEFAULT_CONNECT_TIMEOUT}s)")
    parser.add_argument("--udp-timeout", type=float, default=DEFAULT_UDP_TIMEOUT,
                        help=f"UDP timeout (default: {DEFAULT_UDP_TIMEOUT}s)")
    parser.add_argument("--threads", type=int, default=DEFAULT_MAX_CONCURRENT,
                        help=f"Concurrent tasks (default: {DEFAULT_MAX_CONCURRENT})")
    parser.add_argument("-u", "--udp", action="store_true", help="Enable UDP scan")
    parser.add_argument("--ssl", action="store_true",  help="Enable TLS/SSL detection")
    parser.add_argument("--banner", action="store_true", help="Show banners in output")
    parser.add_argument("--filtered", action="store_true", help="Show filtered ports")
    parser.add_argument("--no-probe", action="store_true", help="Disable probe packets")
    parser.add_argument("-o", "--output", default="",
                        help="Output file (.json, .csv, .txt, .html)")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    args = parser.parse_args(sys.argv[2:])

    if args.no_color:
        ui._NO_COLOR = True

    targets  = expand_targets(args.target)
    ports    = parse_ports(args.ports)
    protocols = ["tcp"]
    if args.udp: protocols.append("udp")
    if args.ssl: protocols.append("ssl")

    banner()
    cfg = ScanConfig(
        targets=targets, ports=ports, protocols=protocols,
        timeout=args.timeout, connect_timeout=args.connect_timeout,
        udp_timeout=args.udp_timeout,
        max_concurrent=min(args.threads, 500),
        send_probe=not args.no_probe,
        ssl_detect=args.ssl,
        show_banner=args.banner,
        show_filtered=args.filtered,
        detailed=True,
        output=args.output,
    )

    async def _run():
        detector = AsyncServiceDetector(cfg)
        results  = await detector.scan()
        if cfg.output and results:
            detector._save(results, cfg.output)

    asyncio.run(_run())
