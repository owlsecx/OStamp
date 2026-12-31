

from __future__ import annotations
from .deps import Path, argparse, json
from .constants import DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_CONCURRENT, DEFAULT_TCP_TIMEOUT, DEFAULT_UDP_TIMEOUT, SIGNATURE, VERSION, WEBSITE
from .engine import AsyncServiceDetector
from .fingerprints import FingerprintDatabase
from .helpers import expand_targets, parse_ports, run_async
from .models import Protocol, ScanConfig
from .compare import compare_scans, load_scan, print_changes, save_changes
from .ui import C, banner, color, err, ok, set_no_color

# ═══════════════════════════════════════════════════════════════
#   CLI ENTRY POINT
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


def _cli_main(argv) -> int:
    parser = argparse.ArgumentParser(
        prog="OStamp",
        description=f"OStamp v{VERSION} — Advanced Service Fingerprinting Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  OStamp 192.168.1.1 -p 1-1000
  OStamp 192.168.1.1 -p 80,443 --ssl --banner
  OStamp 10.0.0.0/24 -p 22,80,443 -o monday.json
  OStamp 10.0.0.0/24 -p 22,80,443 --baseline monday.json
  OStamp --compare monday.json friday.json -o changes.html
  OStamp host.example.com -p 1-65535 --udp -t 1

Without arguments the menu opens; "--cli" in front of the target is optional.
Exit status: 0 = done, 1 = error, 2 = wrong use, 3 = a comparison found changes.
Author : {SIGNATURE}  |  {WEBSITE}
        """
    )
    parser.add_argument("target",  nargs="*",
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
    parser.add_argument("--baseline", metavar="OLD.json", help="Scan, then show what changed since a saved scan")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"),
                        help="Compare two saved scans without scanning")
    parser.add_argument("--self-test", "-T", action="store_true", help="Check the fingerprint engine offline")
    parser.add_argument("--version", action="version", version=f"OStamp {VERSION}")
    parser.add_argument("-u", "--udp", action="store_true", help="Enable UDP scan")
    parser.add_argument("--ssl", action="store_true",  help="Enable TLS/SSL detection")
    parser.add_argument("--banner", action="store_true", help="Show banners in output")
    parser.add_argument("--filtered", action="store_true", help="Show filtered ports")
    parser.add_argument("--no-probe", action="store_true", help="Disable probe packets")
    parser.add_argument("-o", "--output", default="",
                        help="Output file (.json, .csv, .txt, .html)")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show certificates and banners in the summary")

    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color()
    if args.self_test:
        banner()
        return run_self_test()
    if args.output and Path(args.output).suffix.lower() not in (".json", ".csv", ".txt", ".html"):
        parser.error("--output needs a name ending in .json, .csv, .txt or .html")
    if min(args.timeout, args.connect_timeout, args.udp_timeout) <= 0 or args.threads < 1:
        parser.error("timeouts and --threads must be above zero")

    def finish(old, new) -> int:
        rows = compare_scans(old, new)
        print_changes(rows)
        if args.output and not save_changes(rows, args.output):
            return 1
        return 3 if rows else 0

    try:
        if args.compare:
            return finish(load_scan(args.compare[0]), load_scan(args.compare[1]))
        if not args.target:
            parser.error("give a target, or --compare")
        baseline = load_scan(args.baseline) if args.baseline else None
        ports    = parse_ports(args.ports)
    except ValueError as e:
        err(str(e))
        return 1

    targets = expand_targets(args.target)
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
        verbose=args.verbose,
        output=args.output,
    )

    async def _run():
        detector = AsyncServiceDetector(cfg)
        return detector, await detector.scan()

    detector, results = run_async(_run())
    if not results:
        return 1
    if baseline:
        return finish(baseline, detector.to_dict(results))
    if cfg.output and not detector._save(results, cfg.output):
        return 1
    return 0
