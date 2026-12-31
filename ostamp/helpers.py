

from __future__ import annotations
from .deps import List, asyncio, datetime, ipaddress, signal
from .engine import AsyncServiceDetector
from .models import ScanConfig
from .ui import C, _prompt, color, err, nfo, section, warn

# ═══════════════════════════════════════════════════════════════
#   HELPERS: port parsing / target expansion / scan runner
# ═══════════════════════════════════════════════════════════════

MAX_HOSTS = 65536


def parse_ports(port_spec: str) -> List[int]:
    """'22,80,8000-8010' → sorted port numbers; raises ValueError."""
    ports: List[int] = []
    for part in port_spec.replace(" ", "").split(","):
        if not part:
            continue
        first, _, last = part.partition("-")
        last = last or first
        if not (first.isdigit() and last.isdigit() and 1 <= int(first) <= int(last) <= 65535):
            raise ValueError(f"Invalid port or range: {part}")
        ports.extend(range(int(first), int(last) + 1))
    if not ports:
        raise ValueError("No ports given")
    return sorted(set(ports))


def expand_targets(targets: List[str]) -> List[str]:
    expanded: List[str] = []
    for t in targets:
        try:
            if "/" in t:
                net = ipaddress.ip_network(t, strict=False)
                if net.num_addresses > MAX_HOSTS:
                    raise ValueError(f"more than {MAX_HOSTS} addresses")
                ips = list(net.hosts()) or [net.network_address]
                expanded.extend(str(ip) for ip in ips)
                nfo(f"Expanded {t} → {len(ips)} hosts")
            else:
                expanded.append(t)
        except ValueError as e:
            err(f"Invalid target {t}: {e}")
    return expanded


def _ask_targets() -> List[str]:
    raw = _prompt("Target(s) — IP, hostname or CIDR (comma-separated)")
    if not raw:
        warn("No target specified.")
        return []
    items = [x.strip() for x in raw.split(",") if x.strip()]
    return expand_targets(items)

def _ask_output() -> str:
    print()
    section("Export Results")
    print("  " + color("│", C.YELLOW) +
          "  Format: " +
          color("[1]", C.CYAN) + " JSON  " +
          color("[2]", C.CYAN) + " CSV  " +
          color("[3]", C.CYAN) + " TXT  " +
          color("[4]", C.CYAN) + " HTML  " +
          color("[0]", C.DIM) + " Skip")
    choice = _prompt("Format", "0").strip()
    if choice == "0" or not choice:
        return ""
    ext_map = {"1": ".json", "2": ".csv", "3": ".txt", "4": ".html"}
    ext = ext_map.get(choice, ".json")
    ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
    default_path = f"ostamp_{ts}{ext}"
    return _prompt("Output path", default_path)

def run_async(work):
    """Run a coroutine; Ctrl+C cancels it, so that every connection is closed
    before KeyboardInterrupt goes on to the caller."""
    stopped = []

    async def guard():
        task = asyncio.ensure_future(work)


        def stop():
            if not stopped:
                stopped.append(True)
                task.cancel()

        asyncio.get_running_loop().add_signal_handler(signal.SIGINT, stop)
        try:
            return await task
        except asyncio.CancelledError:
            return None

    previous = signal.getsignal(signal.SIGINT)
    try:
        result = asyncio.run(guard())
    finally:
        signal.signal(signal.SIGINT, previous)
    if stopped:
        raise KeyboardInterrupt
    return result


def _run_scan(cfg: ScanConfig):
    async def _inner():
        detector = AsyncServiceDetector(cfg)
        results  = await detector.scan()
        return detector, results

    detector, results = run_async(_inner())
    if results:
        output = _ask_output()
        if output:
            detector._save(results, output)
