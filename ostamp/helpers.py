

from __future__ import annotations
from .deps import List, asyncio, datetime, ipaddress, sys
from .engine import AsyncServiceDetector
from .models import ScanConfig
from .ui import C, _prompt, color, err, nfo, section, warn

# ═══════════════════════════════════════════════════════════════
#   HELPERS: port parsing / target expansion / scan runner
# ═══════════════════════════════════════════════════════════════

def parse_ports(port_spec: str) -> List[int]:
    ports: List[int] = []
    try:
        for part in port_spec.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, b = part.split("-", 1)
                a, b = int(a.strip()), int(b.strip())
                if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
                    raise ValueError(f"Invalid range: {part}")
                ports.extend(range(a, b + 1))
            else:
                p = int(part)
                if not (1 <= p <= 65535):
                    raise ValueError(f"Invalid port: {p}")
                ports.append(p)
    except ValueError as e:
        err(f"Port parse error: {e}")
        sys.exit(1)
    return sorted(set(ports))

def expand_targets(targets: List[str]) -> List[str]:
    expanded: List[str] = []
    for t in targets:
        try:
            if "/" in t:
                net = ipaddress.ip_network(t, strict=False)
                ips = list(net.hosts())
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

def _run_scan(cfg: ScanConfig):
    async def _inner():
        detector = AsyncServiceDetector(cfg)
        results  = await detector.scan()
        if results:
            output = _ask_output()
            if output:
                cfg.output = output
                detector._save(results, output)
        return results
    asyncio.run(_inner())
