from __future__ import annotations

from .deps import Any, Dict, List, Optional, asyncio, datetime, ipaddress, itertools, json, re, socket, ssl, time
from .constants import SIGNATURE, TOOL_NAME, VERSION, WEBSITE
from .fingerprints import FingerprintDatabase
from .models import MatchResult, PortInfo, Protocol, ScanConfig, ScanTarget
from .probes import _HTTP, _TCP_PROBES, _UDP_PROBES
from .report import save_text, scan_to_csv, scan_to_html, scan_to_txt
from .tls import TLSIntelligence
from .udp import RealUDPHandler
from .waiting import within
from .ui import C, _hline, clean, color, err, now_str, ok, print_header, row, section, warn

# ═══════════════════════════════════════════════════════════════
#   ASYNC SCAN ENGINE
# ═══════════════════════════════════════════════════════════════

_LAST_RESULTS: List[ScanTarget] = []
_LAST_CFG:     Optional[ScanConfig] = None

# operating systems that banners name
_OS_NAMES = (("Ubuntu", "Ubuntu"), ("Raspbian", "Raspbian"), ("Debian", "Debian"), (r"Red ?Hat|RHEL", "Red Hat"),
             ("CentOS", "CentOS"), ("Fedora", "Fedora"), ("Alpine", "Alpine"), ("FreeBSD", "FreeBSD"),
             (r"Win32|Win64|Windows|Microsoft-", "Windows"))


def os_from_banner(text: str) -> Optional[str]:
    """Operating system that a service names itself, or None."""
    for pattern, name in _OS_NAMES:
        if re.search(rf"\b(?:{pattern})", text, re.IGNORECASE):
            return name
    return None


class AsyncServiceDetector:
    def __init__(self, cfg: ScanConfig):
        self.cfg       = cfg
        self.db        = FingerprintDatabase()
        self.udp       = RealUDPHandler(timeout=cfg.udp_timeout)
        self.stats     = {
            "ports_scanned":       0,
            "ports_open":          0,
            "services_identified": 0,
            "tls_certs":           0,
        }
        self.results: List[ScanTarget] = []

    # ── Resolution ────────────────────────────────────────────
    async def _resolve(self, host: str) -> str:
        loop = asyncio.get_running_loop()
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            info = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            info.sort(key=lambda x: x[0] != socket.AF_INET)         # IPv4 first
            return info[0][4][0]

    async def _rdns(self, ip: str) -> str:
        loop = asyncio.get_running_loop()
        try:
            name, _ = await within(5, loop.getnameinfo((ip, 0), socket.NI_NAMEREQD))
            return clean(name)
        except (OSError, asyncio.TimeoutError):
            return ip

    # ── Connections ───────────────────────────────────────────

    async def _connect(self, target: ScanTarget, port: int, tls: bool = False):
        """(reader, writer, state); the state is open, closed or filtered."""
        extra: Dict[str, Any] = {}
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            try:                                    # look at old servers too
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ssl.SSLError, ValueError):
                pass
            extra = {"ssl": ctx, "server_hostname": target.host}
        try:
            r, w = await within(self.cfg.connect_timeout, asyncio.open_connection(target.ip, port, **extra))
            return r, w, "open"
        except ConnectionRefusedError:
            return None, None, "closed"
        except (OSError, ValueError, asyncio.TimeoutError):
            return None, None, "filtered"

    async def _read(self, reader) -> bytes:
        try:
            return await within(self.cfg.timeout, reader.read(4096))
        except (OSError, asyncio.TimeoutError):
            return b""

    async def _close(self, writer) -> None:
        writer.close()
        try:
            await within(1, writer.wait_closed())
        except (OSError, asyncio.TimeoutError):
            pass

    async def _talk(self, target: ScanTarget, port: int, reader, writer) -> bytes:
        """What the service says: to the probe of its port, else by itself or
        to an HTTP request."""
        name = target.host.encode("idna") if not target.host.replace(".", "").isdigit() and ":" not in target.host \
            else target.ip.encode()
        http = _HTTP.replace(b"localhost", name)
        probe = _TCP_PROBES.get(port, b"").replace(_HTTP, http)
        data = b""
        try:
            if self.cfg.send_probe and probe:
                writer.write(probe)
                await writer.drain()
            data = await self._read(reader)
            if not data and self.cfg.send_probe and not probe:
                writer.write(http)
                await writer.drain()
                data = await self._read(reader)
        except (OSError, UnicodeError):
            pass
        await self._close(writer)
        return data

    # ── Fingerprint matching ──────────────────────────────────

    def _match(self, pi: PortInfo) -> None:
        for fp in self.db.for_port(pi.port, pi.protocol):
            found = fp.matches(
                banner=pi.banner,
                response=pi.raw or None,
                tls_info=pi.tls_info or None,
                response_time=pi.response_time / 1000,
                port=pi.port,
                protocol=pi.protocol)
            if found:
                pi.matches.append(found)
        if not pi.matches:
            general = self._general_match(pi)
            if general:
                pi.matches.append(general)
        pi.update_from_matches()
        pi.os_hint = os_from_banner(pi.banner or "") or pi.os_hint

    def _general_match(self, pi: PortInfo) -> Optional[MatchResult]:
        """No signature fits: the protocol the service speaks, else the usual
        service of the port number as a guess."""
        text = pi.banner or ""
        if re.match(r"HTTP/\d", text):
            server = re.search(r"(?im)^Server:[ \t]*(\S[^\r\n]*)", text)
            return MatchResult("HTTP server", 60.0, server.group(1).strip()[:60] if server else None, match_type="protocol")
        m = re.match(r"SSH-[\d.]+-(\S+)", text)
        if m:
            return MatchResult("SSH server", 60.0, m.group(1)[:60], match_type="protocol")
        try:
            name = socket.getservbyport(pi.port, "udp" if pi.protocol == Protocol.UDP else "tcp")
        except OSError:
            return None
        return MatchResult(f"{name}?", 10.0, match_type="port number")

    # ── Trigger probes ────────────────────────────────────────

    async def _triggers(self, target: ScanTarget, pi: PortInfo) -> None:
        """Other requests for a service that is not identified yet."""
        for trigger in (b"GET / HTTP/1.0\r\n\r\n", b"\r\n", b"HELP\r\n", b"INFO\r\n"):
            r, w, _ = await self._connect(target, pi.port)
            if not w:
                return
            try:
                w.write(trigger)
                await w.drain()
            except OSError:
                continue
            data = await self._read(r)
            await self._close(w)
            if not data:
                continue
            other = PortInfo(port=pi.port, protocol=pi.protocol, raw=data, response_time=pi.response_time,
                             banner=clean(data.decode("utf-8", errors="replace")).strip())
            self._match(other)
            if other.confidence > pi.confidence:
                pi.banner, pi.raw, pi.matches = other.banner, data, other.matches
                pi.update_from_matches()
                pi.os_hint = other.os_hint
            if pi.confidence >= 60:
                return

    # ── Port scanners ─────────────────────────────────────────

    def _finish(self, target: ScanTarget, pi: PortInfo) -> None:
        if pi.state == "open":
            self.stats["ports_open"] += 1
            self.stats["services_identified"] += pi.confidence > 10
        elif pi.state != "filtered" or not self.cfg.show_filtered:
            return
        target.add_port(pi)
        self._print_port(target, pi)

    def _set_answer(self, pi: PortInfo, data: bytes, start: float) -> None:
        pi.raw           = data
        pi.banner        = clean(data.decode("utf-8", errors="replace")).strip()
        pi.response_time = (time.time() - start) * 1000

    async def _scan_tcp(self, target: ScanTarget, port: int) -> None:
        start   = time.time()
        r, w, state = await self._connect(target, port)
        pi      = PortInfo(port=port, protocol=Protocol.TCP, state=state)
        if state != "open":
            self._finish(target, pi)
            return
        pi.response_time = (time.time() - start) * 1000
        if self.cfg.ssl_detect:
            await self._close(w)
            start    = time.time()
            r, w, _  = await self._connect(target, port, tls=True)
            if w:
                pi.protocol = Protocol.SSL
                sobj = w.get_extra_info("ssl_object")
                cert = sobj.getpeercert(binary_form=True)
                if cert:
                    pi.tls_info = TLSIntelligence.analyze_certificate(cert)
                    self.stats["tls_certs"] += 1
                pi.tls_info["tls_version"] = sobj.version()
            else:
                r, w, _ = await self._connect(target, port)
        data = await self._talk(target, port, r, w) if w else b""
        if data:
            self._set_answer(pi, data, start)
        self._match(pi)
        if pi.confidence < 60 and self.cfg.send_probe and pi.protocol == Protocol.TCP:
            await self._triggers(target, pi)
        self._finish(target, pi)

    async def _scan_udp(self, target: ScanTarget, port: int) -> None:
        start = time.time()
        resp, state, _ = await self.udp.probe(target.ip, port, _UDP_PROBES.get(port, b"\x00"))
        pi = PortInfo(port=port, protocol=Protocol.UDP, state=state)
        if state == "open":
            self._set_answer(pi, resp or b"", start)
            self._match(pi)
        self._finish(target, pi)

    async def _worker(self, jobs) -> None:
        """Takes the next port until none is left."""
        for target, port in jobs:
            self.stats["ports_scanned"] += 1
            if "tcp" in self.cfg.protocols:
                await self._scan_tcp(target, port)
            if "udp" in self.cfg.protocols:
                await self._scan_udp(target, port)

    # ── Main scan ─────────────────────────────────────────────
    async def scan(self) -> List[ScanTarget]:
        global _LAST_RESULTS, _LAST_CFG
        targets: List[ScanTarget] = []
        for host in dict.fromkeys(self.cfg.targets):
            try:
                targets.append(ScanTarget(host=host, ip=await self._resolve(host)))
            except (OSError, UnicodeError) as e:
                err(f"Cannot resolve {host}: {e}")
        if not targets:
            return []

        self._print_scan_header(targets)

        jobs  = itertools.product(targets, self.cfg.ports)
        count = min(self.cfg.max_concurrent, len(targets) * len(self.cfg.ports))
        await asyncio.gather(*(self._worker(jobs) for _ in range(count)))
        found = [t for t in targets if t.open_ports]
        for t, name in zip(found, await asyncio.gather(*(self._rdns(t.ip) for t in found))):
            t.hostname = name
        for t in targets:
            t.end_time = time.time()

        self._print_summary(targets)
        self.results = targets
        _LAST_RESULTS = targets
        _LAST_CFG     = self.cfg

        return targets

    # ── Printing ─────────────────────────────────────────────
    def _print_scan_header(self, targets: List[ScanTarget]):
        print_header("Scan Configuration")
        section("Targets & Settings")
        row("Targets",      len(targets),                                      val_color=C.CYAN)
        row("Ports",        len(self.cfg.ports),                               val_color=C.WHITE)
        row("Protocols",    " · ".join(p.upper() for p in self.cfg.protocols), val_color=C.YELLOW)
        row("Concurrent",   self.cfg.max_concurrent)
        row("TCP timeout",  f"{self.cfg.timeout}s  /  connect {self.cfg.connect_timeout}s")
        row("UDP timeout",  f"{self.cfg.udp_timeout}s")
        row("Send probes",  self.cfg.send_probe)
        row("TLS intel",    self.cfg.ssl_detect)
        row("Signatures",   len(self.db.all()))
        print()
        warn("For authorized targets only. Unauthorized scanning is illegal.")
        _hline()
        print()

    def _conf_badge(self, conf: float) -> str:
        if conf >= 90: return color("■", C.RED)
        if conf >= 70: return color("■", C.ORANGE)
        if conf >= 50: return color("■", C.YELLOW)
        if conf >= 30: return color("■", C.DIM + C.WHITE)
        return color("?", C.GRAY)

    def _print_port(self, target: ScanTarget, pi: PortInfo):
        if pi.state == "filtered":
            print("  " + color("⊘", C.DIM) + "  " +
                  color(f"{target.ip}:{pi.port}/{pi.protocol.value.upper()}", C.DIM) +
                  color("  filtered", C.DIM))
            return

        badge    = self._conf_badge(pi.confidence)
        svc      = pi.service or "Unknown"
        if pi.service_version:
            svc += f" {pi.service_version}"
        conf_str = f"({pi.confidence:.0f}%)" if pi.confidence else ""
        rt_str   = color(f"{pi.response_time:7.1f}ms", C.DIM)

        banner_preview = ""
        if pi.banner and self.cfg.show_banner:
            b = re.sub(r"\s+", " ", pi.banner)[:48]
            if len(pi.banner) > 48:
                b += "…"
            banner_preview = color(f"  [{b}]", C.DIM)

        tls_hint = ""
        if pi.tls_info:
            subj = pi.tls_info.get("subject", "")[:30]
            days = pi.tls_info.get("days_remaining")
            d_str = f"  {days}d" if days is not None else ""
            if subj:
                tls_hint = color(f"  🔒{subj}{d_str}", C.MAGENTA)

        os_hint = color(f"  [{pi.os_hint}]", C.YELLOW) if pi.os_hint else ""

        print("  " + badge + "  " +
              color(f"{target.ip}:{pi.port}", C.WHITE + C.BOLD) +
              color(f"/{pi.protocol.value.upper()}", C.DIM) +
              "  " + color(svc.ljust(30), C.CYAN) +
              color(conf_str.ljust(8), C.DIM) + "  " + rt_str +
              os_hint + tls_hint + banner_preview)

    def _print_summary(self, targets: List[ScanTarget]):
        total_open     = sum(len(t.open_ports)     for t in targets)
        total_filtered = sum(len(t.filtered_ports) for t in targets)
        dur            = max((t.duration for t in targets), default=0)

        print_header("Scan Summary")
        section("Statistics")
        row("Targets",          len(targets),                      val_color=C.CYAN)
        row("Ports scanned",    self.stats["ports_scanned"],       val_color=C.WHITE)
        row("Open ports",       total_open,                        val_color=C.GREEN)
        row("Filtered",         total_filtered,                    val_color=C.DIM)
        row("Services ID",      self.stats["services_identified"], val_color=C.YELLOW)
        row("TLS certs",        self.stats["tls_certs"],           val_color=C.MAGENTA)
        row("Duration",         f"{dur:.2f}s",                     val_color=C.CYAN)

        if self.cfg.detailed:
            for t in targets:
                open_ports = t.in_state("open")
                if not open_ports:
                    continue
                section(f"{t.host} ({t.ip})")
                for pi in open_ports:
                    svc  = pi.service or "Unknown"
                    ver  = f" {pi.service_version}" if pi.service_version else ""
                    conf = color(f"  {pi.confidence:.0f}%", C.DIM) if pi.confidence else ""
                    clvl = pi.confidence_level.color_str() if pi.confidence else ""
                    print("  " + color("│", C.YELLOW) + "  " +
                          color(f"{pi.port}/{pi.protocol.value.upper()}  ", C.CYAN) +
                          color(svc + ver, C.WHITE) + conf + "  " + clvl)
                    if self.cfg.verbose:
                        self._print_details(pi)
        print()
        ok(f"Scan complete at {now_str()} — {WEBSITE}  🦉")

    def _print_details(self, pi: PortInfo) -> None:
        """Certificate and evidence of one port (--verbose)."""
        tls = pi.tls_info
        lines = [("TLS", tls.get("tls_version")), ("Subject", tls.get("subject")), ("Issuer", tls.get("issuer")),
                 ("Names", ", ".join(tls.get("san") or [])), ("Valid until", tls.get("not_after")),
                 ("SHA-256", tls.get("fingerprint")), ("Banner", re.sub(r"\s+", " ", pi.banner or "")[:200])]
        for label, value in lines:
            if value:
                print("  " + color("│", C.YELLOW) + f"      {label}: " + color(clean(str(value)), C.DIM))

    # ── Export ────────────────────────────────────────────────
    def _save(self, targets: List[ScanTarget], output: str = "") -> bool:
        path = output or self.cfg.output
        doc  = self.to_dict(targets)
        writer = {".csv": scan_to_csv, ".html": scan_to_html,
                  ".json": lambda d: json.dumps(d, indent=2, ensure_ascii=False) + "\n"}
        kind = path.lower()[path.rfind("."):]
        return save_text(path, writer.get(kind, scan_to_txt)(doc))

    def to_dict(self, targets: List[ScanTarget]) -> Dict[str, Any]:
        """The scan as it is written to a JSON file; every report is made of it."""
        return {
            "tool": TOOL_NAME, "version": VERSION,
            "author": SIGNATURE, "website": WEBSITE,
            "scan_info": {
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "targets_count": len(targets),
                "protocols": self.cfg.protocols,
                "tcp_timeout": self.cfg.timeout,
                "udp_timeout": self.cfg.udp_timeout,
                "ports": self.cfg.ports,
            },
            "stats": self.stats,
            "targets": [{
                "host": t.host, "ip": t.ip, "hostname": t.hostname,
                "duration_s": round(t.duration, 3),
                "open_ports_count": len(t.open_ports),
                "ports": [{
                    "port": pi.port,
                    "protocol": pi.protocol.value,
                    "state": pi.state,
                    "service": pi.service,
                    "service_version": pi.service_version,
                    "banner": (pi.banner or "")[:500],
                    "tls_info": pi.tls_info,
                    "response_time_ms": round(pi.response_time, 2),
                    "confidence": round(pi.confidence, 2),
                    "confidence_level": pi.confidence_level.name,
                    "os_hint": pi.os_hint,
                    "cpe": pi.cpe,
                    "tags": sorted(pi.tags),
                    "top_matches": [
                        {"service": m.service, "confidence": round(m.confidence, 2),
                         "version": m.version, "match_type": m.match_type}
                        for m in sorted(pi.matches, key=lambda x: -x.confidence)[:5]
                    ],
                } for pi in t.in_state("open")],
            } for t in targets],
        }
