

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, asyncio, csv, datetime, ipaddress, json, socket, ssl, time
from .constants import SIGNATURE, TOOL_NAME, VERSION, WEBSITE
from .fingerprints import FingerprintDatabase
from .models import PortInfo, Protocol, ScanConfig, ScanTarget
from .probes import _TCP_PROBES, _UDP_PROBES
from .tls import TLSIntelligence
from .udp import RealUDPHandler
from .ui import C, _hline, color, err, now_str, ok, print_header, row, section, warn

# ═══════════════════════════════════════════════════════════════
#   ASYNC SCAN ENGINE
# ═══════════════════════════════════════════════════════════════

_LAST_RESULTS: List[ScanTarget] = []
_LAST_CFG:     Optional[ScanConfig] = None

class AsyncServiceDetector:
    def __init__(self, cfg: ScanConfig):
        self.cfg       = cfg
        self.db        = FingerprintDatabase()
        self.udp       = RealUDPHandler(timeout=cfg.udp_timeout)
        self.semaphore = asyncio.Semaphore(cfg.max_concurrent)
        self.stats     = {
            "ports_scanned":       0,
            "ports_open":          0,
            "services_identified": 0,
            "tls_certs":           0,
        }
        self.results: List[ScanTarget] = []

    # ── Resolution ────────────────────────────────────────────
    async def _resolve(self, host: str) -> str:
        loop = asyncio.get_event_loop()
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            info = await loop.getaddrinfo(host, None, socket.AF_INET)
            return info[0][4][0]

    async def _rdns(self, ip: str) -> str:
        loop = asyncio.get_event_loop()
        try:
            name, *_ = await loop.getnameinfo((ip, 0), socket.NI_NAMEREQD)
            return name
        except Exception:
            return ip

    # ── Banner grab ───────────────────────────────────────────
    async def _grab_tcp(self, ip: str, port: int) -> Optional[Tuple[str, float]]:
        try:
            start = time.time()
            r, w  = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=self.cfg.connect_timeout)
            if self.cfg.send_probe:
                probe = _TCP_PROBES.get(port)
                if probe:
                    w.write(probe)
                    await w.drain()
            try:
                data = await asyncio.wait_for(r.read(4096), timeout=self.cfg.timeout)
            except asyncio.TimeoutError:
                data = b""
            w.close()
            try: await w.wait_closed()
            except Exception: pass
            if data:
                return data.decode("utf-8", errors="ignore").strip(), \
                       (time.time() - start) * 1000
        except Exception:
            pass
        return None

    async def _grab_ssl(self, ip: str, port: int) -> Optional[Tuple[str, Dict, float]]:
        try:
            start = time.time()
            ctx   = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            r, w = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ctx, server_hostname=ip),
                timeout=self.cfg.connect_timeout)
            tls_info: Dict[str, Any] = {}
            sobj = w.get_extra_info("ssl_object")
            if sobj:
                cert = sobj.getpeercert(binary_form=True)
                if cert:
                    tls_info = TLSIntelligence.analyze_certificate(cert)
                    self.stats["tls_certs"] += 1
            if self.cfg.send_probe:
                probe = _TCP_PROBES.get(port)
                if probe:
                    w.write(probe)
                    await w.drain()
            try:
                data = await asyncio.wait_for(r.read(4096), timeout=self.cfg.timeout)
            except asyncio.TimeoutError:
                data = b""
            w.close()
            try: await w.wait_closed()
            except Exception: pass
            if data:
                return data.decode("utf-8", errors="ignore").strip(), tls_info, \
                       (time.time() - start) * 1000
            elif tls_info:
                return "", tls_info, (time.time() - start) * 1000
        except Exception:
            pass
        return None

    # ── Fingerprint matching ──────────────────────────────────
    async def _match(self, pi: PortInfo):
        for fp in self.db.for_port(pi.port, pi.protocol):
            m = fp.matches(
                banner=pi.banner,
                response=pi.banner.encode() if pi.banner else None,
                tls_info=pi.tls_info or None,
                response_time=pi.response_time / 1000,
                port=pi.port,
                protocol=pi.protocol)
            if m:
                pi.matches.append(m)
        if pi.matches:
            pi.update_from_matches()
            self.stats["services_identified"] += 1

    # ── Trigger probes ────────────────────────────────────────
    async def _triggers(self, ip: str, port: int, pi: PortInfo):
        extras = [b"GET / HTTP/1.0\r\n\r\n", b"\r\n", b"HELP\r\n", b"INFO\r\n"]
        table  = [_TCP_PROBES[port]] if port in _TCP_PROBES else []
        for trigger in (table + extras)[:4]:
            try:
                r, w = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=self.cfg.connect_timeout)
                w.write(trigger)
                await w.drain()
                resp = await asyncio.wait_for(r.read(4096), timeout=self.cfg.timeout)
                w.close()
                try: await w.wait_closed()
                except Exception: pass
                if resp:
                    for fp in self.db.for_port(port, Protocol.TCP):
                        m = fp.matches(response=resp, port=port,
                                       response_time=pi.response_time / 1000)
                        if m:
                            pi.matches.append(m)
                    if pi.matches:
                        pi.update_from_matches()
                        break
            except Exception:
                continue

    # ── Port scanners ─────────────────────────────────────────
    async def _scan_tcp(self, target: ScanTarget, port: int):
        pi     = PortInfo(port=port, protocol=Protocol.TCP)
        result = await self._grab_tcp(target.ip, port)
        if result:
            pi.banner, pi.response_time = result
            pi.state = "open"
            self.stats["ports_open"] += 1
            await self._match(pi)
            if pi.confidence < 60:
                await self._triggers(target.ip, port, pi)
            target.add_port(pi)
            self._print_port(target, pi)
        elif self.cfg.show_filtered:
            pi.state = "filtered"
            target.add_port(pi)
            self._print_port(target, pi)

    async def _scan_ssl(self, target: ScanTarget, port: int):
        pi     = PortInfo(port=port, protocol=Protocol.SSL)
        result = await self._grab_ssl(target.ip, port)
        if result:
            pi.banner, pi.tls_info, pi.response_time = result
            pi.state = "open"
            self.stats["ports_open"] += 1
            await self._match(pi)
            target.add_port(pi)
            self._print_port(target, pi)

    async def _scan_udp(self, target: ScanTarget, port: int):
        pi    = PortInfo(port=port, protocol=Protocol.UDP)
        probe = _UDP_PROBES.get(port, b"\x00")
        resp, rt = await self.udp.probe(target.ip, port, probe)
        if resp:
            try:    pi.banner = resp.decode("utf-8", errors="ignore").strip()
            except: pi.banner = resp.hex()
            pi.response_time = rt
            pi.state = "open"
            self.stats["ports_open"] += 1
            await self._match(pi)
            target.add_port(pi)
            self._print_port(target, pi)
        elif self.cfg.show_filtered:
            pi.state = "filtered"
            target.add_port(pi)

    async def _scan_port_task(self, target: ScanTarget, port: int):
        async with self.semaphore:
            self.stats["ports_scanned"] += 1
            if "tcp" in self.cfg.protocols:
                await self._scan_tcp(target, port)
            if "ssl" in self.cfg.protocols and self.cfg.ssl_detect:
                await self._scan_ssl(target, port)
            if "udp" in self.cfg.protocols:
                await self._scan_udp(target, port)

    # ── Main scan ─────────────────────────────────────────────
    async def scan(self) -> List[ScanTarget]:
        global _LAST_RESULTS, _LAST_CFG
        targets: List[ScanTarget] = []
        for host in self.cfg.targets:
            try:
                ip = await self._resolve(host)
                t  = ScanTarget(host=host, ip=ip)
                try:
                    t.hostname = await self._rdns(ip)
                except Exception:
                    pass
                targets.append(t)
            except Exception as e:
                err(f"Cannot resolve {host}: {e}")

        if not targets:
            return []

        self._print_scan_header(targets)

        tasks = []
        for t in targets:
            for p in self.cfg.ports:
                tasks.append(self._scan_port_task(t, p))

        await asyncio.gather(*tasks, return_exceptions=True)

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
        conf_str = color(f"({pi.confidence:.0f}%)", C.DIM) if pi.confidence else ""
        rt_str   = color(f"{pi.response_time:7.1f}ms", C.DIM)

        banner_preview = ""
        if pi.banner and self.cfg.show_banner:
            b = pi.banner.replace("\n", " ").replace("\r", "")[:48]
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
              conf_str.ljust(8) + "  " + rt_str +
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
                open_ports = [(p, i) for p, i in sorted(t.ports.items())
                              if i.state == "open"]
                if not open_ports:
                    continue
                section(f"{t.host} ({t.ip})")
                for port, pi in open_ports:
                    svc  = pi.service or "Unknown"
                    ver  = f" {pi.service_version}" if pi.service_version else ""
                    conf = color(f"  {pi.confidence:.0f}%", C.DIM) if pi.confidence else ""
                    clvl = pi.confidence_level.color_str() if pi.confidence else ""
                    print("  " + color("│", C.YELLOW) + "  " +
                          color(f"{port}/{pi.protocol.value.upper()}  ", C.CYAN) +
                          color(svc + ver, C.WHITE) + conf + "  " + clvl)
        print()
        ok(f"Scan complete at {now_str()} — {WEBSITE}  🦉")

    # ── Export ────────────────────────────────────────────────
    def _save(self, targets: List[ScanTarget], output: str = ""):
        path = output or self.cfg.output
        if not path:
            return
        try:
            if path.endswith(".json"):
                self._save_json(targets, path)
            elif path.endswith(".csv"):
                self._save_csv(targets, path)
            elif path.endswith(".html"):
                self._save_html(targets, path)
            else:
                self._save_txt(targets, path)
            ok(f"Results saved → {color(path, C.CYAN)}")
        except Exception as e:
            err(f"Failed to save results: {e}")

    def _save_json(self, targets: List[ScanTarget], path: str):
        data = {
            "tool": TOOL_NAME, "version": VERSION,
            "author": SIGNATURE, "website": WEBSITE,
            "scan_info": {
                "timestamp": datetime.now().isoformat(),
                "targets_count": len(targets),
                "protocols": self.cfg.protocols,
                "tcp_timeout": self.cfg.timeout,
                "udp_timeout": self.cfg.udp_timeout,
            },
            "stats": self.stats,
            "targets": [],
        }
        for t in targets:
            td = {
                "host": t.host, "ip": t.ip, "hostname": t.hostname,
                "duration_s": round(t.duration, 3),
                "open_ports_count": len(t.open_ports),
                "ports": [],
            }
            for port, pi in sorted(t.ports.items()):
                if pi.state == "open":
                    td["ports"].append({
                        "port": port,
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
                        "tags": pi.tags,
                        "top_matches": [
                            {"service": m.service, "confidence": round(m.confidence, 2),
                             "version": m.version, "match_type": m.match_type}
                            for m in sorted(pi.matches, key=lambda x: -x.confidence)[:5]
                        ],
                    })
            data["targets"].append(td)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    def _save_csv(self, targets: List[ScanTarget], path: str):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Host", "IP", "Port", "Protocol", "State", "Service",
                        "Version", "Banner", "Confidence%", "Level",
                        "OS Hint", "CPE", "TLS Subject", "Response_ms"])
            for t in targets:
                for port, pi in sorted(t.ports.items()):
                    if pi.state == "open":
                        w.writerow([
                            t.host, t.ip, port,
                            pi.protocol.value.upper(), pi.state,
                            pi.service or "",
                            pi.service_version or "",
                            (pi.banner or "")[:100],
                            round(pi.confidence, 1),
                            pi.confidence_level.name,
                            pi.os_hint or "",
                            pi.cpe or "",
                            pi.tls_info.get("subject", "") if pi.tls_info else "",
                            round(pi.response_time, 2),
                        ])

    def _save_txt(self, targets: List[ScanTarget], path: str):
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"{TOOL_NAME} v{VERSION} — Service Scan Results\n")
            f.write(f"Author  : {SIGNATURE}  |  {WEBSITE}\n")
            f.write(f"Date    : {now_str()}\n")
            f.write("=" * 68 + "\n\n")
            for t in targets:
                f.write(f"Target : {t.host} ({t.ip})\n")
                if t.hostname and t.hostname != t.ip:
                    f.write(f"rDNS   : {t.hostname}\n")
                f.write("-" * 44 + "\n")
                for port, pi in sorted(t.ports.items()):
                    if pi.state == "open":
                        svc  = pi.service or "Unknown"
                        ver  = f" {pi.service_version}" if pi.service_version else ""
                        conf = f" ({pi.confidence:.0f}%)" if pi.confidence else ""
                        f.write(f"  {port}/{pi.protocol.value.upper():<5}  "
                                f"{svc}{ver}{conf}  {pi.response_time:.2f}ms\n")
                        if pi.tls_info and pi.tls_info.get("subject"):
                            f.write(f"         TLS: {pi.tls_info['subject'][:60]}\n")
                f.write("\n")

    def _save_html(self, targets: List[ScanTarget], path: str):
        total_open = sum(len(t.open_ports) for t in targets)
        rows = ""
        for t in targets:
            for port, pi in sorted(t.ports.items()):
                if pi.state != "open":
                    continue
                svc  = pi.service or "Unknown"
                ver  = pi.service_version or ""
                conf = f"{pi.confidence:.0f}%" if pi.confidence else "—"
                lvl  = pi.confidence_level.name
                clr  = {"CRITICAL": "#e74c3c", "HIGH": "#e67e22",
                        "MEDIUM": "#f1c40f", "LOW": "#95a5a6",
                        "GUESS": "#7f8c8d", "NONE": "#bdc3c7"}.get(lvl, "#aaa")
                tls  = pi.tls_info.get("subject", "")[:50] if pi.tls_info else ""
                rows += (f"<tr>"
                         f"<td>{t.host}</td><td>{t.ip}</td>"
                         f"<td>{port}</td><td>{pi.protocol.value.upper()}</td>"
                         f"<td>{svc}</td><td>{ver}</td>"
                         f"<td style='color:{clr};font-weight:bold'>{conf}</td>"
                         f"<td style='color:{clr}'>{lvl}</td>"
                         f"<td>{pi.os_hint or ''}</td>"
                         f"<td title='{tls}'>{tls[:35]}{'…' if len(tls)>35 else ''}</td>"
                         f"<td>{pi.response_time:.1f}ms</td>"
                         f"</tr>\n")
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{TOOL_NAME} v{VERSION} — Scan Report</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#0d1117;color:#c9d1d9;font-family:'Segoe UI',monospace;padding:20px}}
  h1{{color:#58a6ff;font-size:1.8rem;margin-bottom:4px}}
  .meta{{color:#8b949e;font-size:.85rem;margin-bottom:24px}}
  .stats{{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:24px}}
  .stat{{background:#161b22;border:1px solid #30363d;border-radius:8px;
         padding:12px 20px;text-align:center}}
  .stat-val{{font-size:1.6rem;font-weight:700;color:#58a6ff}}
  .stat-lbl{{font-size:.75rem;color:#8b949e;margin-top:2px}}
  table{{width:100%;border-collapse:collapse;font-size:.84rem}}
  th{{background:#161b22;color:#58a6ff;padding:10px 12px;
      text-align:left;border-bottom:2px solid #21262d;position:sticky;top:0}}
  td{{padding:8px 12px;border-bottom:1px solid #21262d}}
  tr:hover td{{background:#161b22}}
  .footer{{margin-top:24px;color:#8b949e;font-size:.8rem;text-align:center}}
</style>
</head>
<body>
<h1>🦉 {TOOL_NAME} v{VERSION}</h1>
<div class="meta">{SIGNATURE} · {WEBSITE} · {now_str()}</div>
<div class="stats">
  <div class="stat"><div class="stat-val">{len(targets)}</div><div class="stat-lbl">Targets</div></div>
  <div class="stat"><div class="stat-val">{total_open}</div><div class="stat-lbl">Open Ports</div></div>
  <div class="stat"><div class="stat-val">{self.stats["services_identified"]}</div><div class="stat-lbl">Services</div></div>
  <div class="stat"><div class="stat-val">{self.stats["tls_certs"]}</div><div class="stat-lbl">TLS Certs</div></div>
</div>
<table>
<thead><tr>
  <th>Host</th><th>IP</th><th>Port</th><th>Proto</th>
  <th>Service</th><th>Version</th><th>Confidence</th><th>Level</th>
  <th>OS Hint</th><th>TLS Subject</th><th>Response</th>
</tr></thead>
<tbody>
{rows}
</tbody>
</table>
<div class="footer">Generated by {TOOL_NAME} v{VERSION} · {WEBSITE}</div>
</body>
</html>"""
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
