from __future__ import annotations

from .deps import Any, Dict, List, Path, csv, html, io
from .constants import SIGNATURE, TOOL_NAME, VERSION, WEBSITE
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .ui import C, color, err, ok

# ═══════════════════════════════════════════════════════════════
#   REPORTS  (made of the dictionary that a JSON file holds)
# ═══════════════════════════════════════════════════════════════

_LEVEL_SEVERITY = {"CRITICAL": "good", "HIGH": "good", "MEDIUM": "low", "LOW": "medium"}


def save_text(path: str, text: str) -> bool:
    target = Path(path).expanduser()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", newline="", encoding="utf-8") as f:
            f.write(text)
    except OSError as e:
        err(f"Failed to save results: {e}")
        return False
    ok(f"Results saved → {color(target, C.CYAN)}")
    return True


def _csv_safe(value: Any) -> Any:
    """A spreadsheet must not run a banner as a formula."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@") else value


def rows_to_csv(header: List[str], rows: List[List[Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows([_csv_safe(c) for c in r] for r in rows)
    return buf.getvalue()


def _name(p: Dict[str, Any]) -> str:
    return " ".join(x for x in (p.get("service") or "Unknown", p.get("service_version")) if x)


def scan_to_csv(doc: Dict[str, Any]) -> str:
    return rows_to_csv(
        ["Host", "IP", "Port", "Protocol", "State", "Service", "Version", "Banner", "Confidence%", "Level",
         "OS Hint", "CPE", "TLS Subject", "Response_ms"],
        [[t["host"], t["ip"], p["port"], p["protocol"].upper(), p["state"], p["service"] or "",
          p["service_version"] or "", p["banner"][:100], round(p["confidence"], 1), p["confidence_level"],
          p["os_hint"] or "", p["cpe"] or "", p["tls_info"].get("subject", ""), p["response_time_ms"]]
         for t in doc["targets"] for p in t["ports"]])


def scan_to_txt(doc: Dict[str, Any]) -> str:
    lines = [f"{TOOL_NAME} v{VERSION} — Service Scan Results", f"Author  : {SIGNATURE}  |  {WEBSITE}",
             f"Date    : {doc['scan_info']['timestamp'].replace('T', ' ')}", "=" * 68, ""]
    for t in doc["targets"]:
        lines.append(f"Target : {t['host']} ({t['ip']})")
        if t["hostname"] and t["hostname"] != t["ip"]:
            lines.append(f"rDNS   : {t['hostname']}")
        lines.append("-" * 44)
        for p in t["ports"]:
            conf = f" ({p['confidence']:.0f}%)" if p["confidence"] else ""
            lines.append(f"  {p['port']}/{p['protocol'].upper():<5}  {_name(p)}{conf}  {p['response_time_ms']:.2f}ms")
            tls = p["tls_info"]
            if tls.get("subject"):
                lines.append(f"         TLS: {tls['subject'][:60]}  until {(tls.get('not_after') or '?')[:10]}")
        if not t["ports"]:
            lines.append("  no open ports found")
        lines.append("")
    return "\n".join(lines)


def scan_to_html(doc: Dict[str, Any]) -> str:
    stats, rows, certs = doc["stats"], [], []
    for t in doc["targets"]:
        for p in t["ports"]:
            tls = p["tls_info"]
            rows.append([(html.escape(t["host"]), "n"), (str(p["port"]), "n"), p["protocol"].upper(),
                         p["service"] or "Unknown", p["service_version"] or "",
                         (html_chip(f"{p['confidence']:.0f}% {p['confidence_level'].lower()}",
                                    _LEVEL_SEVERITY.get(p["confidence_level"], "info")), "n"),
                         p["os_hint"] or "", (html.escape(p["banner"][:160]), "b"), f"{p['response_time_ms']:.1f} ms"])
            if tls.get("subject"):
                days = tls.get("days_remaining")
                state = ("critical", "expired") if days is not None and days < 0 else \
                    ("medium", f"{days} days left") if days is not None and days < 30 else ("good", f"{days} days left")
                certs.append([(html.escape(f"{t['host']}:{p['port']}"), "n"), tls["subject"],
                              "self-signed" if tls.get("self_signed") else tls.get("issuer", ""),
                              ", ".join(tls.get("san") or []), tls.get("tls_version", ""),
                              (html_chip(state[1], state[0]), "n")])
    body = html_tiles([("Targets", len(doc["targets"]), ""), ("Open ports", len(rows), ""),
                       ("Services", stats["services_identified"], "identified"),
                       ("TLS certificates", stats["tls_certs"], "")])
    body += "<h2>Open ports</h2>" + html_search("Filter…") + html_table(
        ["Host", "Port", "Proto", "Service", "Version", "Confidence", "OS hint", "Banner", "Response"], rows, find=True)
    if certs:
        body += "<h2>TLS certificates</h2>" + html_table(
            ["Service", "Subject", "Issuer", "Names", "Protocol", "Validity"], certs, find=True)
    return html_page(TOOL_NAME, VERSION, f"{SIGNATURE} · {WEBSITE}", "service scan",
                     [("Date", doc["scan_info"]["timestamp"].replace("T", " "))], body)
