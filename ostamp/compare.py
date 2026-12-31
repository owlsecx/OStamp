from __future__ import annotations

from .deps import Any, Dict, List, Path, datetime, json
from .constants import SIGNATURE, TOOL_NAME, VERSION, WEBSITE
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .report import rows_to_csv, save_text
from .ui import C, color, ok, print_header

# ═══════════════════════════════════════════════════════════════
#   COMPARISON OF TWO SCANS
# ═══════════════════════════════════════════════════════════════

_COLUMNS = ["host", "port", "change", "old", "new"]
_CHANGE_COLOR = {"opened": C.ORANGE, "closed": C.CYAN, "changed": C.YELLOW, "certificate": C.MAGENTA}


def load_scan(path: str) -> Dict[str, Any]:
    """A saved JSON scan; raises ValueError with the reason."""
    try:
        doc = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except OSError as e:
        raise ValueError(f"cannot read {path}: {e.strerror or e}") from e
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON") from e
    if not isinstance(doc, dict) or doc.get("tool") != TOOL_NAME or not isinstance(doc.get("targets"), list):
        raise ValueError(f"{path}: not a scan saved by {TOOL_NAME}")
    return doc


def _index(doc: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """host → "443/tcp" → port; TLS runs over TCP."""
    return {t["host"]: {f"{p['port']}/{'udp' if p['protocol'] == 'udp' else 'tcp'}": p for p in t.get("ports", [])}
            for t in doc["targets"]}


def _service(p: Dict[str, Any]) -> str:
    return " ".join(x for x in (p.get("service"), p.get("service_version")) if x)


def compare_scans(old: Dict[str, Any], new: Dict[str, Any]) -> List[Dict[str, str]]:
    """Opened and closed ports, other services, versions and certificates.
    Hosts and ports that one of the scans did not look at are left out."""
    before, after, rows = _index(old), _index(new), []
    seen = [set((d.get("scan_info") or {}).get("ports") or []) for d in (old, new)]

    def checked(key: str, which: int, doc: Dict[str, Any]) -> bool:
        kinds = (doc.get("scan_info") or {}).get("protocols") or []
        return (not seen[which] or int(key.split("/")[0]) in seen[which]) and (not kinds or key.split("/")[1] in kinds)

    for host in sorted(before.keys() & after.keys()):
        a, b = before[host], after[host]
        for key in sorted(a.keys() | b.keys(), key=lambda k: (int(k.split("/")[0]), k)):
            def add(change, was="", now=""):
                rows.append({"host": host, "port": key, "change": change, "old": was, "new": now})
            if key not in a:
                if checked(key, 0, old):
                    add("opened", "", _service(b[key]) or "Unknown")
                continue
            if key not in b:
                if checked(key, 1, new):
                    add("closed", _service(a[key]) or "Unknown", "")
                continue
            was, now = _service(a[key]), _service(b[key])
            if was and now and was != now:
                add("changed", was, now)
            c, d = ((p.get("tls_info") or {}) for p in (a[key], b[key]))
            if c.get("fingerprint") and d.get("fingerprint") and c["fingerprint"] != d["fingerprint"]:
                add("certificate", *(f"{x['subject']} until {(x.get('not_after') or '?')[:10]}" for x in (c, d)))
    return rows


def print_changes(rows: List[Dict[str, str]]) -> None:
    print_header("Changes Between Two Scans")
    print()
    if not rows:
        ok("No differences.")
        return
    for r in rows:
        text = f"{r['old']} → {r['new']}" if r["old"] and r["new"] else r["old"] or r["new"]
        print("  " + color(f"{r['change']:<12}", _CHANGE_COLOR[r["change"]]) + f"{r['host']}  {r['port']:<10} {text}")


def save_changes(rows: List[Dict[str, str]], path: str) -> bool:
    kind = Path(path).suffix.lower()
    if kind == ".json":
        text = json.dumps({"tool": TOOL_NAME, "version": VERSION, "changes": rows}, indent=2, ensure_ascii=False) + "\n"
    elif kind == ".csv":
        text = rows_to_csv(_COLUMNS, [[r[c] for c in _COLUMNS] for r in rows])
    elif kind == ".html":
        count = lambda change: sum(r["change"] == change for r in rows)
        severity = {"opened": "medium", "closed": "info", "changed": "low", "certificate": "low"}
        body = html_tiles([("Opened", count("opened"), "ports"), ("Closed", count("closed"), "ports"),
                           ("Changed", count("changed"), "services"), ("Certificates", count("certificate"), "replaced")])
        body += "<h2>Changes</h2>" + html_search("Filter…") + html_table(
            ["Host", "Port", "Change", "Old", "New"],
            [[r["host"], (r["port"], "n"), (html_chip(r["change"], severity[r["change"]]), "n"), r["old"], r["new"]]
             for r in rows], find=True) if rows else "<h2>No differences</h2>"
        text = html_page(TOOL_NAME, VERSION, f"{SIGNATURE} · {WEBSITE}", "comparison of two scans",
                         [("Date", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))], body)
    else:
        text = "\n".join([f"{TOOL_NAME} v{VERSION} — comparison of two scans", ""] + [
            f"{r['change']:<12}{r['host']}  {r['port']:<10} {r['old'] or '-'} -> {r['new'] or '-'}" for r in rows]
            or ["No differences."]) + "\n"
    return save_text(path, text)
