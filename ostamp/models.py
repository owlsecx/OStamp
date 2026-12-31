

from __future__ import annotations
from .deps import Any, Dict, Enum, List, Optional, dataclass, field, re, time, Tuple
from .constants import DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_CONCURRENT, DEFAULT_TCP_TIMEOUT, DEFAULT_UDP_TIMEOUT
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
#   DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════

class Protocol(Enum):
    TCP     = "tcp"
    UDP     = "udp"
    SSL     = "ssl"
    UNKNOWN = "unknown"

class Confidence(Enum):
    CRITICAL = 100
    HIGH     = 80
    MEDIUM   = 60
    LOW      = 40
    GUESS    = 20
    NONE     = 0

    @classmethod
    def from_score(cls, score: float) -> "Confidence":
        if score >= 90: return cls.CRITICAL
        if score >= 70: return cls.HIGH
        if score >= 50: return cls.MEDIUM
        if score >= 30: return cls.LOW
        if score > 0:   return cls.GUESS
        return cls.NONE

    def color_str(self) -> str:
        clr = {
            "CRITICAL": C.RED,
            "HIGH":     C.ORANGE,
            "MEDIUM":   C.YELLOW,
            "LOW":      C.DIM + C.WHITE,
            "GUESS":    C.GRAY,
            "NONE":     C.DIM,
        }.get(self.name, C.WHITE)
        return color(self.name, clr)

@dataclass
class MatchResult:
    service:    str
    confidence: float
    version:    Optional[str] = None
    os_hint:    Optional[str] = None
    cpe:        Optional[str] = None
    tags:       List[str]     = field(default_factory=list)
    match_type: str           = "banner"
    evidence:   Optional[str] = None

@dataclass
class ServiceFingerprint:
    name:               str
    protocol:           Protocol
    port:               int
    banner_regex:       Optional[str]    = None
    response_regex:     Optional[bytes]  = None
    ssl_support:        bool             = False
    version_extraction: Optional[str]   = None
    os_hint:            Optional[str]   = None
    cpe:                Optional[str]   = None
    base_confidence:    int              = 80
    tags:               List[str]       = field(default_factory=list)
    heuristics:         Dict[str, float] = field(default_factory=dict)

    def calculate_confidence(self, banner: str = None, response: bytes = None,
                             tls_info: Dict = None, response_time: float = None,
                             port: int = None) -> float:
        confidence     = float(self.base_confidence)
        evidence_count = 0

        # Banner match
        if banner and self.banner_regex:
            try:
                m = re.search(self.banner_regex, banner, re.IGNORECASE)
                if m:
                    coverage = min(len(m.group(0)) / max(len(banner), 1), 1.0)
                    confidence += coverage * 15
                    evidence_count += 1
                    if self.version_extraction and m.groups():
                        confidence += 10
                        evidence_count += 1
                else:
                    confidence -= 25
            except Exception:
                confidence -= 10

        # Byte-level response match
        if response and self.response_regex:
            if re.search(self.response_regex, response, re.IGNORECASE | re.DOTALL):
                confidence += 20
                evidence_count += 1
            else:
                confidence -= 15

        # A signature with patterns names a product: without one of them in the
        # answer it is no match, whatever the port number is
        if evidence_count == 0 and (self.banner_regex or self.response_regex):
            return 0.0

        # TLS bonus
        if tls_info:
            b = self._tls_bonus(tls_info)
            confidence += b
            if b > 0:
                evidence_count += 1

        # Response time heuristic
        if response_time:
            confidence += self._time_bonus(response_time)

        # Port-based heuristics
        for h, bonus in self.heuristics.items():
            if h == "default_port" and port == self.port:
                confidence += bonus

        # No evidence penalty
        if evidence_count == 0 and confidence >= 50:
            confidence *= 0.5

        return max(0.0, min(100.0, confidence))

    def _tls_bonus(self, tls_info: Dict) -> float:
        bonus   = 0.0
        subject = tls_info.get("subject", "").lower()
        if self.name.lower() in subject:
            bonus += 15
        elif any(t in subject for t in self.tags):
            bonus += 10
        for entry in tls_info.get("san", []):
            el = entry.lower()
            if self.name.lower() in el:
                bonus += 10; break
            elif any(t in el for t in self.tags):
                bonus += 5
        if tls_info.get("self_signed") and ("internal" in self.tags or "private" in self.tags):
            bonus += 5
        return min(bonus, 25.0)

    def _time_bonus(self, rt: float) -> float:
        patterns = {
            "http":     (0.05, 0.3),
            "https":    (0.10, 0.5),
            "ssh":      (0.02, 0.1),
            "smtp":     (0.05, 0.2),
            "database": (0.10, 1.0),
            "vnc":      (0.10, 0.4),
            "rdp":      (0.10, 0.3),
        }
        nl = self.name.lower()
        for svc, (mn, mx) in patterns.items():
            if svc in nl:
                if mn <= rt <= mx: return 10.0
                if rt < mn:        return  5.0
                if rt > mx * 2:    return -5.0
        return 0.0

    def matches(self, banner: str = None, response: bytes = None,
                tls_info: Dict = None, response_time: float = None,
                port: int = None, protocol: Protocol = None) -> Optional[MatchResult]:
        if protocol:
            if protocol == Protocol.TCP and self.protocol == Protocol.SSL:
                return None
            if (protocol == Protocol.UDP) != (self.protocol == Protocol.UDP):
                return None
        usual = not port or self.port in (0, port)
        if usual and protocol == Protocol.SSL and not self.ssl_support:
            usual = False
        # On any other port only the text of the banner counts
        if not usual and not (banner and self.banner_regex and re.search(self.banner_regex, banner, re.IGNORECASE)):
            return None

        conf = self.calculate_confidence(banner, response, tls_info, response_time, port)
        if conf < 25:
            return None

        version = None
        for pattern in (self.banner_regex, self.version_extraction):
            m = re.search(pattern, banner, re.IGNORECASE) if banner and pattern else None
            if m and m.groups() and m.group(1):
                version = m.group(1)
                break
        evidence = None
        if banner:
            evidence = (banner[:120] + "…") if len(banner) > 120 else banner
        elif response:
            try:
                evidence = response[:120].decode("utf-8", errors="ignore") + "…"
            except Exception:
                evidence = response[:60].hex() + "…"

        return MatchResult(
            service=self.name, confidence=conf, version=version,
            os_hint=self.os_hint, cpe=self.cpe, tags=list(self.tags),
            match_type="dynamic", evidence=evidence,
        )

@dataclass
class PortInfo:
    port:             int
    protocol:         Protocol
    state:            str               = "closed"
    service:          Optional[str]     = None
    service_version:  Optional[str]     = None
    banner:           Optional[str]     = None
    raw:              bytes             = b""
    tls_info:         Dict[str, Any]    = field(default_factory=dict)
    response_time:    float             = 0.0
    confidence:       float             = 0.0
    confidence_level: Confidence        = Confidence.NONE
    matches:          List[MatchResult] = field(default_factory=list)
    os_hint:          Optional[str]     = None
    cpe:              Optional[str]     = None
    tags:             List[str]         = field(default_factory=list)

    def update_from_matches(self):
        if not self.matches:
            return
        best                 = max(self.matches, key=lambda m: m.confidence)
        self.service         = best.service
        self.service_version = best.version
        self.os_hint         = best.os_hint or self.os_hint
        self.cpe             = best.cpe or self.cpe
        self.tags            = list(set(self.tags + best.tags))
        self.confidence      = best.confidence
        self.confidence_level = Confidence.from_score(best.confidence)

@dataclass
class ScanTarget:
    host:       str
    ip:         str
    hostname:   Optional[str]       = None
    ports:      Dict[Tuple[int, str], PortInfo] = field(default_factory=dict)
    start_time: float               = field(default_factory=time.time)
    end_time:   float               = 0.0

    def add_port(self, pi: PortInfo):
        # TCP and UDP have the same numbers
        self.ports[pi.port, "udp" if pi.protocol == Protocol.UDP else "tcp"] = pi

    def in_state(self, state: str) -> List[PortInfo]:
        return [i for _, i in sorted(self.ports.items()) if i.state == state]

    @property
    def open_ports(self) -> List[int]:
        return [i.port for i in self.in_state("open")]

    @property
    def filtered_ports(self) -> List[int]:
        return [i.port for i in self.in_state("filtered")]

    @property
    def duration(self) -> float:
        return (self.end_time - self.start_time) if self.end_time > 0 \
               else time.time() - self.start_time

@dataclass
class ScanConfig:
    targets:         List[str] = field(default_factory=list)
    ports:           List[int] = field(default_factory=list)
    protocols:       List[str] = field(default_factory=lambda: ["tcp"])
    timeout:         float     = DEFAULT_TCP_TIMEOUT
    connect_timeout: float     = DEFAULT_CONNECT_TIMEOUT
    udp_timeout:     float     = DEFAULT_UDP_TIMEOUT
    max_concurrent:  int       = DEFAULT_MAX_CONCURRENT
    send_probe:      bool      = True
    ssl_detect:      bool      = False
    show_banner:     bool      = True
    show_filtered:   bool      = False
    detailed:        bool      = True
    verbose:         bool      = False
    output:          str       = ""
