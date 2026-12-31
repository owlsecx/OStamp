

from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
#   CONSTANTS
# ═══════════════════════════════════════════════════════════════

VERSION               = "2.0.0"
TOOL_NAME             = "OStamp"
SIGNATURE             = "Khaled.S.Haddad"
WEBSITE               = "https://owlsec.org"

DEFAULT_TCP_TIMEOUT       = 3.0
DEFAULT_CONNECT_TIMEOUT   = 2.0
DEFAULT_UDP_TIMEOUT       = 2.0
DEFAULT_UDP_RETRIES       = 2
DEFAULT_MAX_CONCURRENT    = 150

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161,
    389, 443, 445, 465, 587, 636, 993, 995, 1433, 1521,
    2375, 2376, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
    8888, 9200, 11211, 27017,
]
