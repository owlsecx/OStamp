

from __future__ import annotations
from .deps import Dict

# ═══════════════════════════════════════════════════════════════
#   PROBE TABLES
# ═══════════════════════════════════════════════════════════════

_TCP_PROBES: Dict[int, bytes] = {
    21:    b"HELP\r\n",
    22:    b"SSH-2.0-OStamp_fp\r\n",
    23:    b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x03",
    25:    b"EHLO ostamp.local\r\n",
    80:    b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: OStamp/1.0\r\n\r\n",
    110:   b"USER probe\r\n",
    143:   b"A001 CAPABILITY\r\n",
    389:   b"\x30\x84\x00\x00\x00:\x02\x01\x01`\x84\x00\x00\x000\x00",
    443:   b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: OStamp/1.0\r\n\r\n",
    445:   b"\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8",
    465:   b"EHLO ostamp.local\r\n",
    587:   b"EHLO ostamp.local\r\n",
    636:   b"\x30\x84\x00\x00\x00:\x02\x01\x01`\x84\x00\x00\x000\x00",
    993:   b"A001 CAPABILITY\r\n",
    995:   b"USER probe\r\n",
    1433:  b"\x12\x01\x00\x34\x00\x00\x00\x00\x00\x00\x15\x00\x06\x01\x00\x1b"
           b"\x00\x01\x02\x00\x1c\x00\x0c\x03\x00\x28\x00\x04\xff\x08\x00\x01"
           b"\x55\x00\x00\x00MSSQLServer",
    2375:  b"GET /version HTTP/1.0\r\n\r\n",
    2376:  b"GET /version HTTP/1.0\r\n\r\n",
    3306:  b"\x0a\x00\x00\x00\x0a\x35\x2e\x35\x2e\x35\x2d\x6d\x6e\x6c\x00",
    3389:  b"\x03\x00\x00\x2a\x25\xe0\x00\x00\x00\x00\x00Cookie: mstshash=probe\r\n",
    5432:  b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
    5900:  b"RFB 003.008\n",
    6379:  b"INFO server\r\n",
    8080:  b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: OStamp/1.0\r\n\r\n",
    8443:  b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: OStamp/1.0\r\n\r\n",
    8888:  b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: OStamp/1.0\r\n\r\n",
    9200:  b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: OStamp/1.0\r\n\r\n",
    11211: b"stats\r\n",
    27017: b"\x41\x00\x00\x00\x3a\x30\x00\x00\xff\xff\xff\xff\xd4\x07\x00\x00"
           b"\x00\x00\x00\x00test.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff"
           b"\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00",
}

_UDP_PROBES: Dict[int, bytes] = {
    53:   (b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
           b"\x07version\x04bind\x00\x00\x10\x00\x03"),
    123:  b"\x1b" + 47 * b"\x00",
    161:  (b"\x30\x2e\x02\x01\x01\x04\x06public\xa5\x21"
           b"\x02\x04\x4a\x91\x6e\x4c\x02\x01\x00\x02\x01\x00"
           b"\x30\x12\x30\x10\x06\x08\x2b\x06\x01\x02\x01\x01\x05\x00\x04\x04"),
    1900: (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"),
    5353: (b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
           b"\x05local\x00\x00\x0c\x00\x01"),
}
