from __future__ import annotations

from .deps import Dict
from .constants import VERSION

# ═══════════════════════════════════════════════════════════════
#   PROBE TABLES
# ═══════════════════════════════════════════════════════════════

_HTTP = f"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: OStamp/{VERSION}\r\n\r\n".encode()

# SMB2 NEGOTIATE offering 2.0.2, 2.1, 3.0 and 3.0.2
_SMB = (b"\x00\x00\x00\x6c" b"\xfeSMB\x40\x00\x01\x00" + bytes(6) + b"\x01\x00" + bytes(48)
        + b"\x24\x00\x04\x00\x01\x00" + bytes(6) + b"OStamp-probe-id\x00" + bytes(8)
        + b"\x02\x02\x10\x02\x00\x03\x02\x03")
# anonymous LDAPv3 bind
_LDAP = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
# {isMaster: 1} to admin.$cmd, the one OP_QUERY every version of MongoDB answers
_MONGO = (b"\x3a\x00\x00\x00\x01\x00\x00\x00" + bytes(4) + b"\xd4\x07\x00\x00" + bytes(4)
          + b"admin.$cmd\x00" + bytes(4) + b"\xff\xff\xff\xff"
          + b"\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00")

_TCP_PROBES: Dict[int, bytes] = {
    21:    b"HELP\r\n",
    22:    b"SSH-2.0-OStamp_fp\r\n",
    23:    b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x03",
    25:    b"EHLO ostamp.local\r\n",
    80:    _HTTP,
    110:   b"USER probe\r\n",
    143:   b"A001 CAPABILITY\r\n",
    389:   _LDAP,
    443:   _HTTP,
    445:   _SMB,
    465:   b"EHLO ostamp.local\r\n",
    587:   b"EHLO ostamp.local\r\n",
    636:   _LDAP,
    993:   b"A001 CAPABILITY\r\n",
    995:   b"USER probe\r\n",
    1433:  b"\x12\x01\x00\x34\x00\x00\x00\x00\x00\x00\x15\x00\x06\x01\x00\x1b"
           b"\x00\x01\x02\x00\x1c\x00\x0c\x03\x00\x28\x00\x04\xff\x08\x00\x01"
           b"\x55\x00\x00\x00MSSQLServer\x00\x48\x0f\x00\x00",
    2375:  b"GET /version HTTP/1.0\r\n\r\n",
    2376:  b"GET /version HTTP/1.0\r\n\r\n",
    3389:  b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00",
    5432:  b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
    5900:  b"RFB 003.008\n",
    6379:  b"INFO server\r\n",
    6443:  b"GET /version HTTP/1.0\r\n\r\n",
    8080:  _HTTP,
    8443:  _HTTP,
    8888:  _HTTP,
    9200:  _HTTP,
    11211: b"stats\r\n",
    27017: _MONGO,
}

_UDP_PROBES: Dict[int, bytes] = {
    53:   (b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
           b"\x07version\x04bind\x00\x00\x10\x00\x03"),
    123:  b"\x1b" + 47 * b"\x00",
    # SNMPv2c GetRequest for sysDescr.0, community "public"
    161:  (b"\x30\x29\x02\x01\x01\x04\x06public\xa0\x1c"
           b"\x02\x04\x4a\x91\x6e\x4c\x02\x01\x00\x02\x01\x00"
           b"\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"),
    1900: (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"),
    # PTR _services._dns-sd._udp.local
    5353: (b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
           b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"),
}
