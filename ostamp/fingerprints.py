

from __future__ import annotations
from .deps import List
from .models import Protocol, ServiceFingerprint

# ═══════════════════════════════════════════════════════════════
#   FINGERPRINT DATABASE
# ═══════════════════════════════════════════════════════════════

class FingerprintDatabase:
    def __init__(self):
        self.fingerprints: List[ServiceFingerprint] = []
        self._load()

    def _load(self):
        T, U, S = Protocol.TCP, Protocol.UDP, Protocol.SSL

        self.fingerprints = [
            # ── Web Servers ───────────────────────────────────
            ServiceFingerprint("Apache HTTP Server", T, 80,
                banner_regex=r"Server:\s*Apache(?:/(\d+\.\d+(?:\.\d+)?))?",
                response_regex=b"Apache",
                version_extraction=r"Apache/(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:apache:http_server", base_confidence=85,
                heuristics={"default_port": 5}, tags=["web", "http"]),
            ServiceFingerprint("Apache HTTPS", S, 443,
                banner_regex=r"Server:\s*Apache(?:/(\d+\.\d+(?:\.\d+)?))?",
                ssl_support=True,
                version_extraction=r"Apache/(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:apache:http_server", base_confidence=85,
                heuristics={"default_port": 5}, tags=["web", "https", "ssl"]),
            ServiceFingerprint("Nginx", T, 80,
                banner_regex=r"Server:\s*nginx(?:/(\d+\.\d+(?:\.\d+)?))?",
                response_regex=b"nginx",
                version_extraction=r"nginx/(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:nginx:nginx", base_confidence=85,
                heuristics={"default_port": 5}, tags=["web", "http"]),
            ServiceFingerprint("Nginx HTTPS", S, 443,
                banner_regex=r"Server:\s*nginx(?:/(\d+\.\d+(?:\.\d+)?))?",
                ssl_support=True,
                version_extraction=r"nginx/(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:nginx:nginx", base_confidence=85,
                heuristics={"default_port": 5}, tags=["web", "https", "ssl"]),
            ServiceFingerprint("Microsoft IIS", T, 80,
                banner_regex=r"Server:\s*Microsoft-IIS/(\d+\.\d+)",
                response_regex=b"IIS",
                version_extraction=r"IIS/(\d+\.\d+)",
                cpe="cpe:/a:microsoft:iis", base_confidence=90, os_hint="Windows",
                heuristics={"default_port": 5}, tags=["web", "http", "windows"]),
            ServiceFingerprint("LiteSpeed", T, 80,
                banner_regex=r"Server:\s*LiteSpeed",
                response_regex=b"LiteSpeed",
                cpe="cpe:/a:litespeedtech:litespeed", base_confidence=85,
                heuristics={"default_port": 5}, tags=["web", "http"]),
            ServiceFingerprint("Caddy", T, 80,
                banner_regex=r"Server:\s*Caddy",
                response_regex=b"Caddy",
                cpe="cpe:/a:caddyserver:caddy", base_confidence=85,
                heuristics={"default_port": 5}, tags=["web", "http"]),

            # ── SSH ───────────────────────────────────────────
            ServiceFingerprint("OpenSSH", T, 22,
                banner_regex=r"SSH-\d+\.\d+-OpenSSH[_-](\d+\.\d+(?:p\d+)?)",
                response_regex=b"OpenSSH",
                version_extraction=r"OpenSSH[_-](\d+\.\d+(?:p\d+)?)",
                cpe="cpe:/a:openbsd:openssh", base_confidence=90,
                heuristics={"default_port": 10}, tags=["ssh", "remote"]),
            ServiceFingerprint("Dropbear SSH", T, 22,
                banner_regex=r"SSH-\d+\.\d+-dropbear(?:[_\s]?(\d+\.\d+(?:\.\d+)?))?",
                response_regex=b"dropbear",
                version_extraction=r"dropbear[_-]?(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:dropbear:dropbear", base_confidence=85,
                heuristics={"default_port": 5}, tags=["ssh", "remote", "embedded"]),
            ServiceFingerprint("Cowrie Honeypot", T, 22,
                banner_regex=r"SSH-\d+\.\d+-(?:OpenSSH_6\.0|libssh)",
                response_regex=b"SSH-2.0-OpenSSH_6",
                base_confidence=60, tags=["ssh", "honeypot"]),

            # ── FTP ───────────────────────────────────────────
            ServiceFingerprint("vsftpd", T, 21,
                banner_regex=r"220.*vsftpd\s+(\d+\.\d+(?:\.\d+)?)",
                response_regex=b"vsftpd",
                version_extraction=r"vsftpd\s+(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:beasts:vsftpd", base_confidence=85,
                heuristics={"default_port": 5}, tags=["ftp"]),
            ServiceFingerprint("ProFTPD", T, 21,
                banner_regex=r"220.*ProFTPD\s+(\d+\.\d+(?:\.\d+)?)",
                response_regex=b"ProFTPD",
                version_extraction=r"ProFTPD\s+(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:proftpd:proftpd", base_confidence=85,
                heuristics={"default_port": 5}, tags=["ftp"]),
            ServiceFingerprint("Pure-FTPd", T, 21,
                banner_regex=r"220.*Pure-FTPd",
                response_regex=b"Pure-FTPd",
                cpe="cpe:/a:pureftpd:pure-ftpd", base_confidence=85,
                heuristics={"default_port": 5}, tags=["ftp"]),

            # ── Databases ─────────────────────────────────────
            ServiceFingerprint("MySQL", T, 3306,
                banner_regex=r"(\d+\.\d+(?:\.\d+)?)-MySQL",
                response_regex=b"mysql",
                version_extraction=r"(\d+\.\d+(?:\.\d+)?)-MySQL",
                cpe="cpe:/a:mysql:mysql", base_confidence=90,
                heuristics={"default_port": 10}, tags=["database", "sql"]),
            ServiceFingerprint("MariaDB", T, 3306,
                banner_regex=r"(\d+\.\d+(?:\.\d+)?)-MariaDB",
                response_regex=b"MariaDB",
                version_extraction=r"(\d+\.\d+(?:\.\d+)?)-MariaDB",
                cpe="cpe:/a:mariadb:mariadb", base_confidence=90,
                heuristics={"default_port": 10}, tags=["database", "sql"]),
            ServiceFingerprint("PostgreSQL", T, 5432,
                banner_regex=r"PostgreSQL",
                response_regex=b"PostgreSQL",
                cpe="cpe:/a:postgresql:postgresql", base_confidence=80,
                heuristics={"default_port": 10}, tags=["database", "sql"]),
            ServiceFingerprint("Redis", T, 6379,
                banner_regex=r"redis_version[:\s]+(\d+\.\d+(?:\.\d+)?)",
                response_regex=b"redis_version",
                version_extraction=r"redis_version[:\s]+(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:redis:redis", base_confidence=85,
                heuristics={"default_port": 10}, tags=["database", "cache", "key-value"]),
            ServiceFingerprint("MongoDB", T, 27017,
                banner_regex=r"MongoDB\s+(\d+\.\d+(?:\.\d+)?)",
                response_regex=b"ismaster",
                cpe="cpe:/a:mongodb:mongodb", base_confidence=85,
                heuristics={"default_port": 10}, tags=["database", "nosql"]),
            ServiceFingerprint("Microsoft SQL Server", T, 1433,
                banner_regex=r"Microsoft SQL Server",
                response_regex=b"MSSQL",
                cpe="cpe:/a:microsoft:sql_server", base_confidence=85,
                os_hint="Windows", heuristics={"default_port": 10},
                tags=["database", "sql", "windows"]),
            ServiceFingerprint("Memcached", T, 11211,
                banner_regex=r"VERSION\s+(\d+\.\d+(?:\.\d+)?)",
                response_regex=b"STAT version",
                version_extraction=r"VERSION\s+(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:memcached:memcached", base_confidence=85,
                heuristics={"default_port": 10}, tags=["database", "cache"]),
            ServiceFingerprint("Elasticsearch", T, 9200,
                banner_regex=r'"tagline"\s*:\s*"You Know, for Search"',
                response_regex=b"elasticsearch",
                cpe="cpe:/a:elastic:elasticsearch", base_confidence=90,
                heuristics={"default_port": 10}, tags=["database", "search", "http"]),

            # ── Mail ──────────────────────────────────────────
            ServiceFingerprint("Postfix SMTP", T, 25,
                banner_regex=r"ESMTP\s+Postfix",
                response_regex=b"Postfix",
                base_confidence=80, heuristics={"default_port": 5},
                tags=["mail", "smtp"]),
            ServiceFingerprint("Exim SMTP", T, 25,
                banner_regex=r"ESMTP\s+Exim\s+(\d+\.\d+)",
                version_extraction=r"Exim\s+(\d+\.\d+)",
                response_regex=b"Exim", base_confidence=80,
                heuristics={"default_port": 5}, tags=["mail", "smtp"]),
            ServiceFingerprint("Sendmail", T, 25,
                banner_regex=r"Sendmail\s+(\d+\.\d+(?:\.\d+)?)",
                response_regex=b"Sendmail",
                version_extraction=r"Sendmail\s+(\d+\.\d+(?:\.\d+)?)",
                cpe="cpe:/a:sendmail:sendmail", base_confidence=80,
                heuristics={"default_port": 5}, tags=["mail", "smtp"]),
            ServiceFingerprint("Dovecot IMAP", T, 143,
                banner_regex=r"\* OK.*Dovecot",
                response_regex=b"Dovecot",
                cpe="cpe:/a:dovecot:dovecot", base_confidence=85,
                heuristics={"default_port": 5}, tags=["mail", "imap"]),

            # ── Network Services ──────────────────────────────
            ServiceFingerprint("DNS", U, 53,
                base_confidence=70, heuristics={"default_port": 15},
                tags=["network", "dns"]),
            ServiceFingerprint("NTP", U, 123,
                base_confidence=70, heuristics={"default_port": 15},
                tags=["network", "ntp"]),
            ServiceFingerprint("SNMP", U, 161,
                base_confidence=70, heuristics={"default_port": 15},
                tags=["network", "snmp"]),
            ServiceFingerprint("SSDP/UPnP", U, 1900,
                base_confidence=65, heuristics={"default_port": 10},
                tags=["network", "upnp"]),
            ServiceFingerprint("mDNS", U, 5353,
                base_confidence=65, heuristics={"default_port": 10},
                tags=["network", "mdns"]),
            ServiceFingerprint("LDAP", T, 389,
                response_regex=b"\x30",
                cpe="cpe:/a:openldap:openldap", base_confidence=75,
                heuristics={"default_port": 10}, tags=["directory", "ldap"]),
            ServiceFingerprint("LDAPS", S, 636,
                ssl_support=True,
                cpe="cpe:/a:openldap:openldap", base_confidence=75,
                heuristics={"default_port": 10}, tags=["directory", "ldap", "ssl"]),
            ServiceFingerprint("SMB/CIFS", T, 445,
                response_regex=b"\xff\x53\x4d\x42",
                cpe="cpe:/a:microsoft:smb", base_confidence=85, os_hint="Windows",
                heuristics={"default_port": 15}, tags=["network", "smb", "windows"]),
            ServiceFingerprint("Telnet", T, 23,
                banner_regex=r"telnet|login:",
                response_regex=b"\xff\xfb",
                cpe="cpe:/a:mit:kerberos_5", base_confidence=70,
                heuristics={"default_port": 10}, tags=["remote", "telnet"]),

            # ── Remote Desktop ────────────────────────────────
            ServiceFingerprint("Microsoft RDP", T, 3389,
                response_regex=b"\x03\x00\x00",
                cpe="cpe:/a:microsoft:rdp", base_confidence=80, os_hint="Windows",
                heuristics={"default_port": 15}, tags=["remote", "rdp", "windows"]),
            ServiceFingerprint("VNC", T, 5900,
                banner_regex=r"RFB\s+(\d+\.\d+)",
                response_regex=b"RFB",
                version_extraction=r"RFB\s+(\d+\.\d+)",
                cpe="cpe:/a:realvnc:realvnc", base_confidence=80,
                heuristics={"default_port": 15}, tags=["remote", "vnc"]),

            # ── Containers / DevOps ───────────────────────────
            ServiceFingerprint("Docker API", T, 2375,
                banner_regex=r'"ApiVersion"\s*:\s*"(\d+\.\d+)"',
                response_regex=b"ApiVersion",
                base_confidence=90, heuristics={"default_port": 15},
                tags=["container", "docker", "api"]),
            ServiceFingerprint("Docker TLS API", S, 2376,
                ssl_support=True,
                banner_regex=r'"ApiVersion"\s*:\s*"(\d+\.\d+)"',
                response_regex=b"ApiVersion",
                base_confidence=90, heuristics={"default_port": 15},
                tags=["container", "docker", "api", "ssl"]),
            ServiceFingerprint("Kubernetes API", S, 6443,
                ssl_support=True,
                banner_regex=r'"gitVersion"\s*:\s*"v(\d+\.\d+(?:\.\d+)?)"',
                response_regex=b"kubernetes",
                base_confidence=88, heuristics={"default_port": 15},
                tags=["container", "kubernetes", "api", "ssl"]),
        ]

    def for_port(self, port: int, proto: Protocol) -> List[ServiceFingerprint]:
        out = []
        for fp in self.fingerprints:
            if fp.port != 0 and fp.port != port:
                continue
            if proto == Protocol.SSL:
                if fp.ssl_support:
                    out.append(fp)
            elif fp.protocol == proto:
                out.append(fp)
        return out

    def all(self) -> List[ServiceFingerprint]:
        return self.fingerprints
