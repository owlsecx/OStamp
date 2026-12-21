

from __future__ import annotations
from .deps import Any, Dict, HAS_CRYPTO, Optional, _hashes, datetime, default_backend, x509

# ═══════════════════════════════════════════════════════════════
#   TLS INTELLIGENCE
# ═══════════════════════════════════════════════════════════════

class TLSIntelligence:
    @staticmethod
    def analyze_certificate(cert_der: bytes) -> Dict[str, Any]:
        info: Dict[str, Any] = {
            "subject": "", "issuer": "", "san": [],
            "not_before": None, "not_after": None,
            "version": 0, "serial": "",
            "signature_algorithm": "", "self_signed": False,
            "fingerprint": "", "days_remaining": None,
        }
        if not HAS_CRYPTO:
            return info
        try:
            cert = x509.load_der_x509_certificate(cert_der, default_backend())
            info["subject"]             = cert.subject.rfc4514_string()
            info["issuer"]              = cert.issuer.rfc4514_string()
            info["not_before"]          = cert.not_valid_before.isoformat()
            info["not_after"]           = cert.not_valid_after.isoformat()
            info["version"]             = cert.version.value
            info["serial"]              = str(cert.serial_number)
            info["signature_algorithm"] = cert.signature_algorithm_oid._name
            info["self_signed"]         = cert.subject == cert.issuer
            info["fingerprint"]         = cert.fingerprint(_hashes.SHA256()).hex()
            try:
                remaining = cert.not_valid_after - datetime.utcnow()
                info["days_remaining"] = remaining.days
            except Exception:
                pass
            try:
                san_ext = cert.extensions.get_extension_for_oid(
                    x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                info["san"] = [str(n) for n in san_ext.value]
            except Exception:
                pass
        except Exception:
            pass
        return info

    @staticmethod
    def guess_service_from_cert(tls_info: Dict) -> Optional[str]:
        subject = tls_info.get("subject", "").lower()
        san     = [s.lower() for s in tls_info.get("san", [])]
        text    = subject + " " + " ".join(san)
        indicators = {
            "Web Server":      ["http", "www", "web"],
            "Mail Server":     ["mail", "smtp", "imap", "pop"],
            "LDAP Directory":  ["ldap", "directory"],
            "VPN Gateway":     ["vpn", "openvpn"],
            "Database Server": ["sql", "database", "mysql", "postgres"],
            "FTP Server":      ["ftp"],
            "SSH Server":      ["ssh"],
        }
        for svc, kws in indicators.items():
            if any(kw in text for kw in kws):
                return svc
        return None
