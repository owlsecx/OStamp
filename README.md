<h1 align="center">🦉 OStamp</h1>

<p align="center"><b>Advanced Service & Application Fingerprinting Suite</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OStamp/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OStamp is an advanced service and application fingerprinting suite for reconnaissance that combines port scanning, banner grabbing, TLS intelligence and OS fingerprinting. It uses an asynchronous engine with configurable concurrency, protocol-aware probes, and optional TLS certificate inspection via the cryptography library. Results can be exported for later analysis, and it is intended strictly for authorized assessment.

---

## ✨ Features

- Service detection and protocol-aware banner grabbing across a configurable port range
- TLS/SSL detection with X.509 certificate inspection when the cryptography library is present
- Operating-system hints from what the services say themselves; TCP and optional UDP scanning
- Comparison with an earlier scan: opened and closed ports, other services, versions, certificates
- High concurrency (default 150) with per-connection, UDP and probe timeouts
- Filtered-port reporting, probe-packet control and colour toggle for piped output
- Export to JSON, CSV, TXT and a self-contained HTML page

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**; the `cryptography` package is optional (TLS certificate inspection degrades gracefully without it)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OStamp.git
cd OStamp
pip install .          # installs the `OStamp` command
# or run it without installing:
python3 -m ostamp
```

## 🚀 Usage

```bash
OStamp                                   # interactive menu
OStamp 10.0.0.5 -p 1-1024 --banner --ssl
OStamp 192.168.1.10 -p 22,80,443 -u --udp-timeout 3
OStamp 10.0.0.0/24 --ssl -o monday.json
OStamp 10.0.0.0/24 --ssl --baseline monday.json      # exit code 3 when something changed
OStamp --compare monday.json friday.json -o changes.html
OStamp --self-test

# without installing:
python3 -m ostamp --self-test
```

## 🗂️ Project layout

A Python package (`ostamp/`): `cli`, `compare`, `constants`, `deps`, `engine`, `entry_point`, `fingerprints`, `help`, `helpers`, `htmlkit`, `menu`, `models`, `modules`, `probes`, `report`, `tls`, `udp`, `ui`, `waiting`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OStamp/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
