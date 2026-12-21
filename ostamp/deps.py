

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ============================================================
#  Tool      : OStamp — Advanced Service & Application Fingerprinting Suite
#  Category  : ORecon | Debian-based OS Tool
#  Purpose   : Service detection · Banner grab · TLS intel · OS fingerprint
#  Developer : Khaled.S.Haddad
#  Website   : https://owlsec.org
#  Version   : v1.0
#  Year      : 2026
#
#  LEGAL NOTICE:
#  For EDUCATIONAL and AUTHORIZED security analysis ONLY.
#  Unauthorized scanning is illegal. Use responsibly.
# ============================================================
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import struct
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes as _hashes
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    x509 = None
    default_backend = None
    _hashes = None
