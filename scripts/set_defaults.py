#!/usr/bin/python3
"""Installer-only configuration of public endpoint; no secrets."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import grp

value = sys.argv[1]
if value and (not re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}", value)
              or not 1 <= int(value.rsplit(":", 1)[1]) <= 65535):
    raise SystemExit("Endpoint inválido; indica host:puerto (ej. vpn.example.com:51820)")
target = Path("/etc/mivpn/defaults.json")
fd, tmp = tempfile.mkstemp(dir=target.parent)
try:
    with os.fdopen(fd, "w") as f:
        os.fchown(f.fileno(), 0, grp.getgrnam("mivpn").gr_gid)
        os.fchmod(f.fileno(), 0o640)
        json.dump({"endpoint": value}, f)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, target)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
