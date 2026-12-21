"""Generate demo Wi-Fi settings inside the ignored build directory."""

import hashlib
import json
import os
import re
import secrets
import sys
from pathlib import Path

out = Path(__file__).resolve().parents[2] / "build/atelier"
station = sys.argv[1]
if station not in ("A", "B"):
    raise SystemExit("choose A or B")
os.umask(0o077)
prefix = hashlib.sha256((out / "public.bin").read_bytes()).hexdigest()[:6]
path = out / f"network-{station}.json"
ssid = f"Biscuit-{station}-{prefix}"
password = (
    json.loads(path.read_text())["password"] if path.exists() else secrets.token_hex(12)
)
if not re.fullmatch("[a-f0-9]{24}", password):
    raise SystemExit("invalid network config")
path.write_text(json.dumps({"ssid": ssid, "password": password}))
(out / "network.h").write_text(
    f'#define STATION_NAME "{station}"\n#define NETWORK "{ssid}"\n#define PASSWORD "{password}"\n'
)
