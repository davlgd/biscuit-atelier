"""Local-only issuer and USB dashboard for one trusted operator."""

import argparse
from contextlib import ExitStack
import json
import re
import secrets
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "build/atelier"
ISSUER = OUT / "biscuit-auth-7.0.0/target/debug/issuer"
ADDRESS = "127.0.0.1:8765"
PUBLIC = ("read", "record", "open")
STATES = ("allow", "deny", "revoked", "invalid", "error", "storage", "sensor", "full")


def check_text(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[a-zA-Z0-9_-]{1,2048}={0,2}", value)
        or len(value) > 2048
    ):
        raise ValueError("invalid format")
    return value


def issue(request, cwd=OUT):
    if request["action"] != "issue":
        check_text(request.get("token"))
    data = json.dumps(request).encode()
    if len(data) > 8192:
        raise ValueError("too long")
    run = subprocess.run(
        [ISSUER], check=False, input=data, capture_output=True, timeout=6, cwd=cwd
    )
    if run.returncode:
        raise ValueError("issuer refused")
    return json.loads(run.stdout)


def connect(port):
    import serial

    usb = serial.Serial(port=None, baudrate=115200, timeout=0.25, write_timeout=2)
    usb.dtr = usb.rts = False
    usb.port = port
    usb.open()
    return usb


def call(link, op="info", token=""):
    if op in PUBLIC or op in ("revoke", "loop"):
        check_text(token)
    elif (op, token) not in (("info", ""), ("activity", ""), ("clear", "CLEAR")):
        raise ValueError("invalid command")
    nonce = secrets.token_hex(4)
    frame = f"\nA1 {nonce} {op} {token}\n".encode("ascii")
    if link.write(frame) != len(frame):
        raise OSError("incomplete frame")
    deadline = time.monotonic() + 6
    data = b""
    prefix = f"A1 {nonce} ".encode("ascii")
    while time.monotonic() < deadline:
        data += link.readline(512)
        if len(data) > (4109 if op == "activity" else 512):
            raise OSError("oversize response")
        if not data.endswith(b"\n"):
            continue
        row, data = data, b""
        if row.startswith(prefix):
            try:
                result = json.loads(row[len(prefix) :])
            except ValueError as exc:
                raise OSError("unknown outcome") from exc
            if not isinstance(result, dict):
                raise OSError("unknown outcome")
            valid = {
                "info": ("ready",),
                "activity": ("activity",),
                "clear": ("cleared", "storage"),
                "revoke": ("stored", "duplicate", "full", "storage", "invalid"),
            }
            if result.get("status") not in valid.get(op, STATES):
                raise OSError("unknown outcome")
            return result
    raise TimeoutError("unknown outcome")


def identity(link):
    name = call(link).get("station")
    if name not in ("A", "B"):
        raise OSError("unknown station")
    return name


def compare(first, second, token):
    if second is None:
        raise ValueError("two stations required")
    if not issue({"action": "inspect", "token": token})["sealed"]:
        raise ValueError("seal the copy first")
    rows = []
    for link in (first, second):
        result = call(link, "read", token)
        rows.append({k: result[k] for k in ("station", "alg", "status", "us", "stack", "heap")})
    if {r["station"] for r in rows} != {"A", "B"}:
        raise OSError("unexpected pair")
    return {"results": rows}


def transfer(token, settings):
    import segno

    sealed = issue({"action": "inspect", "token": token})
    if not sealed["sealed"]:
        raise ValueError("seal the copy first")
    network = json.loads(settings.read_text())

    def qr(text):
        return segno.make(text, micro=False, error="l", boost_error=False).png_data_uri(
            scale=5
        )

    return {
        **network,
        "wifi": qr(f"WIFI:T:WPA;S:{network['ssid']};P:{network['password']};;"),
        "url": qr("http://192.168.4.1/#" + sealed["share"]),
    }


class Dashboard(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, code, body=b"", mime="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        files = {
            "/": ("index.html", "text/html"),
            "/style.css": ("style.css", "text/css"),
            "/app.js": ("app.js", "text/javascript"),
        }
        if self.headers.get("Host") != ADDRESS or self.path not in files:
            return self.answer(404)
        name, mime = files[self.path]
        self.answer(200, (HERE / "web" / name).read_bytes(), mime)

    def do_POST(self):
        if (
            self.path != "/api"
            or self.headers.get("Host") != ADDRESS
            or self.headers.get("Origin") != f"http://{ADDRESS}"
            or self.headers.get("X-Atelier") != "1"
            or self.headers.get("Transfer-Encoding")
            or self.headers.get_content_type() != "application/json"
        ):
            return self.answer(403)
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 < n <= 8192:
                return self.answer(413)
            data = self.rfile.read(n)
            if len(data) != n:
                return self.answer(400)
            req = json.loads(data)
            action = req["action"]
            if not isinstance(action, str):
                raise TypeError
        except (KeyError, ValueError, TypeError, RecursionError):
            return self.answer(400)
        if not self.server.gate.acquire(blocking=False):
            return self.answer(409)
        try:
            if action in ("issue", "append", "inspect", "seal"):
                result = issue(req)
            elif action == "transfer":
                name = identity(self.server.link)
                result = transfer(req.get("token"), OUT / f"network-{name}.json")
            elif action == "compare":
                result = compare(self.server.link, self.server.peer, req.get("token"))
            else:
                result = call(self.server.link, action, req.get("token", ""))
                if action == "info":
                    result["paired"] = self.server.peer is not None
        except (ValueError, KeyError, TypeError, RecursionError):
            return self.answer(400)
        except (OSError, subprocess.SubprocessError):
            return self.answer(503)
        finally:
            self.server.gate.release()
        self.answer(200, json.dumps(result).encode(), "application/json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", required=True)
    parser.add_argument("--peer", help="second trusted USB port for paired reads only")
    args = parser.parse_args()
    with (
        ExitStack() as ports,
        connect(args.port) as link,
        ThreadingHTTPServer(("127.0.0.1", 8765), Dashboard) as server,
    ):
        server.peer = None
        if args.peer:
            if Path(args.peer).samefile(args.port):
                parser.error("two different ports required")
            server.peer = ports.enter_context(connect(args.peer))
            if identity(link) == identity(server.peer):
                parser.error("choose stations A and B")
        server.gate = Lock()
        server.link = link
        print(f"http://{ADDRESS}/")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
