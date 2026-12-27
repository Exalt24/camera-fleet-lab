"""Pairs two browsers for a help call and relays their WebRTC setup messages.

The screen and voice never pass through this server: the two browsers connect to each other.
One person asks for help and gets a six digit code, one helper joins with it.

    python helpcall/server.py            # http://127.0.0.1:8200/
"""

import argparse
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

STATIC = Path(__file__).parent / "static"
PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
CODE_TTL = 600  # seconds a code waits for a helper
WRONG_LIMIT = 5  # wrong codes one address may send inside CODE_TTL
MAX_BODY = 64_000
POLL_SECONDS = 20


class Refused(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status, self.reason = status, reason


class Rooms:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.changed = threading.Condition()
        self.rooms = {}  # code -> {"made": t, "helper": bool, "inbox": {role: [message]}}
        self.tokens = {}  # token -> (code, role)
        self.wrong = {}  # client address -> [times of wrong codes]

    def _drop_stale(self):
        now = self.clock()
        for code, room in list(self.rooms.items()):
            if not room["helper"] and now - room["made"] > CODE_TTL:
                del self.rooms[code]

    def _token(self, code, role):
        token = secrets.token_urlsafe(32)
        self.tokens[token] = (code, role)
        return token

    def open(self):
        with self.changed:
            self._drop_stale()
            code = f"{secrets.randbelow(1_000_000):06d}"
            while code in self.rooms:
                code = f"{secrets.randbelow(1_000_000):06d}"
            self.rooms[code] = {
                "made": self.clock(),
                "helper": False,
                "inbox": {"asker": [], "helper": []},
            }
            return code, self._token(code, "asker")

    def join(self, code, client):
        with self.changed:
            self._drop_stale()
            now = self.clock()
            recent = [t for t in self.wrong.get(client, []) if now - t <= CODE_TTL]
            if len(recent) >= WRONG_LIMIT:
                raise Refused(429, "too many wrong codes, wait ten minutes")
            room = self.rooms.get(code)
            if room is None or room["helper"]:
                self.wrong[client] = recent + [now]
                raise Refused(403, "that code does not work")
            room["helper"] = True
            room["inbox"]["asker"].append({"type": "joined"})
            self.changed.notify_all()
            return self._token(code, "helper")

    def _who(self, token):
        code, role = self.tokens.get(token, (None, None))
        if code not in self.rooms:
            raise Refused(401, "not part of a call")
        return code, role

    def send(self, token, message):
        with self.changed:
            code, role = self._who(token)
            other = "helper" if role == "asker" else "asker"
            self.rooms[code]["inbox"][other].append(message)
            self.changed.notify_all()

    def receive(self, token, after, wait=POLL_SECONDS):
        deadline = time.monotonic() + wait
        with self.changed:
            while True:
                code, role = self._who(token)
                inbox = self.rooms[code]["inbox"][role]
                left = deadline - time.monotonic()
                if len(inbox) > after or left <= 0:
                    return inbox[after:], len(inbox)
                self.changed.wait(left)

    def end(self, token):
        with self.changed:
            code, role = self._who(token)
            other = "helper" if role == "asker" else "asker"
            self.rooms[code]["inbox"][other].append({"type": "ended"})
            # the other side still has to read "ended", so only the leaver's token goes now
            del self.tokens[token]
            self.rooms[code]["helper"] = True  # the code can never be joined again
            self.changed.notify_all()


def make_server(port=0, rooms=None):
    rooms = rooms or Rooms()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, status, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'",
            )
            self.end_headers()
            self.wfile.write(data)

        def _token(self):
            return self.headers.get("Authorization", "").removeprefix("Bearer ")

        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise Refused(413, "too large")
            try:
                value = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                raise Refused(400, "not JSON") from None
            if not isinstance(value, dict):
                raise Refused(400, "not an object")
            return value

        def do_GET(self):
            url = urlsplit(self.path)
            try:
                if url.path in PAGES:
                    name, kind = PAGES[url.path]
                    return self._reply(200, (STATIC / name).read_bytes(), kind)
                if url.path == "/messages":
                    after = int(parse_qs(url.query).get("after", ["0"])[0])
                    messages, following = rooms.receive(self._token(), max(after, 0))
                    return self._reply(200, {"messages": messages, "next": following})
                self._reply(404, {"error": "not found"})
            except Refused as refused:
                self._reply(refused.status, {"error": refused.reason})
            except ValueError:
                self._reply(400, {"error": "bad request"})

        def do_POST(self):
            try:
                body = self._body()
                if self.path == "/rooms":
                    code, token = rooms.open()
                    return self._reply(201, {"code": code, "token": token})
                if self.path == "/join":
                    return self._reply(
                        200,
                        {
                            "token": rooms.join(
                                str(body.get("code", "")), self.client_address[0]
                            )
                        },
                    )
                if self.path == "/messages":
                    if body.get("type") not in ("offer", "answer", "candidate"):
                        raise Refused(400, "unknown message type")
                    rooms.send(self._token(), body)
                    return self._reply(202, {})
                if self.path == "/end":
                    rooms.end(self._token())
                    return self._reply(202, {})
                self._reply(404, {"error": "not found"})
            except Refused as refused:
                self._reply(refused.status, {"error": refused.reason})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8200)
    server = make_server(parser.parse_args().port)
    print(f"help call on http://127.0.0.1:{server.server_address[1]}/")
    server.serve_forever()
