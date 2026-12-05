"""A small HTTP server that answers each request with what the wire said about the client's own SYN.

One thread sniffs SYNs with AF_PACKET (synprint.sniff) and keeps the latest per (client address, client port). The HTTP
handler looks the request's peer up in that table and compares the family the TCP options show with the family the
User-Agent claims. That is the whole idea: a header is chosen by the client, the SYN is chosen by its kernel.

    python3 probe_server.py --iface sv0 --port 8080
"""
from __future__ import annotations

import argparse
import json
import threading
import time
from collections import OrderedDict
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import browser_checks
import synprint

TABLE_LIMIT = 4096
MAX_REPORT_BYTES = 64 * 1024
COLLECTOR_JS = Path(__file__).resolve().parent / "collector" / "collector.js"
PROBE_PAGE = (b"<!doctype html><meta charset=utf-8><title>probe</title><pre id=out>collecting</pre>"
              b"<script type=module src=/collector.js></script>")


class SynTable:
    """Latest SYN per (src, sport), oldest dropped first so a long run cannot grow it without bound."""

    def __init__(self, limit: int = TABLE_LIMIT):
        self._limit = limit
        self._rows: OrderedDict[tuple[str, int], synprint.Syn] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, syn: synprint.Syn) -> None:
        key = (syn.src, syn.sport)
        with self._lock:
            self._rows.pop(key, None)
            self._rows[key] = syn
            while len(self._rows) > self._limit:
                self._rows.popitem(last=False)

    def get(self, src: str, sport: int, wait: float = 0.5) -> synprint.Syn | None:
        """The SYN usually arrived before the request, but the sniffer thread may be a moment behind: wait briefly."""
        deadline = time.monotonic() + wait
        while True:
            with self._lock:
                syn = self._rows.get((src, sport))
            if syn is not None or time.monotonic() >= deadline:
                return syn
            time.sleep(0.01)


class StubTable:
    """A test double: every connection looks like one fixed stack, so the browser checks can run where AF_PACKET does not exist."""

    def __init__(self, fam: str):
        options = next(o for o, f in synprint.ORDER_TO_FAMILY.items() if f == fam)
        self._fam, self._options = fam, options

    def get(self, src: str, sport: int, wait: float = 0.5) -> synprint.Syn:
        return synprint.Syn(src=src, dst="127.0.0.1", sport=sport, dport=0, ttl=synprint.FAMILY_INITIAL_TTL[self._fam] - 1,
                            window=64240, df=True, mss=1460, wscale=7, sack=True, timestamps=True, options=self._options)


def answer(table: SynTable, peer: tuple[str, int], user_agent: str, dport: int, wait: float = 0.5) -> dict:
    syn = table.get(peer[0], peer[1], wait)
    body = {"client": peer[0], "client_port": peer[1], "user_agent": user_agent, "ua_family": synprint.ua_family(user_agent)}
    if syn is None:
        body["wire"] = None
        body["contradictions"] = ["no_syn_seen"]
        return body
    body["wire"] = synprint.describe(syn)
    body["contradictions"] = synprint.contradictions(user_agent, syn)
    return body


def answer_collect(table: SynTable, peer: tuple[str, int], user_agent: str, report: dict, dport: int, wait: float = 0.5) -> dict:
    """The header and wire answer, plus what the page itself reported and where it disagrees."""
    body = answer(table, peer, user_agent, dport, wait)
    wire_family = (body["wire"] or {}).get("family", "unknown")
    body["browser"] = {k: report.get(k) for k in ("platform", "uaDataPlatform", "webgl", "webgpu", "wasm", "hardwareConcurrency", "timezone")}
    body["browser_contradictions"] = browser_checks.contradictions(report, body["ua_family"], wire_family)
    body["contradictions"] = body["contradictions"] + body["browser_contradictions"]
    return body


def make_handler(table: SynTable, port: int):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, content_type: str, payload: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):  # noqa: N802
            if self.path != "/collect":
                return self._send(404, "text/plain", b"not found")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_REPORT_BYTES:
                return self._send(400, "application/json", b'{"error": "report size"}')
            try:
                report = json.loads(self.rfile.read(length))
            except ValueError:
                return self._send(400, "application/json", b'{"error": "not json"}')
            if not isinstance(report, dict):
                return self._send(400, "application/json", b'{"error": "report must be an object"}')
            body = answer_collect(table, self.client_address, self.headers.get("User-Agent", ""), report, port)
            self._send(200, "application/json", json.dumps(body).encode())

        def do_GET(self):  # noqa: N802 (name fixed by the base class)
            if self.path == "/probe":
                return self._send(200, "text/html; charset=utf-8", PROBE_PAGE)
            if self.path == "/collector.js":
                return self._send(200, "text/javascript", COLLECTOR_JS.read_bytes())
            payload = json.dumps(answer(table, self.client_address, self.headers.get("User-Agent", ""), port)).encode()
            self._send(200, "application/json", payload)

        def log_message(self, *_):
            pass

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--stub-wire", choices=sorted(synprint.FAMILY_INITIAL_TTL), help="test only: pretend every SYN came from this stack and do not sniff")
    args = parser.parse_args()
    if args.stub_wire:
        ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(StubTable(args.stub_wire), args.port)).serve_forever()
        return
    if not args.iface:
        parser.error("--iface is required unless --stub-wire is given")
    table = SynTable()

    def run_sniffer():
        for syn in synprint.sniff(args.iface):
            if syn.dport == args.port:
                table.add(syn)

    threading.Thread(target=run_sniffer, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", args.port), make_handler(table, args.port)).serve_forever()


if __name__ == "__main__":
    main()
