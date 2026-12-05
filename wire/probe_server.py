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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import synprint

TABLE_LIMIT = 4096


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


def make_handler(table: SynTable, port: int):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (name fixed by the base class)
            payload = json.dumps(answer(table, self.client_address, self.headers.get("User-Agent", ""), port)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", required=True)
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    table = SynTable()

    def run_sniffer():
        for syn in synprint.sniff(args.iface):
            if syn.dport == args.port:
                table.add(syn)

    threading.Thread(target=run_sniffer, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", args.port), make_handler(table, args.port)).serve_forever()


if __name__ == "__main__":
    main()
