#!/usr/bin/env python3
"""Drive a QEMU guest through its serial console, which QEMU exposes as a TCP port (`-serial tcp:127.0.0.1:PORT,server=on,wait=off`).

    c = Console(5001); c.login(); print(c.run("ip -br addr"))

`run` sends the command followed by an echo of a random marker with the exit status and reads until the marker comes back, so the
output belongs to that command and the status is real. Nothing here sleeps for a fixed time: every wait is a read with a deadline.
"""
from __future__ import annotations

import re
import secrets
import socket
import time


class ConsoleError(RuntimeError):
    pass


class Console:
    def __init__(self, port: int, host: str = "127.0.0.1", connect_timeout: float = 60.0):
        deadline = time.monotonic() + connect_timeout
        last = None
        while time.monotonic() < deadline:
            try:
                self.sock = socket.create_connection((host, port), timeout=2)
                break
            except OSError as e:
                last = e
                time.sleep(0.25)
        else:
            raise ConsoleError(f"no serial console on {host}:{port}: {last}")
        self.sock.settimeout(0.5)
        self.buf = ""

    def _read(self) -> str:
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            return ""
        except OSError as e:
            raise ConsoleError(f"console closed: {e}")
        return data.decode("utf-8", "replace")

    def expect(self, pattern: str, timeout: float = 120.0) -> str:
        """Read until the regex matches the unread text; return everything up to and including the match."""
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            m = rx.search(self.buf)
            if m:
                out, self.buf = self.buf[:m.end()], self.buf[m.end():]
                return out
            self.buf += self._read()
        raise ConsoleError(f"timed out after {timeout:.0f}s waiting for /{pattern}/; last text: {self.buf[-300:]!r}")

    def send(self, text: str) -> None:
        self.sock.sendall(text.encode())

    def login(self, user: str = "root", timeout: float = 180.0) -> None:
        # QEMU drops serial output that was printed before a client connected, so ask for a fresh prompt with a newline until one shows
        deadline = time.monotonic() + timeout
        while True:
            self.send("\n")
            try:
                self.expect(r"login: ", 2.0)
                break
            except ConsoleError:
                if time.monotonic() > deadline:
                    raise
        self.send(user + "\n")
        self.expect(r"~# ", 30)

    def run(self, cmd: str, timeout: float = 60.0) -> tuple:
        """-> (exit status, output text) of one shell command."""
        mark = secrets.token_hex(6)
        self.send(f"{cmd}; echo __END{mark}__$?__\n")
        out = self.expect(rf"__END{mark}__(\d+)__\r?\n", timeout)
        m = re.search(rf"__END{mark}__(\d+)__", out)
        body = out[:m.start()]
        echo = f"__END{mark}__$?__"      # the shell echoes the command line first; drop it with everything before it
        if echo in body:
            body = body.split(echo, 1)[1]
        text = body.replace("\r", "").strip("\n")
        return int(m.group(1)), text

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass
