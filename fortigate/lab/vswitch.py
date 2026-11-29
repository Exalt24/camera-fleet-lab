#!/usr/bin/env python3
"""A small VLAN-aware learning switch for QEMU guests, in pure Python, with no tap device and no administrator rights.

QEMU's `-netdev stream` (and `-netdev socket`) carry Ethernet frames over TCP, each frame behind a 4 byte big-endian length. This
program is the other end of those connections: one TCP listener per switch port, access ports (untagged frames, one VLAN) and
trunk ports (802.1Q tagged frames, a list of VLANs). Frames are learned per (VLAN, source MAC), unknown or broadcast destinations
are flooded inside their VLAN only, and a frame never crosses from one VLAN to another here: crossing is the firewall's job.

    python vswitch.py --port trunk:15003:trunk:10,20,30,40 --port cam:15011:access:10 --port wan:15002:access:900

The forwarding decision is the pure function `Switch.forward`, so it is tested without sockets (tests/test_vswitch.py).
"""
from __future__ import annotations

import argparse
import asyncio
import struct
import sys
from dataclasses import dataclass, field

TPID = b"\x81\x00"
MAX_FRAME = 65535


@dataclass
class Port:
    name: str
    mode: str                      # "access" or "trunk"
    vlans: frozenset               # access: exactly one VLAN; trunk: the VLANs it carries
    tcp: int = 0

    @property
    def access_vid(self) -> int:
        return next(iter(self.vlans))


def parse_port(spec: str) -> Port:
    """name:tcpport:access:VID  or  name:tcpport:trunk:VID,VID,..."""
    parts = spec.split(":")
    if len(parts) != 4 or parts[2] not in ("access", "trunk"):
        raise ValueError(f"bad port spec {spec!r}: expected name:tcpport:access|trunk:vlans")
    name, tcp, mode, vl = parts
    vlans = frozenset(int(v) for v in vl.split(",") if v)
    if not vlans or any(not 1 <= v <= 4094 for v in vlans):
        raise ValueError(f"bad VLAN list in {spec!r}: ids run 1 to 4094")
    if mode == "access" and len(vlans) != 1:
        raise ValueError(f"an access port carries exactly one VLAN: {spec!r}")
    return Port(name, mode, vlans, int(tcp))


def split_tag(frame: bytes):
    """-> (vid or None, untagged frame). A tagged frame has the 802.1Q TPID after the two MAC addresses."""
    if len(frame) >= 18 and frame[12:14] == TPID:
        tci = struct.unpack("!H", frame[14:16])[0]
        return tci & 0x0FFF, frame[:12] + frame[16:]
    return None, frame


def add_tag(frame: bytes, vid: int) -> bytes:
    return frame[:12] + TPID + struct.pack("!H", vid & 0x0FFF) + frame[12:]


class Switch:
    def __init__(self, ports: list):
        self.ports = {p.name: p for p in ports}
        self.table: dict = {}        # (vid, mac bytes) -> port name

    def forward(self, in_port: str, frame: bytes) -> list:
        """Return [(port name, frame bytes to send)]. Runt frames, frames with the wrong tag for the port and VLANs the port does
        not carry produce an empty list."""
        port = self.ports.get(in_port)
        if port is None or len(frame) < 14:
            return []
        tag, plain = split_tag(frame)
        if port.mode == "access":
            if tag not in (None, 0):
                return []            # an access port takes untagged frames only
            vid = port.access_vid
        else:
            if tag is None or tag not in port.vlans:
                return []            # no native VLAN: an untagged or foreign frame on a trunk is dropped
            vid = tag
        dst, src = plain[0:6], plain[6:12]
        if not (src[0] & 1):
            self.table[(vid, src)] = in_port
        out_names = []
        known = self.table.get((vid, dst)) if not (dst[0] & 1) else None
        if known is not None and known != in_port and vid in self.ports[known].vlans:
            out_names = [known]
        elif known is None:
            out_names = [n for n, p in self.ports.items() if n != in_port and vid in p.vlans]
        out = []
        for n in out_names:
            p = self.ports[n]
            out.append((n, plain if p.mode == "access" else add_tag(plain, vid)))
        return out


class Server:
    def __init__(self, switch: Switch, log=None):
        self.switch = switch
        self.writers: dict = {}
        self.log = log or (lambda msg: None)

    async def handle(self, name: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        old = self.writers.get(name)
        if old is not None:
            old.close()
        self.writers[name] = writer
        self.log(f"port {name} connected")
        try:
            while True:
                head = await reader.readexactly(4)
                (n,) = struct.unpack("!I", head)
                if n == 0 or n > MAX_FRAME:
                    break
                frame = await reader.readexactly(n)
                for out_name, data in self.switch.forward(name, frame):
                    w = self.writers.get(out_name)
                    if w is not None and not w.is_closing():
                        w.write(struct.pack("!I", len(data)) + data)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            if self.writers.get(name) is writer:
                del self.writers[name]
            writer.close()
            self.log(f"port {name} disconnected")

    async def run(self, host: str = "127.0.0.1"):
        servers = []
        for p in self.switch.ports.values():
            servers.append(await asyncio.start_server(lambda r, w, n=p.name: self.handle(n, r, w), host, p.tcp))
        self.log("switch up: " + ", ".join(f"{p.name}:{p.tcp}:{p.mode}:{','.join(map(str, sorted(p.vlans)))}" for p in self.switch.ports.values()))
        await asyncio.gather(*(s.serve_forever() for s in servers))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", action="append", required=True, help="name:tcpport:access:VID or name:tcpport:trunk:VID,VID")
    args = ap.parse_args(argv)
    ports = [parse_port(s) for s in args.port]
    if len({p.name for p in ports}) != len(ports) or len({p.tcp for p in ports}) != len(ports):
        print("port names and TCP ports must be unique", file=sys.stderr)
        return 2
    try:
        asyncio.run(Server(Switch(ports), log=lambda m: print(m, flush=True)).run())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
