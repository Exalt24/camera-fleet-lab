"""Read the TCP SYN a client sends and say what kind of machine it came from.

Pure functions only, so every rule has a unit test: parse_frame() reads an Ethernet frame, initial_ttl() and
hops() undo the TTL decay, family() names the stack from the order of the TCP options, and contradictions()
compares that with what the client says about itself in an HTTP header.

sniff() is the only part that touches the machine: an AF_PACKET socket (Linux only, needs CAP_NET_RAW).
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

ETH_P_IP = 0x0800
ETH_P_8021Q = 0x8100
TH_SYN, TH_ACK = 0x02, 0x10

# Option kinds as they appear on the wire.
OPT_NAMES = {0: "EOL", 1: "NOP", 2: "MSS", 3: "WS", 4: "SACK", 8: "TS"}

# Option order of a SYN, by stack. The order is chosen by the kernel's source code and a browser cannot change it.
ORDER_TO_FAMILY = {
    ("MSS", "SACK", "TS", "NOP", "WS"): "linux",
    ("MSS", "NOP", "WS", "NOP", "NOP", "SACK"): "windows",
    ("MSS", "NOP", "WS", "NOP", "NOP", "TS", "SACK", "EOL"): "macos",
}
FAMILY_INITIAL_TTL = {"linux": 64, "macos": 64, "windows": 128}
COMMON_INITIAL_TTLS = (32, 64, 128, 255)


@dataclass(frozen=True)
class Syn:
    src: str
    dst: str
    sport: int
    dport: int
    ttl: int
    window: int
    df: bool
    mss: int | None
    wscale: int | None
    sack: bool
    timestamps: bool
    options: tuple[str, ...] = field(default_factory=tuple)


def parse_options(raw: bytes) -> tuple[tuple[str, ...], dict]:
    """Walk the TCP options. A length byte below 2 or past the end stops the walk instead of looping."""
    names: list[str] = []
    found: dict = {}
    i = 0
    while i < len(raw):
        kind = raw[i]
        if kind == 0:
            names.append("EOL")
            break
        if kind == 1:
            names.append("NOP")
            i += 1
            continue
        if i + 1 >= len(raw):
            break
        length = raw[i + 1]
        if length < 2 or i + length > len(raw):
            break
        body = raw[i + 2 : i + length]
        name = OPT_NAMES.get(kind, f"K{kind}")
        names.append(name)
        if kind == 2 and len(body) == 2:
            found["mss"] = struct.unpack("!H", body)[0]
        elif kind == 3 and len(body) == 1:
            found["wscale"] = body[0]
        elif kind == 4:
            found["sack"] = True
        elif kind == 8:
            found["timestamps"] = True
        i += length
    return tuple(names), found


def parse_frame(frame: bytes) -> Syn | None:
    """Return the Syn for an Ethernet frame holding an IPv4 TCP SYN (no ACK), else None."""
    if len(frame) < 14:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    if ethertype == ETH_P_8021Q:
        if len(frame) < 18:
            return None
        ethertype = struct.unpack("!H", frame[16:18])[0]
        offset = 18
    if ethertype != ETH_P_IP:
        return None
    ip = frame[offset:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ihl < 20 or len(ip) < ihl + 20 or ip[9] != 6:
        return None
    flags_frag = struct.unpack("!H", ip[6:8])[0]
    if flags_frag & 0x1FFF:
        return None  # not the first fragment, no TCP header here
    tcp = ip[ihl:]
    sport, dport, _seq, _ack, off_flags, window = struct.unpack("!HHIIHH", tcp[:16])
    flags = off_flags & 0x3F
    if not (flags & TH_SYN) or (flags & TH_ACK):
        return None
    header_len = (off_flags >> 12) * 4
    if header_len < 20 or len(tcp) < header_len:
        return None
    names, found = parse_options(tcp[20:header_len])
    return Syn(
        src=socket.inet_ntoa(ip[12:16]),
        dst=socket.inet_ntoa(ip[16:20]),
        sport=sport,
        dport=dport,
        ttl=ip[8],
        window=window,
        df=bool(flags_frag & 0x4000),
        mss=found.get("mss"),
        wscale=found.get("wscale"),
        sack=found.get("sack", False),
        timestamps=found.get("timestamps", False),
        options=names,
    )


def initial_ttl(observed: int) -> int:
    """The TTL the sender started from: the smallest common start value that is not below what arrived."""
    for start in COMMON_INITIAL_TTLS:
        if observed <= start:
            return start
    return 255


def hops(observed: int) -> int:
    return initial_ttl(observed) - observed


def family(syn: Syn) -> str:
    return ORDER_TO_FAMILY.get(syn.options, "unknown")


def ttl_matches_family(syn: Syn) -> bool | None:
    """None when the stack is unknown. False is the interesting answer: the options say one OS, the TTL another."""
    fam = family(syn)
    if fam == "unknown":
        return None
    return initial_ttl(syn.ttl) == FAMILY_INITIAL_TTL[fam]


def ua_family(user_agent: str) -> str:
    """What a User-Agent header claims. Android's string contains 'Linux' and an iPhone's says 'like Mac OS X', so both land right."""
    ua = user_agent.lower()
    if "windows" in ua:
        return "windows"
    if "macintosh" in ua or "mac os x" in ua:
        return "macos"
    if "linux" in ua or "x11" in ua:
        return "linux"
    return "unknown"


def contradictions(user_agent: str, syn: Syn) -> list[str]:
    """Reasons the wire and the header do not describe the same machine. An empty list means they agree or one is unknown."""
    found: list[str] = []
    claimed, wire = ua_family(user_agent), family(syn)
    if claimed != "unknown" and wire != "unknown" and claimed != wire:
        found.append(f"ua_{claimed}_wire_{wire}")
    if ttl_matches_family(syn) is False:
        found.append("ttl_does_not_match_options")
    return found


def describe(syn: Syn) -> dict:
    return {
        "family": family(syn),
        "initial_ttl": initial_ttl(syn.ttl),
        "hops": hops(syn.ttl),
        "window": syn.window,
        "mss": syn.mss,
        "wscale": syn.wscale,
        "options": ",".join(syn.options),
        "ttl_matches_options": ttl_matches_family(syn),
    }


def sniff(interface: str | None = None):
    """Yield a Syn for every SYN seen. Linux only: AF_PACKET gives the whole frame before the kernel's TCP stack."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    if interface:
        sock.bind((interface, 0))
    while True:
        frame, _addr = sock.recvfrom(65535)
        syn = parse_frame(frame)
        if syn is not None:
            yield syn
