"""Tests for fortigate/lab/vswitch.py: the forwarding decision (no sockets) and one real run over TCP."""
from __future__ import annotations

import asyncio
import struct
import sys
from pathlib import Path

import pytest

import importlib.util
import os

TARGET = Path(os.environ.get("VSWITCH_PATH") or Path(__file__).resolve().parents[1] / "lab" / "vswitch.py")
_spec = importlib.util.spec_from_file_location("vswitch_under_test", TARGET)
vs = importlib.util.module_from_spec(_spec)
sys.modules["vswitch_under_test"] = vs   # dataclasses look the module up by name
_spec.loader.exec_module(vs)

A = bytes.fromhex("020000000001")
B = bytes.fromhex("020000000002")
C = bytes.fromhex("020000000003")
BCAST = b"\xff" * 6


def eth(dst, src, payload=b"x" * 50):
    return dst + src + b"\x08\x00" + payload


def make():
    return vs.Switch([vs.parse_port("cam:1:access:10"), vs.parse_port("rec:2:access:40"), vs.parse_port("cam2:3:access:10"),
                      vs.parse_port("trunk:4:trunk:10,40")])


def names(out):
    return sorted(n for n, _ in out)


def test_parse_port_access_and_trunk():
    p = vs.parse_port("cam:15011:access:10")
    assert (p.name, p.tcp, p.mode, p.access_vid) == ("cam", 15011, "access", 10)
    assert vs.parse_port("t:1:trunk:10,20").vlans == frozenset({10, 20})


@pytest.mark.parametrize("spec", ["cam:1:access", "cam:1:bridge:10", "cam:1:access:0", "cam:1:access:4095", "cam:1:access:10,20", "cam:1:trunk:"])
def test_parse_port_rejects_bad_specs(spec):
    with pytest.raises(ValueError):
        vs.parse_port(spec)


def test_a_broadcast_is_flooded_inside_its_vlan_only():
    sw = make()
    assert names(sw.forward("cam", eth(BCAST, A))) == ["cam2", "trunk"]


def test_a_broadcast_never_reaches_another_vlan_access_port():
    sw = make()
    assert "rec" not in names(sw.forward("cam", eth(BCAST, A)))


def test_unicast_goes_to_the_learned_port_only():
    sw = make()
    sw.forward("cam2", eth(BCAST, B))
    assert names(sw.forward("cam", eth(B, A))) == ["cam2"]


def test_unknown_unicast_is_flooded_in_the_vlan():
    assert names(make().forward("cam", eth(C, A))) == ["cam2", "trunk"]


def test_the_trunk_gets_the_frame_tagged_with_the_access_vlan():
    sw = make()
    out = dict(sw.forward("cam", eth(BCAST, A)))
    vid, plain = vs.split_tag(out["trunk"])
    assert vid == 10 and plain == eth(BCAST, A)


def test_an_access_port_gets_the_frame_untagged():
    sw = make()
    out = dict(sw.forward("trunk", vs.add_tag(eth(BCAST, A), 10)))
    assert out["cam"] == eth(BCAST, A)


def test_a_tagged_frame_on_the_trunk_stays_in_its_vlan():
    sw = make()
    assert names(sw.forward("trunk", vs.add_tag(eth(BCAST, A), 40))) == ["rec"]


def test_the_same_mac_in_two_vlans_is_learned_separately():
    sw = make()
    sw.forward("cam", eth(BCAST, A))
    sw.forward("rec", eth(BCAST, A))
    assert sw.table[(10, A)] == "cam" and sw.table[(40, A)] == "rec"


def test_a_tagged_frame_on_an_access_port_is_dropped():
    assert make().forward("cam", vs.add_tag(eth(BCAST, A), 10)) == []


def test_an_untagged_frame_on_the_trunk_is_dropped():
    assert make().forward("trunk", eth(BCAST, A)) == []


def test_a_vlan_the_trunk_does_not_carry_is_dropped():
    assert make().forward("trunk", vs.add_tag(eth(BCAST, A), 30)) == []


def test_a_vlan_the_trunk_does_not_carry_is_not_delivered_to_that_vlan():
    sw = vs.Switch([vs.parse_port("trunk:1:trunk:10,40"), vs.parse_port("other:2:access:30")])
    assert sw.forward("trunk", vs.add_tag(eth(BCAST, A), 30)) == []


def test_a_runt_frame_is_dropped():
    assert make().forward("cam", b"\x00" * 10) == []


def test_an_unknown_port_is_ignored():
    assert make().forward("nope", eth(BCAST, A)) == []


def test_a_frame_is_never_sent_back_to_its_own_port():
    sw = make()
    sw.forward("cam", eth(BCAST, A))
    assert sw.forward("cam", eth(A, B)) == []


def test_a_multicast_source_is_not_learned():
    sw = make()
    sw.forward("cam", eth(BCAST, b"\x01\x00\x5e\x00\x00\x01"))
    assert not sw.table


def test_a_mac_that_moves_is_relearned():
    sw = make()
    sw.forward("cam", eth(BCAST, A))
    sw.forward("cam2", eth(BCAST, A))
    assert sw.table[(10, A)] == "cam2"


def test_split_and_add_tag_round_trip():
    f = eth(A, B)
    assert vs.split_tag(vs.add_tag(f, 123)) == (123, f)


def test_priority_bits_are_masked_out_of_the_vlan_id():
    f = eth(A, B)
    tagged = f[:12] + vs.TPID + struct.pack("!H", (5 << 13) | 20) + f[12:]
    assert vs.split_tag(tagged)[0] == 20


def test_a_real_run_over_tcp_carries_frames_inside_a_vlan_and_not_across():
    async def scenario():
        import socket
        socks = [socket.socket() for _ in range(4)]
        for s in socks:
            s.bind(("127.0.0.1", 0))
        ports = [s.getsockname()[1] for s in socks]
        for s in socks:
            s.close()
        sw = vs.Switch([vs.parse_port(f"a:{ports[0]}:access:10"), vs.parse_port(f"b:{ports[1]}:access:10"),
                        vs.parse_port(f"c:{ports[2]}:access:40"), vs.parse_port(f"t:{ports[3]}:trunk:10,40")])
        server = asyncio.create_task(vs.Server(sw).run())
        await asyncio.sleep(0.2)
        conns = {}
        for name, p in zip("abct", ports):
            conns[name] = await asyncio.open_connection("127.0.0.1", p)
        await asyncio.sleep(0.2)
        frame = eth(BCAST, A)
        conns["a"][1].write(struct.pack("!I", len(frame)) + frame)
        await conns["a"][1].drain()
        got_b = await asyncio.wait_for(conns["b"][0].readexactly(4 + len(frame)), 2)
        got_t = await asyncio.wait_for(conns["t"][0].readexactly(4 + len(frame) + 4), 2)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(conns["c"][0].readexactly(4), 0.5)
        server.cancel()
        for r, w in conns.values():
            w.close()
        return got_b, got_t, frame

    got_b, got_t, frame = asyncio.run(scenario())
    assert got_b[4:] == frame
    assert vs.split_tag(got_t[4:]) == (10, frame)
