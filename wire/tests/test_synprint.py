import socket
import struct
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import probe_server  # noqa: E402
import synprint  # noqa: E402

LINUX_OPTS = bytes([2, 4, 0x05, 0xB4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7])  # MSS 1460, SACK, TS, NOP, WS 7
WINDOWS_OPTS = bytes([2, 4, 0x05, 0xB4, 1, 3, 3, 8, 1, 1, 4, 2])  # MSS, NOP, WS 8, NOP, NOP, SACK
MAC_OPTS = bytes([2, 4, 0x05, 0xB4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 0])  # MSS NOP WS NOP NOP TS SACK EOL


def make_frame(opts=LINUX_OPTS, ttl=64, flags=0x02, ethertype=0x0800, vlan=False, frag=0x4000, proto=6, ihl_words=5,
               src="10.0.0.2", dst="10.0.0.1", sport=40000, dport=8080, window=64240):
    pad = (-len(opts)) % 4
    opts = opts + b"\x00" * pad
    tcp = struct.pack("!HHIIHHHH", sport, dport, 1, 0, ((5 + len(opts) // 4) << 12) | flags, window, 0, 0) + opts
    ip_header = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl_words, 0, 20 + len(tcp), 1, frag, ttl, proto, 0,
                            socket.inet_aton(src), socket.inet_aton(dst))
    ip_header += b"\x00" * ((ihl_words - 5) * 4)
    eth = b"\x00" * 12
    eth += struct.pack("!HHH", 0x8100, 5, ethertype) if vlan else struct.pack("!H", ethertype)
    return eth + ip_header + tcp


def test_a_linux_syn_is_read_field_by_field():
    syn = synprint.parse_frame(make_frame())
    assert (syn.src, syn.dst, syn.sport, syn.dport) == ("10.0.0.2", "10.0.0.1", 40000, 8080)
    assert (syn.ttl, syn.window, syn.df) == (64, 64240, True)
    assert (syn.mss, syn.wscale, syn.sack, syn.timestamps) == (1460, 7, True, True)
    assert syn.options == ("MSS", "SACK", "TS", "NOP", "WS")


def test_dont_fragment_bit_is_read_from_the_flags():
    assert synprint.parse_frame(make_frame(frag=0x0000)).df is False


@pytest.mark.parametrize("flags", [0x12, 0x10, 0x04, 0x11, 0x18, 0x00])
def test_only_a_bare_syn_counts(flags):
    assert synprint.parse_frame(make_frame(flags=flags)) is None


def test_a_syn_with_extra_flags_but_no_ack_still_counts():
    assert synprint.parse_frame(make_frame(flags=0x02 | 0x40)) is not None  # ECE


def test_non_ip_and_non_tcp_are_ignored():
    assert synprint.parse_frame(make_frame(ethertype=0x0806)) is None
    assert synprint.parse_frame(make_frame(proto=17)) is None


def test_a_vlan_tag_is_skipped():
    syn = synprint.parse_frame(make_frame(vlan=True))
    assert syn is not None and syn.sport == 40000


def test_a_later_fragment_has_no_tcp_header_to_read():
    assert synprint.parse_frame(make_frame(frag=0x0008)) is None


def test_ip_options_move_the_tcp_header():
    syn = synprint.parse_frame(make_frame(ihl_words=6))
    assert syn is not None and syn.dport == 8080 and syn.mss == 1460


@pytest.mark.parametrize("cut", [0, 5, 13, 14, 20, 33, 34, 40, 53])
def test_a_truncated_frame_never_raises(cut):
    frame = make_frame()
    assert synprint.parse_frame(frame[:cut]) is None or cut >= 54


def test_bad_option_lengths_stop_the_walk():
    assert synprint.parse_options(bytes([2, 1, 4, 2]))[0] == ()
    assert synprint.parse_options(bytes([2, 9, 0]))[0] == ()
    assert synprint.parse_options(bytes([1, 1, 2]))[0] == ("NOP", "NOP")
    assert synprint.parse_options(bytes([0, 2, 4, 5, 180]))[0] == ("EOL",)


def test_an_unknown_option_keeps_its_place_in_the_order():
    names, _ = synprint.parse_options(bytes([2, 4, 5, 180, 34, 4, 0, 0, 4, 2]))
    assert names == ("MSS", "K34", "SACK")


@pytest.mark.parametrize("observed", range(0, 256))
def test_initial_ttl_is_the_smallest_start_not_below_what_arrived(observed):
    start = synprint.initial_ttl(observed)
    assert start in (32, 64, 128, 255) and start >= observed
    assert not any(s >= observed and s < start for s in (32, 64, 128, 255))
    assert synprint.hops(observed) == start - observed


@pytest.mark.parametrize("opts,expected", [(LINUX_OPTS, "linux"), (WINDOWS_OPTS, "windows"), (MAC_OPTS, "macos"),
                                           (bytes([2, 4, 5, 180]), "unknown")])
def test_stack_is_named_from_the_option_order(opts, expected):
    assert synprint.family(synprint.parse_frame(make_frame(opts=opts))) == expected


@pytest.mark.parametrize("opts,ttl,expected", [(LINUX_OPTS, 64, True), (LINUX_OPTS, 55, True), (LINUX_OPTS, 128, False),
                                               (WINDOWS_OPTS, 128, True), (WINDOWS_OPTS, 64, False), (MAC_OPTS, 60, True),
                                               (bytes([2, 4, 5, 180]), 64, None)])
def test_ttl_is_checked_against_the_stack(opts, ttl, expected):
    assert synprint.ttl_matches_family(synprint.parse_frame(make_frame(opts=opts, ttl=ttl))) is expected


@pytest.mark.parametrize("ua,expected", [
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131", "windows"),
    ("Mozilla/5.0 (X11; Linux x86_64) Chrome/131", "linux"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605", "macos"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari", "macos"),
    ("Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131 Mobile", "linux"),
    ("curl/8.5.0", "unknown"),
    ("", "unknown"),
])
def test_what_a_user_agent_claims(ua, expected):
    assert synprint.ua_family(ua) == expected


def test_contradictions_name_the_disagreement():
    linux_syn = synprint.parse_frame(make_frame())
    assert synprint.contradictions("Mozilla/5.0 (Windows NT 10.0)", linux_syn) == ["ua_windows_wire_linux"]
    assert synprint.contradictions("Mozilla/5.0 (X11; Linux x86_64)", linux_syn) == []
    assert synprint.contradictions("curl/8.5.0", linux_syn) == []
    odd_ttl = synprint.parse_frame(make_frame(ttl=120))
    assert synprint.contradictions("Mozilla/5.0 (X11; Linux x86_64)", odd_ttl) == ["ttl_does_not_match_options"]
    unknown = synprint.parse_frame(make_frame(opts=bytes([2, 4, 5, 180])))
    assert synprint.contradictions("Mozilla/5.0 (Windows NT 10.0)", unknown) == []


def test_describe_is_plain_data():
    d = synprint.describe(synprint.parse_frame(make_frame(ttl=60)))
    assert d == {"family": "linux", "initial_ttl": 64, "hops": 4, "window": 64240, "mss": 1460, "wscale": 7,
                 "options": "MSS,SACK,TS,NOP,WS", "ttl_matches_options": True}


def test_the_syn_table_keeps_the_latest_and_drops_the_oldest():
    table = probe_server.SynTable(limit=3)
    for port in range(40000, 40005):
        table.add(synprint.parse_frame(make_frame(sport=port)))
    assert table.get("10.0.0.2", 40000, wait=0) is None
    assert table.get("10.0.0.2", 40001, wait=0) is None
    assert table.get("10.0.0.2", 40002, wait=0).sport == 40002
    assert table.get("10.0.0.2", 40004, wait=0).sport == 40004
    table.add(synprint.parse_frame(make_frame(sport=40002, ttl=50)))
    assert table.get("10.0.0.2", 40002, wait=0).ttl == 50
    table.add(synprint.parse_frame(make_frame(sport=40009)))
    assert table.get("10.0.0.2", 40003, wait=0) is None  # 40002 was just refreshed, so 40003 went first


def test_the_table_waits_for_a_syn_that_is_a_moment_late():
    table = probe_server.SynTable()
    threading.Timer(0.05, lambda: table.add(synprint.parse_frame(make_frame(sport=41000)))).start()
    assert table.get("10.0.0.2", 41000, wait=2.0) is not None


def test_a_request_with_no_syn_says_so():
    body = probe_server.answer(probe_server.SynTable(), ("10.9.9.9", 1234), "curl/8", 8080, wait=0)
    assert body["wire"] is None
    assert body["contradictions"] == ["no_syn_seen"]


def test_answer_reports_wire_and_contradiction():
    table = probe_server.SynTable()
    table.add(synprint.parse_frame(make_frame(sport=42000)))
    body = probe_server.answer(table, ("10.0.0.2", 42000), "Mozilla/5.0 (Windows NT 10.0)", 8080)
    assert body["wire"]["family"] == "linux"
    assert body["contradictions"] == ["ua_windows_wire_linux"]
    assert body["ua_family"] == "windows"
