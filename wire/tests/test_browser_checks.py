import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import browser_checks  # noqa: E402
import probe_server  # noqa: E402

GOOD_WASM = {"ok": True, "simd": True, "sumOk": True, "sumMs": 1.2}


def report(**over):
    base = {"platform": "Win32", "uaDataPlatform": "Windows", "webgl": {"renderer": "ANGLE (NVIDIA GeForce RTX 3060)"},
            "webgpu": {"available": True, "fallback": False}, "wasm": GOOD_WASM}
    base.update(over)
    return base


@pytest.mark.parametrize("platform,family", [
    ("Win32", "windows"), ("Windows", "windows"), ("MacIntel", "macos"), ("macOS", "macos"), ("iPhone", "macos"),
    ("Linux x86_64", "linux"), ("Linux armv8l", "linux"), ("Android", "linux"), ("", "unknown"), ("PlayStation", "unknown"),
])
def test_platform_family(platform, family):
    assert browser_checks.platform_family(platform) == family


def test_user_agent_data_platform_wins_over_navigator_platform():
    assert browser_checks.report_platform({"uaDataPlatform": "macOS", "platform": "Win32"}) == "macos"
    assert browser_checks.report_platform({"uaDataPlatform": None, "platform": "Win32"}) == "windows"
    assert browser_checks.report_platform({}) == "unknown"


def test_a_consistent_windows_visitor_has_no_contradiction():
    assert browser_checks.contradictions(report(), "windows", "windows") == []


def test_platform_against_wire():
    assert browser_checks.contradictions(report(), "windows", "linux") == ["platform_windows_wire_linux"]


def test_platform_against_user_agent():
    assert browser_checks.contradictions(report(), "macos", "windows") == ["platform_windows_ua_macos"]


def test_unknown_sides_are_not_contradictions():
    assert browser_checks.contradictions(report(), "unknown", "unknown") == []
    assert browser_checks.contradictions(report(platform="", uaDataPlatform=None), "windows", "linux") == []


@pytest.mark.parametrize("renderer", ["Google SwiftShader", "llvmpipe (LLVM 15.0.7, 256 bits)", "Microsoft Basic Render Driver"])
def test_a_software_gpu_on_a_desktop_that_says_it_is_windows(renderer):
    assert browser_checks.contradictions(report(webgl={"renderer": renderer}), "windows", "windows") == ["software_gpu_on_desktop"]


def test_a_software_gpu_on_linux_is_not_flagged():
    linux = report(platform="Linux x86_64", uaDataPlatform="Linux", webgl={"renderer": "llvmpipe"})
    assert browser_checks.contradictions(linux, "linux", "linux") == []


def test_a_missing_renderer_is_not_a_software_gpu():
    assert browser_checks.contradictions(report(webgl={"renderer": None}), "windows", "windows") == []
    assert browser_checks.contradictions(report(webgl=None), "windows", "windows") == []


def test_webgpu_fallback_adapter():
    r = report(webgpu={"available": True, "fallback": True})
    assert browser_checks.contradictions(r, "windows", "windows") == ["webgpu_software_adapter"]


def test_no_webgpu_is_not_a_contradiction_on_its_own():
    assert browser_checks.contradictions(report(webgpu={"available": False}), "windows", "windows") == []


@pytest.mark.parametrize("wasm", [None, {}, {"ok": False}, {"ok": "yes"}])
def test_wasm_that_did_not_run(wasm):
    assert browser_checks.contradictions(report(wasm=wasm), "windows", "windows") == ["wasm_did_not_run"]


def serve(fam):
    server = ThreadingHTTPServer(("127.0.0.1", 0), probe_server.make_handler(probe_server.StubTable(fam), 0))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def post(url, data, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"):
    request = urllib.request.Request(url + "/collect", data=data, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": ua})
    return urllib.request.urlopen(request)


def test_collect_joins_the_report_to_the_wire_and_the_header():
    server, url = serve("linux")
    try:
        body = json.load(post(url, json.dumps(report()).encode()))
    finally:
        server.shutdown()
    assert body["wire"]["family"] == "linux"
    assert body["ua_family"] == "windows"
    assert body["browser_contradictions"] == ["platform_windows_wire_linux"]
    assert body["contradictions"] == ["ua_windows_wire_linux", "platform_windows_wire_linux"]
    assert body["browser"]["wasm"] == GOOD_WASM


def test_collect_with_no_syn_says_so_and_still_checks_the_page():
    body = probe_server.answer_collect(probe_server.SynTable(), ("10.9.9.9", 1), "Mozilla/5.0 (Windows NT 10.0)", report(wasm=None), 8080, wait=0)
    assert body["wire"] is None
    assert body["contradictions"] == ["no_syn_seen", "wasm_did_not_run"]


@pytest.mark.parametrize("data,status", [(b"not json", 400), (b"[1, 2]", 400), (b"", 400), (json.dumps({"pad": "x" * probe_server.MAX_REPORT_BYTES}).encode(), 400)])
def test_collect_refuses_a_bad_body(data, status):
    server, url = serve("linux")
    try:
        with pytest.raises(urllib.error.HTTPError) as caught:
            post(url, data)
    finally:
        server.shutdown()
    assert caught.value.code == status


def test_the_page_and_the_script_are_served_and_unknown_posts_are_404():
    server, url = serve("linux")
    try:
        assert b"/collector.js" in urllib.request.urlopen(url + "/probe").read()
        assert b"probeWasm" in urllib.request.urlopen(url + "/collector.js").read()
        request = urllib.request.Request(url + "/elsewhere", data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request)
        assert caught.value.code == 404
    finally:
        server.shutdown()
