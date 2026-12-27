import json
import os
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server


@pytest.fixture
def clock():
    return [1000.0]


@pytest.fixture
def base(clock):
    running = server.make_server(rooms=server.Rooms(clock=lambda: clock[0]))
    threading.Thread(target=running.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{running.server_address[1]}"
    running.shutdown()
    running.server_close()


def call(base, path, body=None, token=None):
    request = urllib.request.Request(
        base + path, data=None if body is None else json.dumps(body).encode()
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def test_a_message_reaches_only_the_other_person(base):
    _, room = call(base, "/rooms", {})
    _, helper = call(base, "/join", {"code": room["code"]})
    assert (
        call(base, "/messages", {"type": "offer", "sdp": "x"}, room["token"])[0] == 202
    )
    _, got = call(base, "/messages?after=0", token=helper["token"])
    assert got["messages"] == [{"type": "offer", "sdp": "x"}]
    _, mine = call(base, "/messages?after=0", token=room["token"])
    assert mine["messages"] == [{"type": "joined"}]


def test_nothing_is_read_or_sent_without_a_token(base):
    call(base, "/rooms", {})
    assert call(base, "/messages?after=0")[0] == 401
    assert call(base, "/messages", {"type": "offer"}, "made-up")[0] == 401


def test_a_code_takes_one_helper(base):
    _, room = call(base, "/rooms", {})
    assert call(base, "/join", {"code": room["code"]})[0] == 200
    assert call(base, "/join", {"code": room["code"]})[0] == 403


def test_guessing_is_stopped_after_five_wrong_codes(base):
    _, room = call(base, "/rooms", {})
    wrong = "000000" if room["code"] != "000000" else "000001"
    assert [call(base, "/join", {"code": wrong})[0] for _ in range(5)] == [403] * 5
    assert call(base, "/join", {"code": room["code"]})[0] == 429


def test_a_code_nobody_used_expires(base, clock):
    _, room = call(base, "/rooms", {})
    clock[0] += server.CODE_TTL + 1
    assert call(base, "/join", {"code": room["code"]})[0] == 403


def test_after_ending_the_leaver_is_out_and_the_other_side_is_told(base):
    _, room = call(base, "/rooms", {})
    _, helper = call(base, "/join", {"code": room["code"]})
    assert call(base, "/end", {}, room["token"])[0] == 202
    assert call(base, "/messages?after=0", token=room["token"])[0] == 401
    assert call(base, "/messages?after=0", token=helper["token"])[1]["messages"] == [
        {"type": "ended"}
    ]


def until(page, script, seconds=15):
    """page.wait_for_function needs eval, which the page's security policy refuses; page.evaluate does not."""
    for _ in range(int(seconds * 10)):
        if page.evaluate(script):
            return
        page.wait_for_timeout(100)
    raise AssertionError(f"never true: {script}")


def test_two_browsers_share_a_screen_and_point_at_it(base):
    sync_api = pytest.importorskip("playwright.sync_api")
    flags = [
        "--use-fake-ui-for-media-stream",
        "--use-fake-device-for-media-stream",
        "--auto-select-desktop-capture-source=Entire screen",
    ]
    with sync_api.sync_playwright() as play:
        browser = play.chromium.launch(args=flags)
        asker = browser.new_context().new_page()
        helper = browser.new_context().new_page()
        asker.goto(base)
        helper.goto(base)
        asker.click("#ask")
        until(asker, "document.querySelector('#code').textContent.length === 6")
        helper.fill("#joincode", asker.text_content("#code"))
        helper.click("#join")
        until(helper, "document.querySelector('#video').videoWidth > 0")
        first = helper.evaluate("document.querySelector('#video').currentTime")
        until(helper, f"document.querySelector('#video').currentTime > {first} + 0.5")
        sync_api.expect(helper.locator("#status")).to_have_text("Connected")
        box = helper.locator("#video").bounding_box()
        helper.wait_for_timeout(300)
        helper.mouse.click(
            box["x"] + box["width"] * 0.25, box["y"] + box["height"] * 0.75
        )
        sync_api.expect(asker.locator("#dot")).to_be_visible()
        left = asker.eval_on_selector("#dot", "d => parseFloat(d.style.left)")
        top = asker.eval_on_selector("#dot", "d => parseFloat(d.style.top)")
        assert abs(left - 25) < 2 and abs(top - 75) < 2
        if os.environ.get("HELPCALL_SHOT"):
            asker.screenshot(path=os.environ["HELPCALL_SHOT"], full_page=True)
        asker.click("#stop")
        sync_api.expect(helper.locator("#status")).to_have_text(
            "The other person ended the call"
        )
        browser.close()
