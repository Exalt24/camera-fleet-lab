"""Run with: python -m unittest discover -s netops"""
import json
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import inventory

SEEN = []


class StandIn(BaseHTTPRequestHandler):
    throttled = False

    def log_message(self, *args):
        pass

    def reply(self, status, body, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        base = f"http://127.0.0.1:{self.server.server_port}"
        if url.path == "/organizations/7/devices/statuses":
            if self.headers["Authorization"] != "Bearer mk":
                return self.reply(401, {})
            if not StandIn.throttled:
                StandIn.throttled = True
                return self.reply(429, {}, [("Retry-After", "2")])
            if "startingAfter" not in query:
                link = f"<{base}{url.path}?startingAfter=A>; rel=next"
                return self.reply(200, [{"name": "sw-1", "serial": "A", "status": "online"}], [("Link", link)])
            return self.reply(200, [{"name": "", "serial": "B", "status": "offline"}])
        if url.path == "/organizations/8/devices/statuses":
            return self.reply(200, [], [("Link", "<http://elsewhere.example/x>; rel=next")])
        if url.path == "/v1/devices":
            if self.headers["X-API-KEY"] != "uk":
                return self.reply(401, {})
            first = "nextToken" not in query
            device = {"name": "ap-1" if first else "ap-2", "mac": "M", "status": "online" if first else "offline"}
            page = {"data": [{"hostId": "h", "devices": [device]}]}
            if first:
                page["nextToken"] = "p2"
            return self.reply(200, page)
        if url.path == "/api/vcenter/vm":
            if self.headers["vmware-api-session-id"] != "sess":
                return self.reply(401, {})
            return self.reply(200, [{"vm": "vm-1", "name": "dc01", "power_state": "POWERED_ON"},
                                    {"vm": "vm-2", "name": "file01", "power_state": "POWERED_OFF"}])
        self.reply(404, {})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if self.path == "/api/session":
            return self.reply(201, "sess")
        xml = urllib.parse.parse_qs(body)["reqxml"][0]
        if "<Password>p&amp;w</Password>" not in xml:
            return self.reply(200, b"<Response><Login><status>Authentication Failure</status></Login></Response>")
        self.reply(200, b"<Response><Login><status>Authentication Successful</status></Login>"
                        b"<FirewallRule><Name>lan-to-wan</Name><Status>Enable</Status></FirewallRule>"
                        b"<FirewallRule><Name>old-rdp</Name><Status>Disable</Status></FirewallRule></Response>")

    def do_DELETE(self):
        SEEN.append(("DELETE", self.path, self.headers["vmware-api-session-id"]))
        self.reply(204, b"")


class InventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_port
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_meraki_waits_out_429_and_follows_pages(self):
        StandIn.throttled, waits = False, []
        rows = inventory.meraki_devices("mk", 7, base=self.base, sleep=waits.append)
        self.assertEqual([r["name"] for r in rows], ["sw-1", "B"])
        self.assertEqual(waits, [2.0])

    def test_meraki_refuses_a_next_link_to_another_host(self):
        with self.assertRaises(inventory.ApiError):
            inventory.meraki_devices("mk", 8, base=self.base)

    def test_unifi_follows_next_token_and_rejects_a_bad_key(self):
        self.assertEqual([r["ok"] for r in inventory.unifi_devices("uk", base=self.base)], [True, False])
        with self.assertRaises(inventory.ApiError):
            inventory.unifi_devices("wrong", base=self.base)

    def test_sophos_escapes_the_password_and_reports_disabled_rules(self):
        rows = inventory.sophos_rules("127.0.0.1", "admin", "p&w", port=self.port, scheme="http")
        self.assertEqual([r["name"] for r in inventory.needs_attention(rows)], ["old-rdp"])
        with self.assertRaises(inventory.ApiError):
            inventory.sophos_rules("127.0.0.1", "admin", "bad", port=self.port, scheme="http")

    def test_vcenter_closes_its_session(self):
        SEEN.clear()
        rows = inventory.vcenter_vms(self.base, "u", "p")
        self.assertEqual([r["name"] for r in inventory.needs_attention(rows)], ["file01"])
        self.assertEqual(SEEN, [("DELETE", "/api/session", "sess")])

    def test_the_command_reads_every_configured_source_and_exits_1_when_something_is_down(self):
        StandIn.throttled, lines = True, []
        env = {"MERAKI_API_KEY": "mk", "MERAKI_ORG_ID": "7", "MERAKI_BASE": self.base,
               "UNIFI_API_KEY": "uk", "UNIFI_BASE": self.base,
               "SOPHOS_HOST": "127.0.0.1", "SOPHOS_USER": "admin", "SOPHOS_PASSWORD": "p&w",
               "SOPHOS_PORT": str(self.port), "SOPHOS_SCHEME": "http",
               "VCENTER_URL": self.base + "/", "VCENTER_USER": "u", "VCENTER_PASSWORD": "p"}
        self.assertEqual(inventory.main([], env, lines.append), 1)
        text = "\n".join(lines)
        for expected in ("meraki: 2 read", "unifi: 2 read", "sophos: 2 read", "vcenter: 2 read", "old-rdp", "file01"):
            self.assertIn(expected, text)

    def test_a_source_that_fails_is_named_without_hiding_the_others_and_exits_2(self):
        lines = []
        env = {"UNIFI_API_KEY": "wrong", "UNIFI_BASE": self.base,
               "VCENTER_URL": self.base, "VCENTER_USER": "u", "VCENTER_PASSWORD": "p"}
        self.assertEqual(inventory.main(["--json"], env, lines.append), 2)
        report = json.loads(lines[0])
        self.assertEqual(report["read"], {"vcenter": 2})
        self.assertIn("HTTP 401", report["failed"]["unifi"])

    def test_nothing_configured_is_an_error_not_an_all_clear(self):
        lines = []
        self.assertEqual(inventory.main([], {"SOPHOS_HOST": "h"}, lines.append), 2)
        self.assertIn("no source is configured", "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
