"""Read only device and rule inventory for four managed network and virtualization APIs.

Meraki Dashboard API v1, UniFi Site Manager API v1, the Sophos Firewall XML API and the
vCenter REST API. Each reader returns rows of {"source", "name", "state", "ok"} so one
morning check covers all four. Tested against a local stand-in (test_inventory.py), not
against vendor hardware or cloud accounts.
"""
import base64
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape


class ApiError(Exception):
    pass


def _send(url, headers=None, data=None, method=None, context=None, retries=3, sleep=time.sleep):
    """One request, waiting out a 429 for as long as Retry-After says."""
    for attempt in range(retries + 1):
        request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(request, timeout=30, context=context) as response:
                return response.read(), response.headers
        except urllib.error.HTTPError as error:
            if error.code == 429 and attempt < retries:
                sleep(float(error.headers.get("Retry-After", 1)))
                continue
            raise ApiError(f"HTTP {error.code} from {urllib.parse.urlsplit(url).path}") from error


def meraki_devices(api_key, organization_id, base="https://api.meraki.com/api/v1", **kw):
    url = f"{base}/organizations/{organization_id}/devices/statuses?perPage=1000"
    rows = []
    while url:
        body, headers = _send(url, {"Authorization": f"Bearer {api_key}"}, **kw)
        rows += [{"source": "meraki", "name": d.get("name") or d["serial"], "state": d["status"],
                  "ok": d["status"] == "online"} for d in json.loads(body)]
        url = None
        for part in (headers.get("Link") or "").split(","):
            if "rel=next" in part.replace('"', ""):
                url = part[part.index("<") + 1:part.index(">")]
                if not url.startswith(base):  # never carry the key to another host
                    raise ApiError("pagination link points outside the API base")
    return rows


def unifi_devices(api_key, base="https://api.ui.com", **kw):
    rows, token = [], None
    while True:
        query = "?" + urllib.parse.urlencode({"nextToken": token}) if token else ""
        body, _ = _send(f"{base}/v1/devices{query}", {"X-API-KEY": api_key, "Accept": "application/json"}, **kw)
        page = json.loads(body)
        for host in page["data"]:
            rows += [{"source": "unifi", "name": d.get("name") or d["mac"], "state": d["status"],
                      "ok": d["status"] == "online"} for d in host["devices"]]
        token = page.get("nextToken")
        if not token:
            return rows


def sophos_rules(host, user, password, port=4444, scheme="https", verify=True, **kw):
    """Firewall rules. A disabled rule is reported as not ok so someone looks at it."""
    request = (f"<Request><Login><Username>{escape(user)}</Username><Password>{escape(password)}</Password>"
               "</Login><Get><FirewallRule/></Get></Request>")
    context = None
    if scheme == "https" and not verify:
        context = ssl._create_unverified_context()
    body, _ = _send(f"{scheme}://{host}:{port}/webconsole/APIController",
                    data=urllib.parse.urlencode({"reqxml": request}).encode(), context=context, **kw)
    root = ET.fromstring(body)
    if root.findtext("Login/status") != "Authentication Successful":
        raise ApiError("Sophos login failed")
    rows = []
    for rule in root.findall("FirewallRule"):
        state = rule.findtext("Status")
        if rule.findtext("Name") is None:
            continue  # an empty result comes back as a FirewallRule holding only a Status
        rows.append({"source": "sophos", "name": rule.findtext("Name"), "state": state, "ok": state == "Enable"})
    return rows


def vcenter_vms(base, user, password, **kw):
    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    body, _ = _send(f"{base}/api/session", {"Authorization": f"Basic {basic}"}, data=b"", method="POST", **kw)
    session = {"vmware-api-session-id": json.loads(body)}
    try:
        body, _ = _send(f"{base}/api/vcenter/vm", session, **kw)
    finally:
        _send(f"{base}/api/session", session, method="DELETE", **kw)
    return [{"source": "vcenter", "name": vm["name"], "state": vm["power_state"],
             "ok": vm["power_state"] == "POWERED_ON"} for vm in json.loads(body)]


def needs_attention(rows):
    return sorted((r for r in rows if not r["ok"]), key=lambda r: (r["source"], r["name"]))
