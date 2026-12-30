"""Read only device and rule inventory for four managed network and virtualization APIs.

Meraki Dashboard API v1, UniFi Site Manager API v1, the Sophos Firewall XML API and the
vCenter REST API. Each reader returns rows of {"source", "name", "state", "ok"} so one
morning check covers all four. Tested against a local stand-in (test_inventory.py), not
against vendor hardware or cloud accounts.

Run the check with `python netops/inventory.py` (add --json for a script). A source is read when its
variables are set, so one scheduled task or cron line covers whatever a site has:
    MERAKI_API_KEY [MERAKI_ORG_ID, MERAKI_BASE]      UNIFI_API_KEY [UNIFI_BASE]
    SOPHOS_HOST SOPHOS_USER SOPHOS_PASSWORD [SOPHOS_PORT, SOPHOS_SCHEME, SOPHOS_VERIFY=0]
    VCENTER_URL VCENTER_USER VCENTER_PASSWORD [VCENTER_VERIFY=0]
Exit code: 0 everything is up, 1 something needs attention, 2 a source could not be read or none is set.
"""
import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape


class ApiError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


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
            raise ApiError(f"HTTP {error.code} from {urllib.parse.urlsplit(url).path}", error.code) from error


def meraki_organizations(api_key, base="https://api.meraki.com/api/v1", **kw):
    body, _ = _send(f"{base}/organizations", {"Authorization": f"Bearer {api_key}"}, **kw)
    return [o["id"] for o in json.loads(body)]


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


def configured(env):
    """-> [(source, reader)] for every source whose variables are all set."""
    def context(prefix):
        return ssl._create_unverified_context() if env.get(prefix + "_VERIFY") == "0" else None

    out = []
    if env.get("MERAKI_API_KEY"):
        def meraki():
            key, base = env["MERAKI_API_KEY"], env.get("MERAKI_BASE") or "https://api.meraki.com/api/v1"
            organizations = [env["MERAKI_ORG_ID"]] if env.get("MERAKI_ORG_ID") else meraki_organizations(key, base)
            return [row for organization in organizations for row in meraki_devices(key, organization, base)]
        out.append(("meraki", meraki))
    if env.get("UNIFI_API_KEY"):
        out.append(("unifi", lambda: unifi_devices(env["UNIFI_API_KEY"], env.get("UNIFI_BASE") or "https://api.ui.com")))
    if all(env.get(k) for k in ("SOPHOS_HOST", "SOPHOS_USER", "SOPHOS_PASSWORD")):
        out.append(("sophos", lambda: sophos_rules(env["SOPHOS_HOST"], env["SOPHOS_USER"], env["SOPHOS_PASSWORD"],
                                                    int(env.get("SOPHOS_PORT") or 4444), env.get("SOPHOS_SCHEME") or "https",
                                                    env.get("SOPHOS_VERIFY") != "0")))
    if all(env.get(k) for k in ("VCENTER_URL", "VCENTER_USER", "VCENTER_PASSWORD")):
        out.append(("vcenter", lambda: vcenter_vms(env["VCENTER_URL"].rstrip("/"), env["VCENTER_USER"], env["VCENTER_PASSWORD"],
                                                   context=context("VCENTER"))))
    return out


def check(env):
    """Read every configured source; one that fails is reported and does not hide the others."""
    rows, counts, failed = [], {}, {}
    for source, read in configured(env):
        try:
            found = read()
        except (ApiError, OSError, ValueError, KeyError, ET.ParseError) as error:
            failed[source] = f"{type(error).__name__}: {error}"
            continue
        counts[source] = len(found)
        rows += found
    return {"read": counts, "failed": failed, "attention": needs_attention(rows)}


def main(argv=None, env=os.environ, out=print):
    report = check(env)
    if "--json" in (sys.argv[1:] if argv is None else argv):
        out(json.dumps(report))
    else:
        for source, count in report["read"].items():
            out(f"{source}: {count} read")
        for source, why in report["failed"].items():
            out(f"{source}: COULD NOT READ ({why})")
        for row in report["attention"]:
            out(f"  needs attention  {row['source']:8} {row['name']}  {row['state']}")
        if report["read"] and not report["attention"]:
            out("everything that was read is up")
    if not report["read"] and not report["failed"]:
        out("no source is configured; see the variables at the top of netops/inventory.py")
    return 2 if report["failed"] or not report["read"] else 1 if report["attention"] else 0


if __name__ == "__main__":
    sys.exit(main())
