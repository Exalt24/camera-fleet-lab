#!/usr/bin/env python3
"""The FortiGate lab's configuration as data, and an idempotent applier that reads every setting back.

DESIRED lists every table and entry the lab needs: interfaces and VLAN sub-interfaces, a zone, address objects and a group, a custom
service and service groups, a recurring schedule, a static route, five firewall policies (logged, source NAT for outbound, a final
explicit deny), a limited admin profile and a second administrator. `apply` reads each table back from the device, compares it with
the wanted settings, sends only the entries that differ and reads them back again. A second run therefore sends nothing.

The device is anything with `run(cli_text) -> str`. `SshDevice` is the real one (paramiko, SSH to the FortiGate's management
port). `render_all()` prints the CLI without touching a device:

    python fortigate_config.py render > fgt.cli
    python fortigate_config.py apply --host 127.0.0.1 --port 2222 --user admin --password-env FGT_ADMIN_PASSWORD

Written from the FortiOS CLI reference. Status: the offline tests (tests/test_fortigate_config.py) run it against an in-memory
stand-in that stores `set` lines; it has not yet been run against a FortiGate-VM.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fortireview  # noqa: E402

QUOTE_KEYS = {"vdom", "name", "interface", "srcintf", "dstintf", "srcaddr", "dstaddr", "service", "schedule", "member",
              "accprofile", "device", "comments"}
WRITE_ONLY = {"password"}          # the device stores a hash, so only its presence is checked

AUDIT_RIGHTS = {k: ["read"] for k in ("secfabgrp", "ftviewgrp", "authgrp", "sysgrp", "netgrp", "loggrp", "fwgrp", "vpngrp", "utmgrp")}


def policy(pid, name, src, dst, sa, da, svc, action, sched="always", nat=False):
    s = {"name": [name], "srcintf": [src], "dstintf": [dst], "action": [action], "srcaddr": [sa], "dstaddr": [da],
         "schedule": [sched], "service": svc if isinstance(svc, list) else [svc], "logtraffic": ["all"]}
    if nat:
        s["nat"] = ["enable"]
    return ("firewall policy", str(pid), s)


DESIRED = [
    ("system global", None, {"hostname": ["lab-fgt"], "admintimeout": ["10"], "admin-telnet": ["disable"], "strong-crypto": ["enable"]}),
    ("system interface", "port2", {"vdom": ["root"], "mode": ["static"], "ip": ["203.0.113.2", "255.255.255.0"], "allowaccess": ["ping"], "role": ["wan"]}),
    ("system interface", "port3", {"vdom": ["root"], "role": ["lan"]}),
    ("system interface", "cameras", {"vdom": ["root"], "ip": ["10.10.10.1", "255.255.255.0"], "allowaccess": ["ping"], "role": ["lan"], "interface": ["port3"], "vlanid": ["10"]}),
    ("system interface", "office", {"vdom": ["root"], "ip": ["10.10.20.1", "255.255.255.0"], "allowaccess": ["ping"], "role": ["lan"], "interface": ["port3"], "vlanid": ["20"]}),
    ("system interface", "guest", {"vdom": ["root"], "ip": ["10.10.30.1", "255.255.255.0"], "allowaccess": ["ping"], "role": ["lan"], "interface": ["port3"], "vlanid": ["30"]}),
    ("system interface", "servers", {"vdom": ["root"], "ip": ["10.10.40.1", "255.255.255.0"], "allowaccess": ["ping"], "role": ["lan"], "interface": ["port3"], "vlanid": ["40"]}),
    ("system zone", "inside", {"interface": ["office", "servers"]}),
    ("firewall address", "cam-net", {"subnet": ["10.10.10.0", "255.255.255.0"]}),
    ("firewall address", "office-net", {"subnet": ["10.10.20.0", "255.255.255.0"]}),
    ("firewall address", "guest-net", {"subnet": ["10.10.30.0", "255.255.255.0"]}),
    ("firewall address", "recorder", {"subnet": ["10.10.40.10", "255.255.255.255"]}),
    ("firewall address", "inet-standin", {"subnet": ["203.0.113.1", "255.255.255.255"]}),
    ("firewall service custom", "RTSP-8554", {"tcp-portrange": ["8554"]}),
    ("firewall service group", "cam-streams", {"member": ["RTSP-8554", "HTTPS"]}),
    ("firewall service group", "web-basic", {"member": ["HTTP", "HTTPS", "DNS", "PING"]}),
    ("firewall schedule recurring", "guest-hours", {"start": ["06:00"], "end": ["23:00"], "day": ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"]}),
    ("router static", "1", {"gateway": ["203.0.113.1"], "device": ["port2"]}),
    policy(1, "cameras-to-recorder", "cameras", "servers", "cam-net", "recorder", "RTSP-8554", "accept"),
    policy(2, "office-to-recorder", "office", "servers", "office-net", "recorder", "cam-streams", "accept"),
    policy(3, "office-to-internet", "office", "port2", "office-net", "inet-standin", "web-basic", "accept", nat=True),
    policy(4, "guest-to-internet", "guest", "port2", "guest-net", "inet-standin", "web-basic", "accept", sched="guest-hours", nat=True),
    policy(5, "deny-all", "any", "any", "all", "all", "ALL", "deny"),
    ("system accprofile", "audit-ro", dict(AUDIT_RIGHTS)),
    ("system admin", "auditor", {"accprofile": ["audit-ro"], "trusthost1": ["10.0.2.0", "255.255.255.0"], "password": ["<from the environment>"]}),
]


def q(key: str, tok: str) -> str:
    return f'"{tok}"' if key in QUOTE_KEYS else tok


def render_entry(path: str, name, settings: dict, secrets: dict | None = None) -> str:
    lines = [f"config {path}"]
    if name is not None:
        lines.append(f'    edit {q("name", name) if not name.isdigit() else name}')
    ind = "        " if name is not None else "    "
    for k, vals in settings.items():
        if k in WRITE_ONLY:
            vals = [(secrets or {}).get(k, "")]
        lines.append(f"{ind}set {k} " + " ".join(q(k, v) for v in vals))
    if name is not None:
        lines.append("    next")
    lines.append("end")
    return "\n".join(lines)


def render_all(desired=None) -> str:
    return "\n".join(render_entry(p, n, s) for p, n, s in (desired or DESIRED)) + "\n"


def current(device, path: str):
    """Read one table back: -> {entry name or None: {key: [tokens]}}."""
    text = device.run(f"show full-configuration {path}")
    cfg = fortireview.parse_config(text)
    table = cfg.single(path)
    if table is None:
        return {}
    out = {e.name: e.settings for e in table.entries}
    if table.settings:
        out[None] = table.settings
    return out


def same(key: str, want: list, have: list | None) -> bool:
    if have is None:
        return False
    if key in WRITE_ONLY:
        return bool(have)
    if key in ("member", "srcaddr", "dstaddr", "service", "interface", "allowaccess", "day"):
        return sorted(want) == sorted(have)
    return list(want) == list(have)


def differs(settings: dict, have: dict | None) -> list:
    have = have or {}
    return [k for k, v in settings.items() if not same(k, v, have.get(k))]


def apply(device, desired=None, secrets: dict | None = None, log=print) -> dict:
    """Send only what differs; read each changed entry back; return counts and the list of failures."""
    result = {"changed": 0, "unchanged": 0, "failed": []}
    seen: dict = {}
    for path, name, settings in (desired or DESIRED):
        if path not in seen:
            seen[path] = current(device, path)
        bad = differs(settings, seen[path].get(name))
        if not bad:
            result["unchanged"] += 1
            continue
        out = device.run(render_entry(path, name, settings, secrets))
        seen[path] = current(device, path)
        still = differs(settings, seen[path].get(name))
        if still or "error" in out.lower() or "command fail" in out.lower():
            result["failed"].append({"table": path, "entry": name, "keys": still or bad, "output": out.strip()[-200:]})
            log(f"FAILED  {path} {name}: {still or bad}")
        else:
            result["changed"] += 1
            log(f"changed {path} {name}: {', '.join(bad)} (read back and matches)")
    return result


class SshDevice:
    """A FortiOS CLI over SSH. One shell, commands sent a line at a time, output read until the prompt returns."""

    def __init__(self, host: str, port: int, user: str, password: str, timeout: float = 30.0):
        import paramiko
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.client.connect(host, port=port, username=user, password=password, timeout=timeout, allow_agent=False, look_for_keys=False)
        self.shell = self.client.invoke_shell(width=250, height=1000)
        self.timeout = timeout
        self._read_until_prompt()
        self.run("config system console\nset output standard\nend")

    def _read_until_prompt(self) -> str:
        buf, deadline = "", time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if self.shell.recv_ready():
                buf += self.shell.recv(65535).decode("utf-8", "replace")
                if buf.rstrip().endswith(("# ", "#")) and "\n" in buf:
                    return buf
            else:
                time.sleep(0.1)
        return buf

    def run(self, cli_text: str) -> str:
        self.shell.send(cli_text.strip("\n") + "\n")
        return self._read_until_prompt()

    def close(self):
        self.client.close()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("render")
    a = sub.add_parser("apply")
    a.add_argument("--host", default="127.0.0.1")
    a.add_argument("--port", type=int, default=2222)
    a.add_argument("--user", default="admin")
    a.add_argument("--password-env", default="FGT_ADMIN_PASSWORD")
    a.add_argument("--auditor-password-env", default="FGT_AUDITOR_PASSWORD")
    args = ap.parse_args(argv)
    if args.cmd == "render":
        sys.stdout.write(render_all())
        return 0
    pw = os.environ.get(args.password_env)
    if not pw:
        print(f"set {args.password_env} first (the admin password; it is never printed)", file=sys.stderr)
        return 2
    dev = SshDevice(args.host, args.port, args.user, pw)
    try:
        res = apply(dev, secrets={"password": os.environ.get(args.auditor_password_env, "")})
    finally:
        dev.close()
    print(f"changed {res['changed']}, unchanged {res['unchanged']}, failed {len(res['failed'])}")
    return 1 if res["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
