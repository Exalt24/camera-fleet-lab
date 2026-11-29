#!/usr/bin/env python3
"""Review a FortiOS configuration saved as text (the output of `show full-configuration` or `show`).

Every finding has a rule id, a severity, the line it comes from, what is wrong and the fix. 14 rules, each in its own function
(check_FR001 ... check_FR014) so the tests can switch one off and see a test go red.

The configuration is read into a tree of `config` tables and `edit` entries. Policies are then compared with the address,
address group, service group, zone and schedule objects resolved, so "all", a 0.0.0.0/0 object, a group that contains it and a
subnet inside a broader subnet are understood. A line the reader does not recognise is listed, never dropped silently.

Written from the statement names and defaults in Fortinet's FortiOS CLI reference and administration guide. It runs offline on
saved text, so CI can run it without a FortiGate:

    python fortigate/fortireview.py fortigate/samples/fault-*.conf
    python fortigate/fortireview.py firewall.conf --format json --fail-on high
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]
MAX_BYTES = 5_000_000
MAX_LINE = 4000
MAX_DEPTH = 12
INSECURE_ACCESS = {"http", "telnet"}
MGMT_ACCESS = {"http", "https", "ssh", "telnet", "snmp", "fgfm"}
DEFAULT_SNMP_NAMES = {"public", "private"}


@dataclass
class Finding:
    rule: str
    severity: str
    line: int
    message: str
    fix: str
    text: str = ""

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "line": self.line, "message": self.message, "fix": self.fix,
                "statement": self.text}


@dataclass
class Entry:
    name: str
    line: int
    settings: dict = field(default_factory=dict)   # key -> list of value tokens
    tables: dict = field(default_factory=dict)     # table name -> Table
    end_line: int = 0

    def get(self, key: str, default=None):
        v = self.settings.get(key)
        return v if v is not None else default

    def first(self, key: str, default: str = "") -> str:
        v = self.settings.get(key)
        return v[0] if v else default


@dataclass
class Table:
    name: str
    line: int
    entries: list = field(default_factory=list)
    settings: dict = field(default_factory=dict)   # for a table with no `edit` (config system global)
    tables: dict = field(default_factory=dict)     # a `config` block nested directly in a table

    def entry(self, name: str):
        for e in self.entries:
            if e.name == name:
                return e
        return None


class Config:
    def __init__(self, root: Table, unparsed: list, notes: list | None = None):
        self.root = root
        self.unparsed = unparsed
        self.notes = notes or []

    def tables(self, name: str) -> list:
        """Every table called `name` at the top level and inside the entries of `config vdom` (a multi-VDOM export)."""
        top = self.root.settings.get("__tables__", {})
        found = [top[name]] if name in top else []
        vd = top.get("vdom")
        if vd is not None:
            for e in vd.entries:
                if name in e.tables:
                    found.append(e.tables[name])
        return found

    def entries(self, name: str) -> list:
        return [e for t in self.tables(name) for e in t.entries]

    def single(self, name: str):
        ts = self.tables(name)
        return ts[0] if ts else None


# --- parsing ---------------------------------------------------------------------------------------------------------------

def tokenize(line: str) -> list[str]:
    """Split on spaces, keeping a double quoted string as one token (quotes removed). An unbalanced quote keeps the rest of the
    line as one token instead of raising."""
    tokens, buf, in_q, i = [], [], False, 0
    while i < len(line):
        ch = line[i]
        if in_q:
            if ch == "\\" and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 1
            elif ch == '"':
                in_q = False
            else:
                buf.append(ch)
        elif ch == '"':
            in_q = True
            buf.append("")
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def parse_config(text: str) -> Config:
    """Read `config` / `edit` / `set` / `unset` / `append` / `next` / `end` into tables and entries."""
    root = Table("", 0)
    root.settings["__tables__"] = {}
    unparsed: list = []
    notes: list = []
    if len(text.encode("utf-8", "replace")) > MAX_BYTES:
        notes.append(f"input larger than {MAX_BYTES} bytes, not parsed")
        return Config(root, [], notes)
    text = text.replace("\x00", "")
    # stack of containers: Table or Entry; the root's tables live in settings["__tables__"]
    stack: list = [root]

    def add_table(parent, name: str, n: int) -> Table:
        holder = root.settings["__tables__"] if parent is root else parent.tables
        if name in holder:      # a second `config` block of the same table adds to the first
            return holder[name]
        t = Table(name, n)
        holder[name] = t
        return t

    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if len(line) > MAX_LINE:
            unparsed.append((n, line[:60] + "..."))
            continue
        if not line or line.startswith("#"):
            continue
        toks = tokenize(line)
        if not toks:
            continue
        verb, rest = toks[0], toks[1:]
        top = stack[-1]
        if verb == "config" and rest:
            if len(stack) >= MAX_DEPTH:
                unparsed.append((n, line[:80]))
                continue
            stack.append(add_table(top, " ".join(rest), n))
        elif verb == "edit" and rest and isinstance(top, Table):
            e = Entry(rest[0], n)
            top.entries.append(e)
            stack.append(e)
        elif verb == "next" and isinstance(top, Entry):
            top.end_line = n
            stack.pop()
        elif verb == "end" and len(stack) > 1:
            if isinstance(top, Entry):      # an `end` with no `next` before it closes the entry and its table
                top.end_line = n
                stack.pop()
            if len(stack) > 1:
                stack.pop()
        elif verb in ("set", "unset", "append", "select") and rest and len(stack) > 1:
            target = top.settings
            key = rest[0]
            if verb == "unset":
                target.pop(key, None)
            elif verb == "append":
                target.setdefault(key, []).extend(rest[1:])
            else:
                target[key] = rest[1:]
        else:
            unparsed.append((n, line[:80]))
    if len(stack) > 1:
        notes.append("the text ends inside a config block (a missing `end`)")
    return Config(root, unparsed, notes)


# --- objects ---------------------------------------------------------------------------------------------------------------

@dataclass
class Policy:
    id: str
    line: int
    name: str
    status: str
    srcintf: list
    dstintf: list
    srcaddr: list
    dstaddr: list
    service: list
    schedule: str
    action: str
    logtraffic: str
    negated: bool
    has_utm: bool
    entry: Entry


UTM_KEYS = ("av-profile", "webfilter-profile", "ips-sensor", "application-list", "dnsfilter-profile", "ssl-ssh-profile",
            "file-filter-profile", "emailfilter-profile", "dlp-profile")


def policies(cfg: Config) -> list:
    out = []
    for t in cfg.tables("firewall policy"):
        for e in t.entries:
            neg = any(e.first(k) == "enable" for k in ("srcaddr-negate", "dstaddr-negate", "service-negate"))
            internet_svc = any(e.get(k) for k in ("internet-service", "internet-service-name")) and e.first("internet-service") == "enable"
            out.append(Policy(
                id=e.name, line=e.line, name=e.first("name"), status=e.first("status", "enable"),
                srcintf=e.get("srcintf", []), dstintf=e.get("dstintf", []), srcaddr=e.get("srcaddr", []),
                dstaddr=e.get("dstaddr", []), service=e.get("service", []), schedule=e.first("schedule"),
                action=e.first("action", "deny"), logtraffic=e.first("logtraffic", "utm"),
                negated=neg or internet_svc, has_utm=any(e.get(k) for k in UTM_KEYS), entry=e))
    return out


class Objects:
    """Address, group, service group, zone and interface objects of one configuration."""

    def __init__(self, cfg: Config):
        self.addr = {e.name: e for e in cfg.entries("firewall address")}
        self.addrgrp = {e.name: e.get("member", []) for e in cfg.entries("firewall addrgrp")}
        self.svcgrp = {e.name: e.get("member", []) for e in cfg.entries("firewall service group")}
        self.zones = {e.name: e.get("interface", []) for e in cfg.entries("system zone")}
        self.ifaces = {e.name: e for e in cfg.entries("system interface")}

    def addr_set(self, names: list, _seen=None):
        """-> (is_any, networks, opaque_names) for a list of address object names."""
        seen = _seen if _seen is not None else set()
        anyaddr, nets, opaque = False, [], set()
        for n in names:
            if n in ("all", "any"):
                anyaddr = True
                continue
            if n in seen:
                continue
            seen.add(n)
            if n in self.addrgrp:
                a, ns, op = self.addr_set(self.addrgrp[n], seen)
                anyaddr, nets, opaque = anyaddr or a, nets + ns, opaque | op
                continue
            obj = self.addr.get(n)
            if obj is None:
                opaque.add(n)
                continue
            kind = obj.first("type", "ipmask")
            try:
                if kind == "ipmask":
                    sub = obj.get("subnet", [])
                    net = ipaddress.ip_network("/".join(sub[:2]).replace(" ", "/"), strict=False) if len(sub) >= 2 else None
                    if net is None:
                        opaque.add(n)
                    elif net.prefixlen == 0:
                        anyaddr = True
                    else:
                        nets.append(net)
                elif kind == "iprange":
                    lo, hi = ipaddress.ip_address(obj.first("start-ip")), ipaddress.ip_address(obj.first("end-ip"))
                    nets.extend(ipaddress.summarize_address_range(lo, hi))
                else:
                    opaque.add(n)
            except ValueError:
                opaque.add(n)
        return anyaddr, nets, opaque

    def covers_addr(self, outer: list, inner: list) -> bool:
        oa, on, oo = self.addr_set(outer)
        if oa:
            return True
        ia, inn, io = self.addr_set(inner)
        if ia:
            return False
        if not (inn or io):
            return False
        for n in inn:
            if not any(n.version == o.version and n.subnet_of(o) for o in on):
                return False
        return io <= oo

    def svc_set(self, names: list, _seen=None):
        seen = _seen if _seen is not None else set()
        out = set()
        for n in names:
            if n in ("ALL", "any"):
                out.add("ALL")
            elif n in self.svcgrp and n not in seen:
                seen.add(n)
                out |= self.svc_set(self.svcgrp[n], seen)
            else:
                out.add(n)
        return out

    def covers_svc(self, outer: list, inner: list) -> bool:
        o, i = self.svc_set(outer), self.svc_set(inner)
        return "ALL" in o or (bool(i) and "ALL" not in i and i <= o)

    def intf_set(self, names: list):
        out = set()
        for n in names:
            out.add(n)
            out |= set(self.zones.get(n, []))
        return out

    def covers_intf(self, outer: list, inner: list) -> bool:
        if "any" in outer:
            return True
        if "any" in inner:
            return False
        o, i = self.intf_set(outer), self.intf_set(inner)
        return bool(i) and i <= o

    def is_wan(self, name: str) -> bool:
        e = self.ifaces.get(name)
        if e is not None and e.first("role") == "wan":
            return True
        return name.lower().startswith("wan")


def covers_sched(outer: str, inner: str) -> bool:
    return outer == "always" or outer == inner


def is_any_addr(objs: Objects, names: list) -> bool:
    a, _, _ = objs.addr_set(names)
    return a


def is_any_svc(objs: Objects, names: list) -> bool:
    return "ALL" in objs.svc_set(names)


def is_any_intf(names: list) -> bool:
    return "any" in names


# --- rules -----------------------------------------------------------------------------------------------------------------

def check_FR001(cfg: Config, objs: Objects, pols: list) -> list:
    """An accept policy that matches any source, any destination and any service."""
    out = []
    for p in pols:
        if p.status != "enable" or p.action != "accept" or p.negated:
            continue
        if is_any_addr(objs, p.srcaddr) and is_any_addr(objs, p.dstaddr) and is_any_svc(objs, p.service):
            sev = "critical" if is_any_intf(p.srcintf) or any(objs.is_wan(i) for i in p.srcintf) else "high"
            out.append(Finding("FR001", sev, p.line, f"policy {p.id} accepts any source to any destination on any service",
                               "Name the source and destination objects and the services the traffic needs.", f"edit {p.id}"))
    return out


def check_FR002(cfg: Config, objs: Objects, pols: list) -> list:
    """An enabled policy that does not log. An accept policy needs `logtraffic all`, or `utm` with a security profile attached."""
    out = []
    for p in pols:
        if p.status != "enable":
            continue
        if p.logtraffic == "disable":
            out.append(Finding("FR002", "medium", p.line, f"policy {p.id} ({p.action}) has logging disabled",
                               "set logtraffic all", f"edit {p.id}"))
        elif p.logtraffic == "utm" and p.action == "accept" and not p.has_utm:
            out.append(Finding("FR002", "low", p.line,
                               f"policy {p.id} logs only security events (logtraffic utm) and has no security profile, so it logs nothing",
                               "set logtraffic all", f"edit {p.id}"))
    return out


def check_FR003(cfg: Config, objs: Objects, pols: list) -> list:
    """The last policy should be an explicit, logged deny of everything (the implicit deny logs nothing)."""
    if not pols:
        return []
    last = pols[-1]
    ok = (last.action == "deny" and last.status == "enable" and is_any_addr(objs, last.srcaddr)
          and is_any_addr(objs, last.dstaddr) and is_any_svc(objs, last.service)
          and last.logtraffic == "all" and not last.negated)
    if ok:
        return []
    return [Finding("FR003", "medium", last.line,
                    "the last policy is not an explicit, logged deny of all traffic (the implicit deny exists but writes no log line)",
                    "Add a last policy: srcintf any, dstintf any, all, all, ALL, action deny, logtraffic all.", f"edit {last.id}")]


def check_FR004(cfg: Config, objs: Objects, pols: list) -> list:
    """A policy that can never match because an earlier enabled policy already matches everything it would."""
    out = []
    for j, pj in enumerate(pols):
        if pj.status != "enable" or pj.negated:
            continue
        for pi in pols[:j]:
            if pi.status != "enable" or pi.negated:
                continue
            if (objs.covers_intf(pi.srcintf, pj.srcintf) and objs.covers_intf(pi.dstintf, pj.dstintf)
                    and objs.covers_addr(pi.srcaddr, pj.srcaddr) and objs.covers_addr(pi.dstaddr, pj.dstaddr)
                    and objs.covers_svc(pi.service, pj.service) and covers_sched(pi.schedule, pj.schedule)):
                if pi.action == "accept" and pj.action != "accept":
                    sev, what = "high", "a deny that never matches"
                elif pi.action != "accept" and pj.action == "accept":
                    sev, what = "medium", "an accept that never matches"
                else:
                    sev, what = "low", "a redundant policy"
                out.append(Finding("FR004", sev, pj.line,
                                   f"policy {pj.id} is shadowed by policy {pi.id} ({what})",
                                   "Move the narrower policy above the broader one, or delete it.", f"edit {pj.id}"))
                break
    return out


def check_FR005(cfg: Config, objs: Objects, pols: list) -> list:
    """Administration over http or telnet: interface allowaccess, or telnet enabled for admins in the global settings."""
    out = []
    for name, e in objs.ifaces.items():
        bad = INSECURE_ACCESS & set(e.get("allowaccess", []))
        if bad:
            out.append(Finding("FR005", "high", e.line, f"interface {name} allows administration over {', '.join(sorted(bad))}",
                               "set allowaccess ping https ssh", f"edit {name}"))
    g = cfg.single("system global")
    if g is not None and (g.settings.get("admin-telnet") or [""])[0] == "enable":
        out.append(Finding("FR005", "high", g.line, "admin-telnet is enabled in the global settings",
                           "set admin-telnet disable", "config system global"))
    return out


def check_FR006(cfg: Config, objs: Objects, pols: list) -> list:
    """An administrator account that can sign in from anywhere (no trusted host, or 0.0.0.0/0)."""
    out = []
    for e in cfg.entries("system admin"):
        hosts = [e.get(k) for k in ("trusthost1", "trusthost2", "trusthost3", "trusthost4", "trusthost5", "trusthost6",
                                    "trusthost7", "trusthost8", "trusthost9", "trusthost10") if e.get(k)]
        open_host = any(len(h) >= 2 and h[0] == "0.0.0.0" and h[1] == "0.0.0.0" for h in hosts)
        if not hosts or open_host:
            out.append(Finding("FR006", "medium", e.line, f"administrator {e.name} has no trusted host limit",
                               "set trusthost1 <management subnet> <mask>", f"edit {e.name}"))
    return out


def check_FR007(cfg: Config, objs: Objects, pols: list) -> list:
    """Management services open on a WAN-facing interface."""
    out = []
    for name, e in objs.ifaces.items():
        if objs.is_wan(name):
            bad = (MGMT_ACCESS - {"fgfm"}) & set(e.get("allowaccess", []))
            if bad:
                out.append(Finding("FR007", "high", e.line,
                                   f"WAN interface {name} allows {', '.join(sorted(bad))} from the outside",
                                   "Remove the management services from the WAN interface (keep ping at most).", f"edit {name}"))
    return out


def check_FR008(cfg: Config, objs: Objects, pols: list) -> list:
    """SNMP communities named public or private."""
    out = []
    for e in cfg.entries("system snmp community"):
        if e.first("name").lower() in DEFAULT_SNMP_NAMES:
            out.append(Finding("FR008", "medium", e.line, f"SNMP community {e.first('name')} is a well known default",
                               "Use a long random community name, or SNMPv3.", f"edit {e.name}"))
    return out


def check_FR009(cfg: Config, objs: Objects, pols: list) -> list:
    """A policy that is switched off but still in the list."""
    return [Finding("FR009", "info", p.line, f"policy {p.id} is disabled but still in the list",
                    "Delete it, or enable it with a comment saying why it waits.", f"edit {p.id}")
            for p in pols if p.status != "enable"]


def check_FR010(cfg: Config, objs: Objects, pols: list) -> list:
    """An address object that is 0.0.0.0/0 under another name: it behaves like `all` but hides it."""
    out = []
    for name, e in objs.addr.items():
        a, _, _ = objs.addr_set([name])
        if a and name != "all":
            out.append(Finding("FR010", "low", e.line, f"address object {name} is 0.0.0.0/0, the same as all",
                               "Delete it and name the real network.", f"edit {name}"))
    return out


def check_FR011(cfg: Config, objs: Objects, pols: list) -> list:
    """An accept policy for named hosts that allows every service."""
    out = []
    for p in pols:
        if p.status != "enable" or p.action != "accept" or p.negated or not is_any_svc(objs, p.service):
            continue
        if is_any_addr(objs, p.srcaddr) and is_any_addr(objs, p.dstaddr):
            continue   # FR001
        out.append(Finding("FR011", "medium", p.line, f"policy {p.id} allows every service between the named addresses",
                           "Replace ALL with the services the traffic needs.", f"edit {p.id}"))
    return out


def check_FR012(cfg: Config, objs: Objects, pols: list) -> list:
    """Address objects and groups that no policy and no group uses."""
    used = set()
    for p in pols:
        used |= set(p.srcaddr) | set(p.dstaddr)
    for members in objs.addrgrp.values():
        used |= set(members)
    out = []
    for name, e in list(objs.addr.items()) + [(n, None) for n in objs.addrgrp]:
        if name in used or name in ("all", "none"):
            continue
        line = e.line if e is not None else next((x.line for x in cfg.entries("firewall addrgrp") if x.name == name), 0)
        out.append(Finding("FR012", "low", line, f"address object {name} is not used by any policy or group",
                           "Delete it.", f"edit {name}"))
    return out


def check_FR013(cfg: Config, objs: Objects, pols: list) -> list:
    """A policy that names an address object that does not exist."""
    known = set(objs.addr) | set(objs.addrgrp) | {"all", "none", "any"}
    out = []
    for p in pols:
        for n in p.srcaddr + p.dstaddr:
            if n not in known and not n.startswith(("FIREWALL_AUTH", "SSLVPN", "FABRIC_DEVICE", "login.microsoftonline", "gmail", "G-Suite", "Microsoft", "Adobe", "Dropbox", "Skype", "Slack", "Office365", "Google", "Apple", "FortiGuard", "EMS", "Fortinet", "wildcard")):
                out.append(Finding("FR013", "medium", p.line, f"policy {p.id} uses address {n}, which is not defined",
                                   "Create the object or correct the name.", f"edit {p.id}"))
    return out


def check_FR014(cfg: Config, objs: Objects, pols: list) -> list:
    """Global settings: an idle timeout over 60 minutes, or weak crypto allowed."""
    g = cfg.single("system global")
    if g is None:
        return []
    out = []
    try:
        t = int((g.settings.get("admintimeout") or ["5"])[0])
    except ValueError:
        t = 5
    if t > 60:
        out.append(Finding("FR014", "low", g.line, f"admintimeout is {t} minutes", "set admintimeout 10", "config system global"))
    if (g.settings.get("strong-crypto") or ["enable"])[0] == "disable":
        out.append(Finding("FR014", "medium", g.line, "strong-crypto is disabled", "set strong-crypto enable", "config system global"))
    return out


RULES = [check_FR001, check_FR002, check_FR003, check_FR004, check_FR005, check_FR006, check_FR007, check_FR008, check_FR009,
         check_FR010, check_FR011, check_FR012, check_FR013, check_FR014]


def review_text(text: str) -> list:
    cfg = parse_config(text)
    objs = Objects(cfg)
    pols = policies(cfg)
    found: list = []
    for rule in RULES:
        found.extend(rule(cfg, objs, pols))
    for n, t in cfg.unparsed:
        found.append(Finding("FR000", "info", n, "line not understood by the reader", "Check the line by hand.", t))
    for note in cfg.notes:
        found.append(Finding("FR000", "info", 0, note, "Check the input.", ""))
    found.sort(key=lambda f: (f.line, f.rule))
    return found


def review_file(path: Path) -> list:
    return review_text(path.read_text(encoding="utf-8", errors="replace"))


def format_text(name: str, found: list) -> str:
    real = [f for f in found if f.rule != "FR000"]
    lines = [f"{name}: {len(real)} finding(s)"]
    for f in found:
        lines.append(f"  {f.rule} {f.severity:<8} line {f.line:<4} {f.message}")
        if f.rule != "FR000":
            lines.append(f"      fix: {f.fix}")
    return "\n".join(lines)


def main(argv: list | None = None) -> int:
    p = argparse.ArgumentParser(description="Review FortiOS configurations saved as text.")
    p.add_argument("files", nargs="+")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", choices=SEVERITIES, default="low", help="exit 1 when a finding is at least this severe")
    args = p.parse_args(argv)
    worst, report = -1, {}
    for name in args.files:
        found = review_file(Path(name))
        report[name] = found
        for f in found:
            if f.rule != "FR000":
                worst = max(worst, SEVERITIES.index(f.severity))
    if args.format == "json":
        print(json.dumps({k: [f.as_dict() for f in v] for k, v in report.items()}, indent=2))
    else:
        print("\n".join(format_text(k, v) for k, v in report.items()))
    return 1 if worst >= SEVERITIES.index(args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
