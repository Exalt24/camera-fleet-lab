#!/usr/bin/env python3
"""Mutation controls for fortigate/fortireview.py.

For each mutant this copies the reviewer to a temp folder, breaks one guard in a known way, points the test file at the copy
(FORTIREVIEW_PATH) and runs pytest. A mutant is CAUGHT when pytest fails. A mutant that leaves every test green means a test is
missing, and this script exits 1. A mutant whose anchor text is no longer in the code is reported as ANCHOR MISSING and also exits 1
(a renamed line would otherwise turn a mutant into a no-op).

  14 mutants switch one rule off (its function returns nothing)
  the rest each break one guard inside the reader, the object resolution or a rule: a severity, a default, a comparison

    python fortigate/tests/run_mutations.py [--save docs/test-runs/2026-11-29-fortigate-mutations.txt] [--check-anchors] [--jobs 8]
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
FORTIGATE = HERE.parent
SOURCE = FORTIGATE / "fortireview.py"

RULE_NAMES = [f"check_FR{n:03d}" for n in range(1, 15)]

MUTANTS = [
    ("FR001 critical severity from the WAN side dropped",
     'sev = "critical" if is_any_intf(p.srcintf) or any(objs.is_wan(i) for i in p.srcintf) else "high"', 'sev = "high"'),
    ("a 0.0.0.0/0 object is no longer read as all",
     "elif net.prefixlen == 0:", "elif False:"),
    ("address groups are not expanded",
     "if n in self.addrgrp:", "if False:"),
    ("service groups are not expanded",
     "elif n in self.svcgrp and n not in seen:", "elif False:"),
    ("shadowing ignores the schedule",
     "and covers_sched(pi.schedule, pj.schedule)):", "):"),
    ("a disabled earlier policy still shadows",
     "if pi.status != \"enable\" or pi.negated:", "if pi.negated:"),
    ("a negated later policy is still compared",
     "if pj.status != \"enable\" or pj.negated:", "if pj.status != \"enable\":"),
    ("a host is said to cover its whole subnet (containment becomes equality)",
     "n.subnet_of(o)", "n == o"),
    ("a deny shadowed by an accept is only low",
     'sev, what = "high", "a deny that never matches"', 'sev, what = "low", "a deny that never matches"'),
    ("zones are not expanded into their interfaces",
     "out |= set(self.zones.get(n, []))", "pass"),
    ("`any` as an outer interface no longer covers everything",
     'if "any" in outer:\n            return True', 'if False:\n            return True'),
    ("a final deny that does not log is accepted",
     'and last.logtraffic == "all" and not last.negated)', "and not last.negated)"),
    ("the final policy check looks at the first policy",
     "last = pols[-1]", "last = pols[0]"),
    ("utm logging with no profile is accepted",
     'elif p.logtraffic == "utm" and p.action == "accept" and not p.has_utm:', "elif False:"),
    ("http and telnet on an interface are not read",
     'bad = INSECURE_ACCESS & set(e.get("allowaccess", []))', "bad = set()"),
    ("global admin-telnet is not read",
     '(g.settings.get("admin-telnet") or [""])[0] == "enable"', "False"),
    ("a 0.0.0.0 trusted host counts as a limit",
     "open_host = any(len(h) >= 2 and h[0] == \"0.0.0.0\" and h[1] == \"0.0.0.0\" for h in hosts)", "open_host = False"),
    ("an interface named wan is not a WAN interface",
     'return name.lower().startswith("wan")', "return False"),
    ("role wan is not a WAN interface",
     'if e is not None and e.first("role") == "wan":', "if False:"),
    ("a negated policy is still reported as any-any",
     'if p.status != "enable" or p.action != "accept" or p.negated:\n            continue\n        if is_any_addr',
     'if p.status != "enable" or p.action != "accept":\n            continue\n        if is_any_addr'),
    ("any-any no longer needs the service to be ALL",
     "is_any_addr(objs, p.srcaddr) and is_any_addr(objs, p.dstaddr) and is_any_svc(objs, p.service):\n            sev",
     "is_any_addr(objs, p.srcaddr) and is_any_addr(objs, p.dstaddr):\n            sev"),
    ("FR011 also reports the any-any policy",
     "if is_any_addr(objs, p.srcaddr) and is_any_addr(objs, p.dstaddr):\n            continue   # FR001",
     "if False:\n            continue   # FR001"),
    ("IP ranges are not read",
     'elif kind == "iprange":', "elif False:"),
    ("unset does not remove a setting",
     "target.pop(key, None)", "pass"),
    ("append replaces instead of adding",
     "target.setdefault(key, []).extend(rest[1:])", "target[key] = rest[1:]"),
    ("a second config block replaces the first",
     "if name in holder:      # a second", "if False:      # a second"),
    ("an `end` with no `next` leaves the entry open",
     "if isinstance(top, Entry):      # an `end` with no `next`", "if False:      # an `end` with no `next`"),
    ("an admin timeout of 120 minutes is accepted",
     "if t > 60:", "if t > 600:"),
    ("strong-crypto disable is not read",
     '(g.settings.get("strong-crypto") or ["enable"])[0] == "disable"', "False"),
    ("the input size limit is gone",
     'if len(text.encode("utf-8", "replace")) > MAX_BYTES:', "if False:"),
    ("`all` is reported as an undefined address",
     '| {"all", "none", "any"}', '| {"none"}'),
    ("a group member counts as unused",
     "for members in objs.addrgrp.values():\n        used |= set(members)", "for members in []:\n        used |= set(members)"),
    ("negate flags are not read",
     'neg = any(e.first(k) == "enable" for k in ("srcaddr-negate", "dstaddr-negate", "service-negate"))', "neg = False"),
    ("the command line always exits 0",
     "return 1 if worst >= SEVERITIES.index(args.fail_on) else 0", "return 0"),
    ("FR009 reports the enabled policies instead of the disabled ones",
     "for p in pols if p.status != \"enable\"]", "for p in pols if p.status == \"enable\"]"),
    ("a line the reader does not understand is dropped",
     "unparsed.append((n, line[:80]))\n    if len(stack) > 1:", "pass\n    if len(stack) > 1:"),
    ("a missing end is not noted",
     'notes.append("the text ends inside a config block (a missing `end`)")', "pass"),
    ("SNMP community names are matched against private only",
     "if e.first(\"name\").lower() in DEFAULT_SNMP_NAMES:", "if e.first(\"name\") in {\"private\"}:"),
]

CONFIG_MUTANTS = [
    ("a missing key is not a difference",
     "    if have is None:\n        return False", "    if have is None:\n        return True"),
    ("multi-value settings are compared in order",
     "return sorted(want) == sorted(have)", "return list(want) == list(have)"),
    ("the write-only password is compared as text",
     "return bool(have)", "return list(want) == list(have)"),
    ("the readback after a write is skipped",
     "still = differs(settings, seen[path].get(name))", "still = []"),
    ("every entry is sent every time",
     "        if not bad:", "        if False:"),
    ("the table is not read again after a write",
     "seen[path] = current(device, path)\n        still", "still"),
    ("a refused entry is not reported",
     'result["failed"].append({"table": path, "entry": name, "keys": still or bad, "output": out.strip()[-200:]})', "pass"),
    ("unchanged entries are not counted",
     'result["unchanged"] += 1', "pass"),
    ("srcintf is no longer quoted",
     '"interface", "srcintf", "dstintf",', '"interface", "dstintf",'),
    ("a singleton table is not read back",
     "    if table.settings:\n        out[None] = table.settings", "    if False:\n        out[None] = table.settings"),
    ("a numeric entry name is quoted",
     'edit {q("name", name) if not name.isdigit() else name}', 'edit {q("name", name)}'),
]

SWITCH_MUTANTS = [
    ("an access port accepts a tagged frame",
     "            if tag not in (None, 0):\n                return []", "            if False:\n                return []"),
    ("a trunk accepts a VLAN it does not carry",
     "if tag is None or tag not in port.vlans:", "if tag is None:"),
    ("MAC learning ignores the VLAN",
     "self.table[(vid, src)] = in_port", "self.table[(0, src)] = in_port"),
    ("flooding crosses VLANs",
     "out_names = [n for n, p in self.ports.items() if n != in_port and vid in p.vlans]", "out_names = [n for n, p in self.ports.items() if n != in_port]"),
    ("a trunk gets untagged frames",
     'out.append((n, plain if p.mode == "access" else add_tag(plain, vid)))', "out.append((n, plain))"),
    ("a multicast source address is learned",
     "if not (src[0] & 1):", "if True:"),
    ("a frame for a host on its own port is flooded",
     "elif known is None:", "else:"),
    ("the priority bits are kept in the VLAN id",
     "return tci & 0x0FFF, frame[:12] + frame[16:]", "return tci, frame[:12] + frame[16:]"),
    ("an access port may carry several VLANs",
     'if mode == "access" and len(vlans) != 1:', "if False:"),
    ("VLAN ids are not range checked",
     "if not vlans or any(not 1 <= v <= 4094 for v in vlans):", "if not vlans:"),
]

# (label, source file, environment variable the tests read the module path from, mutants, derived rule-off mutants)
TARGETS = [
    ("fortireview.py", FORTIGATE / "fortireview.py", "FORTIREVIEW_PATH", MUTANTS, True),
    ("fortigate_config.py", FORTIGATE / "lab" / "fortigate_config.py", "FORTIGATE_CONFIG_PATH", CONFIG_MUTANTS, False),
    ("vswitch.py", FORTIGATE / "lab" / "vswitch.py", "VSWITCH_PATH", SWITCH_MUTANTS, False),
]


def rule_off(src: str, name: str) -> tuple:
    m = re.search(rf'(def {name}\(.*?\) -> list:\n    """.*?"""\n)', src)
    if not m:
        return src, False
    return src.replace(m.group(1), m.group(1) + "    return []\n", 1), True


def build_mutants(src: str, mutants: list, with_rules: bool) -> list:
    out = []
    if with_rules:
        for name in RULE_NAMES:
            mutated, ok = rule_off(src, name)
            out.append((f"{name.replace('check_', '')} switched off", mutated if ok else None))
    for label, old, new in mutants:
        out.append((label, src.replace(old, new, 1) if src.count(old) == 1 else None))
    return out


def run_one(job: tuple) -> tuple:
    module, env_var, label, mutated, check_only = job
    if mutated is None:
        return module, label, "ANCHOR MISSING"
    if check_only:
        return module, label, "ANCHOR OK"
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / module
        target.write_text(mutated, encoding="utf-8")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(FORTIGATE))
        env[env_var] = str(target)
        r = subprocess.run([sys.executable, "-m", "pytest", str(FORTIGATE / "tests"), "-q", "-x", "-p", "no:cacheprovider"],
                           capture_output=True, text=True, encoding="utf-8", env=env, cwd=tmp, timeout=300)
    return module, label, "CAUGHT" if r.returncode != 0 else "SURVIVED"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--save")
    ap.add_argument("--check-anchors", action="store_true")
    ap.add_argument("--jobs", type=int, default=8)
    args = ap.parse_args(argv)
    jobs = []
    for module, path, env_var, mutants, with_rules in TARGETS:
        src = path.read_text(encoding="utf-8")
        for label, mutated in build_mutants(src, mutants, with_rules):
            jobs.append((module, env_var, label, mutated, args.check_anchors))
    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        results = list(ex.map(run_one, jobs))
    lines = [f"mutation run over {len(TARGETS)} modules, {len(results)} mutants"]
    for i, (module, label, verdict) in enumerate(results, 1):
        lines.append(f"{i:3d}  {verdict:<14} {module}: {label}")
    good = "ANCHOR OK" if args.check_anchors else "CAUGHT"
    for module, *_ in TARGETS:
        mine = [v for m, _, v in results if m == module]
        lines.append(f"{module}: {sum(1 for v in mine if v == good)} of {len(mine)} {'anchors found' if args.check_anchors else 'mutants caught by a red test run'}")
    n_good = sum(1 for _, _, v in results if v == good)
    lines.append(f"total: {n_good} of {len(results)}")
    text = "\n".join(lines)
    print(text)
    if args.save:
        Path(args.save).write_text(text + "\n", encoding="utf-8")
    return 0 if n_good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
