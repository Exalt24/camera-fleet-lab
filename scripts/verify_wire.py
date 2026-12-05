# LIFESPAN: permanent
"""End-to-end check of the wire/ slice. Needs Docker with a kernel that allows eBPF and netem (Docker Desktop's WSL2 kernel does).

Builds wire/Dockerfile, runs it privileged (wire/lab.sh makes a client network namespace and a veth pair inside the one
container), then judges what came out:

  * the AF_PACKET sniffer read the client's SYN and named the stack from its option order,
  * the TTL arithmetic gave the right start value and hop count,
  * the User-Agent was compared with the wire and a lie was reported,
  * the eBPF handshake timer matched the delay the client was given (none, 40 ms, 80 ms).

Exit 0 only when every check passes. The result is written to docs/wire_last_run.json (one run on one machine).
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "camera-fleet-wire"
LINUX_OPTIONS = "MSS,SACK,TS,NOP,WS"


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)


def read_cases(out: Path) -> dict:
    cases = {}
    for path in sorted(out.glob("case_*.json")):
        text = path.read_text(encoding="utf-8").strip()
        cases[path.stem.removeprefix("case_")] = json.loads(text) if text else None
    return cases


def read_rtts(out: Path) -> dict[int, int]:
    """client port -> handshake round trip in microseconds, from the eBPF timer."""
    rtts = {}
    for line in (out / "rtt.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            rtts[row["cport"]] = row["rtt_us"]
    return rtts


def judge(cases: dict, rtts: dict[int, int]) -> list[tuple[str, bool, str]]:
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    def rtt_of(case: str):
        body = cases.get(case)
        return rtts.get(body["client_port"]) if body else None

    for name in ("plain", "slow40", "slow80", "far4", "windows_header", "windows_header_ttl128"):
        body = cases.get(name)
        wire = (body or {}).get("wire")
        check(f"{name}: the sniffer read the client's SYN", wire is not None)
        if wire:
            check(f"{name}: stack named from the option order", wire["family"] == "linux" and wire["options"] == LINUX_OPTIONS, wire["options"])

    plain = cases.get("plain") or {}
    check("plain: header and wire agree", plain.get("contradictions") == [], str(plain.get("contradictions")))
    check("plain: no hops between client and server", (plain.get("wire") or {}).get("hops") == 0)

    far = (cases.get("far4") or {}).get("wire") or {}
    check("far4: observed TTL 60 is read as start 64, 4 hops", far.get("initial_ttl") == 64 and far.get("hops") == 4, str(far))

    win = cases.get("windows_header") or {}
    check("windows_header: a Windows header over a Linux SYN is reported", win.get("contradictions") == ["ua_windows_wire_linux"], str(win.get("contradictions")))

    win128 = cases.get("windows_header_ttl128") or {}
    got = set(win128.get("contradictions") or [])
    check("windows_header_ttl128: header lie and TTL-vs-options both reported", got == {"ua_windows_wire_linux", "ttl_does_not_match_options"}, str(sorted(got)))

    for case, low, high in (("plain", 0, 10_000), ("slow40", 38_000, 60_000), ("slow80", 78_000, 110_000)):
        value = rtt_of(case)
        check(f"{case}: eBPF handshake RTT in {low // 1000} to {high // 1000} ms", value is not None and low <= value <= high, f"{value} us")
    return checks


def main() -> int:
    build = run(["docker", "build", "-q", "-t", IMAGE, str(ROOT / "wire")])
    if build.returncode:
        print("docker build failed:\n" + build.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        result = run(["docker", "run", "--rm", "--privileged", "-v", f"{out}:/out", IMAGE], timeout=240)
        if result.returncode or not (out / "done").exists():
            problem = out / "error.txt"
            print("lab run failed:", result.stdout, result.stderr, problem.read_text(encoding="utf-8") if problem.exists() else "")
            return 2
        if (out / "error.txt").exists():
            print("lab reported:", (out / "error.txt").read_text(encoding="utf-8"))
        cases, rtts = read_cases(out), read_rtts(out)
    checks = judge(cases, rtts)
    for name, ok, detail in checks:
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))
    passed = sum(ok for _, ok, _ in checks)
    summary = {
        "when": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "passed": passed,
        "total": len(checks),
        "rtt_us_by_case": {c: rtts.get((cases.get(c) or {}).get("client_port")) for c in cases},
        "checks": [{"name": n, "ok": ok} for n, ok, _ in checks],
    }
    if "--no-save" not in sys.argv:  # the mutation run judges many broken builds and must not overwrite the saved run
        (ROOT / "docs" / "wire_last_run.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"{passed}/{len(checks)} checks passed")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
