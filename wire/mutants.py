"""Break one line at a time and require the checks to turn red.

    python wire/mutants.py          # the Python rules, judged by the unit tests (seconds)
    python wire/mutants.py --bpf    # the eBPF programs, judged by scripts/verify_wire.py in Docker (about a minute each)

Every edit is a single-line replace, so a file's line endings never matter. The original file is put back even when a
run is interrupted. A mutant the checks do not catch is printed as SURVIVED and the exit code is 1.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

WIRE = Path(__file__).resolve().parent
ROOT = WIRE.parent

PY_MUTANTS = [
    ("synprint.py", "a SYN-ACK is accepted", "if not (flags & TH_SYN) or (flags & TH_ACK):", "if not (flags & TH_SYN):"),
    ("synprint.py", "an option length of 1 is accepted", "if length < 2 or i + length > len(raw):", "if length < 1 or i + length > len(raw):"),
    ("synprint.py", "a later fragment is parsed", "if flags_frag & 0x1FFF:", "if flags_frag & 0x1FF0:"),
    ("synprint.py", "IP options are ignored", "ihl = (ip[0] & 0x0F) * 4", "ihl = 20"),
    ("synprint.py", "a TTL equal to the start value rounds up", "if observed <= start:", "if observed < start:"),
    ("synprint.py", "the TTL always matches the stack", "return initial_ttl(syn.ttl) == FAMILY_INITIAL_TTL[fam]", "return True"),
    ("synprint.py", "a Windows header is never recognised", 'if "windows" in ua:', 'if "windows" in ua and False:'),
    ("synprint.py", "an unknown header counts as a lie", 'if claimed != "unknown" and wire != "unknown" and claimed != wire:', "if claimed != wire:"),
    ("synprint.py", "an unknown stack counts as a TTL lie", "if ttl_matches_family(syn) is False:", "if ttl_matches_family(syn) is not True:"),
    ("synprint.py", "the DF bit is always false", "df=bool(flags_frag & 0x4000),", "df=False,"),
    ("probe_server.py", "the table grows one past its limit", "while len(self._rows) > self._limit:", "while len(self._rows) > self._limit + 1:"),
    ("probe_server.py", "a refreshed SYN keeps its old place", "self._rows.pop(key, None)", "pass"),
    ("probe_server.py", "a missing SYN is not reported", 'body["contradictions"] = ["no_syn_seen"]', 'body["contradictions"] = []'),
    ("browser_checks.py", "a Windows platform is read as macOS", 'return "windows"', 'return "macos"'),
    ("browser_checks.py", "the page platform never meets the wire", 'if plat != "unknown" and wire_family != "unknown" and plat != wire_family:', "if False:"),
    ("browser_checks.py", "the page platform never meets the header", 'if plat != "unknown" and ua_family != "unknown" and plat != ua_family:', "if False:"),
    ("browser_checks.py", "a software GPU on Linux is flagged too", 'if renderer_is_software(report) and "linux" != plat:', "if renderer_is_software(report):"),
    ("browser_checks.py", "a software GPU is never recognised", "return bool(SOFTWARE_GPU.search(str(gl)))", "return False"),
    ("browser_checks.py", "a fallback WebGPU adapter is ignored", 'if adapter.get("fallback") is True:', "if False:"),
    ("browser_checks.py", "a failed WebAssembly run passes", 'if (report.get("wasm") or {}).get("ok") is not True:', 'if (report.get("wasm") or {}).get("ok") is False:'),
    ("browser_checks.py", "navigator.platform is read before the client hints platform", 'for key in ("uaDataPlatform", "platform"):', 'for key in ("platform", "uaDataPlatform"):'),
    ("probe_server.py", "an oversize report is accepted", "if not 0 < length <= MAX_REPORT_BYTES:", "if not 0 < length:"),
    ("probe_server.py", "page contradictions are dropped from the answer", 'body["contradictions"] = body["contradictions"] + body["browser_contradictions"]', "pass"),
]

BPF_MUTANTS = [
    ("bpf/hsrtt.bpf.c", "the SYN-ACK entry is kept, so later ACKs are timed too", "bpf_map_delete_elem(&synack_at, &key);", ""),
    ("bpf/hsrtt.bpf.c", "the round trip is divided by a thousand", "__u64 rtt = bpf_ktime_get_ns() - *sent;", "__u64 rtt = (bpf_ktime_get_ns() - *sent) / 1000;"),
    ("bpf/hsrtt.bpf.c", "the ingress key is not swapped", ".sport = tcp->dest, .cport = tcp->source", ".sport = tcp->source, .cport = tcp->dest"),
    ("bpf/hsrtt.bpf.c", "the egress program stamps every packet", "if (!tcp || !tcp->syn || !tcp->ack)", "if (!tcp)"),
]


def judge_python() -> bool:
    result = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", str(WIRE / "tests")],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=120)
    return result.returncode == 0


def judge_bpf() -> bool:
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / "verify_wire.py"), "--no-save"], capture_output=True,
                            text=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=540)
    return result.returncode == 0


def run(mutants, judge) -> int:
    survived = 0
    for name, label, old, new in mutants:
        path = WIRE / name
        original = path.read_bytes()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            print(f"BAD PATTERN ({text.count(old)} matches) {name}: {label}")
            survived += 1
            continue
        try:
            path.write_bytes(text.replace(old, new, 1).encode("utf-8"))
            clean = judge()
        finally:
            path.write_bytes(original)
        print(("SURVIVED " if clean else "caught   ") + f"{name}: {label}")
        survived += clean
    print(f"{len(mutants) - survived} of {len(mutants)} caught")
    return survived


if __name__ == "__main__":
    bpf = "--bpf" in sys.argv
    sys.exit(1 if run(BPF_MUTANTS if bpf else PY_MUTANTS, judge_bpf if bpf else judge_python) else 0)
