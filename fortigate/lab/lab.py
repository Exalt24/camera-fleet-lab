#!/usr/bin/env python3
"""Start the FortiGate lab on one Windows machine with no administrator rights, and run its checks.

Everything is a user process: the VLAN switch (vswitch.py) and QEMU guests joined to it with `-netdev stream` TCP links, so no
tap device or bridge is needed. Guests are Alpine Linux virt (booted straight from the ISO's kernel and initramfs, 256 MB each,
driven over a serial console). `start_fortigate` is written for the FortiGate-VM image (a user-mode management
port with SSH and HTTPS forwarded to loopback, a WAN stream port and a trunk stream port for the four VLANs). It has not been run: the image step is open.

    python lab.py selftest                       # three guests and the switch: VLAN isolation proven with real guests


QEMU is taken from --qemu-dir (default C:\\Lab\\qemu, QEMU 11.1.0 with WHPX, unpacked without administrator rights). The WHPX flags
that worked there are kernel-irqchip=on, -no-reboot and -rtc base=utc.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from console import Console  # noqa: E402

NO_WINDOW = 0x08000000 if os.name == "nt" else 0

VLANS = {"cameras": 10, "office": 20, "guest": 30, "servers": 40, "wan": 900}
# name -> (switch TCP port, VLAN name, address with prefix, default gateway or None)
GUESTS = {
    "cam":    (15011, "cameras", "10.10.10.11/24", "10.10.10.1"),
    "office": (15012, "office",  "10.10.20.11/24", "10.10.20.1"),
    "guest":  (15013, "guest",   "10.10.30.11/24", "10.10.30.1"),
    "rec":    (15014, "servers", "10.10.40.10/24", "10.10.40.1"),
    "inet":   (15015, "wan",     "203.0.113.1/24", None),
}
FGT_TRUNK_PORT, FGT_WAN_PORT = 15003, 15002
SERIAL = {"cam": 5111, "office": 5112, "guest": 5113, "rec": 5114, "inet": 5115, "fgt": 5110}


def switch_ports(only: list | None = None) -> list:
    ports = [f"fgt-trunk:{FGT_TRUNK_PORT}:trunk:10,20,30,40", f"fgt-wan:{FGT_WAN_PORT}:access:900"]
    for n, (tcp, vlan, _a, _g) in GUESTS.items():
        if only is None or n in only:
            ports.append(f"{n}:{tcp}:access:{VLANS[vlan]}")
    return ports


class Lab:
    def __init__(self, qemu_dir: str = r"C:\Lab\qemu", boot_dir: str = r"C:\Lab\fortigate\boot\boot", iso: str = r"C:\Lab\fortigate\dl\alpine-virt.iso"):
        self.qemu = str(Path(qemu_dir) / "qemu-system-x86_64w.exe")
        self.boot, self.iso = boot_dir, iso
        self.procs: dict = {}
        self.consoles: dict = {}

    def start_switch(self, ports: list) -> None:
        cmd = [sys.executable, str(HERE / "vswitch.py")] + [x for p in ports for x in ("--port", p)]
        self.procs["switch"] = subprocess.Popen(cmd, creationflags=NO_WINDOW, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @staticmethod
    def mac(name: str, idx: int = 0) -> str:
        return "52:54:00:fd:%02x:%02x" % (sum(name.encode()) & 0xFF, idx)

    def start_guest(self, name: str, tcp: int, serial: int, mem: int = 256) -> None:
        args = [self.qemu, "-accel", "whpx,kernel-irqchip=on", "-machine", "q35", "-m", str(mem), "-smp", "1", "-no-reboot",
                "-rtc", "base=utc", "-display", "none", "-name", f"fgtlab-{name}",
                "-kernel", self.boot + r"\vmlinuz-virt", "-initrd", self.boot + r"\initramfs-virt",
                "-append", "console=ttyS0 modules=loop,squashfs,sd-mod,iso9660,virtio_net quiet", "-cdrom", self.iso,
                "-netdev", f"stream,id=n0,addr.type=inet,addr.host=127.0.0.1,addr.port={tcp},server=off,reconnect-ms=500",
                "-device", f"virtio-net-pci,netdev=n0,mac={self.mac(name)}",
                "-serial", f"tcp:127.0.0.1:{serial},server=on,wait=off"]
        self.procs[name] = subprocess.Popen(args, creationflags=NO_WINDOW, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def start_fortigate(self, image: str, mem: int = 2048) -> None:
        """One FortiGate-VM: port1 management (user networking, SSH to 127.0.0.1:2222, HTTPS to 127.0.0.1:4443), port2 WAN, port3 trunk."""
        args = [self.qemu, "-accel", "whpx,kernel-irqchip=on", "-machine", "q35", "-m", str(mem), "-smp", "1", "-no-reboot",
                "-rtc", "base=utc", "-display", "none", "-name", "fgtlab-fortigate",
                "-drive", f"file={image},if=virtio,format=qcow2",
                "-netdev", "user,id=m0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:4443-:443", "-device", f"virtio-net-pci,netdev=m0,mac={self.mac('fgt', 1)}",
                "-netdev", f"stream,id=w0,addr.type=inet,addr.host=127.0.0.1,addr.port={FGT_WAN_PORT},server=off,reconnect-ms=500",
                "-device", f"virtio-net-pci,netdev=w0,mac={self.mac('fgt', 2)}",
                "-netdev", f"stream,id=t0,addr.type=inet,addr.host=127.0.0.1,addr.port={FGT_TRUNK_PORT},server=off,reconnect-ms=500",
                "-device", f"virtio-net-pci,netdev=t0,mac={self.mac('fgt', 3)}",
                "-serial", f"tcp:127.0.0.1:{SERIAL['fgt']},server=on,wait=off"]
        self.procs["fgt"] = subprocess.Popen(args, creationflags=NO_WINDOW, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def console(self, name: str, login: bool = True, timeout: float = 150) -> Console:
        if name not in self.consoles:
            c = Console(SERIAL[name])
            if login:
                c.login(timeout=timeout)
            self.consoles[name] = c
        return self.consoles[name]

    def configure_guest(self, name: str) -> None:
        _tcp, _vlan, addr, gw = GUESTS[name]
        c = self.console(name)
        cmds = ["ip link set eth0 up", f"ip addr add {addr} dev eth0"]
        if gw:
            cmds.append(f"ip route add default via {gw}")
        for cmd in cmds:
            st, out = c.run(cmd)
            if st != 0:
                raise RuntimeError(f"{name}: `{cmd}` failed: {out}")

    def stop(self) -> list:
        """Stop every process this lab started and report any that had to be killed or are still alive."""
        left = []
        for c in self.consoles.values():
            c.close()
        for n, p in self.procs.items():
            if p.poll() is None:
                p.terminate()
        for n, p in self.procs.items():
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(10)
            if p.poll() is None:
                left.append(n)
        return left


def ping(c: Console, target: str, count: int = 2, wait: int = 2) -> bool:
    st, _ = c.run(f"ping -c {count} -W {wait} {target}", timeout=30)
    return st == 0


def selftest(args) -> int:
    """Three guests on the switch: two in VLAN 10, one in VLAN 40 with an address in the same /24. Same VLAN must answer, the other VLAN must not."""
    lab = Lab(args.qemu_dir)
    log = []

    def say(msg):
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {msg}"
        log.append(line)
        print(line, flush=True)

    try:
        say("vswitch ports: cam:15011 access 10, office:15012 access 10 (for this test), rec:15014 access 40")
        lab.start_switch([f"cam:{GUESTS['cam'][0]}:access:10", f"office:{GUESTS['office'][0]}:access:10", f"rec:{GUESTS['rec'][0]}:access:40"])
        t0 = time.time()
        for n in ("cam", "office", "rec"):
            lab.start_guest(n, GUESTS[n][0], SERIAL[n])
        for n in ("cam", "office", "rec"):
            lab.console(n)
        say(f"three Alpine guests logged in {time.time() - t0:.0f} s after start (QEMU {args.qemu_version})")
        addrs = {"cam": "10.99.0.11/24", "office": "10.99.0.12/24", "rec": "10.99.0.13/24"}
        for n, a in addrs.items():
            lab.console(n).run("ip link set eth0 up")
            lab.console(n).run(f"ip addr add {a} dev eth0")
        ok = True
        for src, dst, want in (("cam", "office", True), ("office", "cam", True), ("cam", "rec", False), ("rec", "office", False)):
            got = ping(lab.console(src), addrs[dst].split("/")[0])
            verdict = "PASS" if got == want else "FAIL"
            ok &= got == want
            say(f"{verdict}  {src} -> {dst} ping {'answered' if got else 'unanswered'} (expected {'answer' if want else 'no answer'})")
        say("arp table on cam: " + lab.console("cam").run("ip neigh")[1].replace("\n", " | "))
    finally:
        left = lab.stop()
        say("stopped every process" + (f", still alive: {left}" if left else ""))
    if args.save:
        Path(args.save).write_text("\n".join(log) + "\n", encoding="utf-8")
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("selftest")
    st.add_argument("--qemu-dir", default=r"C:\Lab\qemu")
    st.add_argument("--qemu-version", default="11.1.0")
    st.add_argument("--save")
    args = ap.parse_args(argv)
    return selftest(args)


if __name__ == "__main__":
    sys.exit(main())
