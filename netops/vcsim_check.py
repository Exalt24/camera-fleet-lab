"""Run a virtual machine lifecycle on a simulated VMware ESXi host with govc.

vcsim and govc are VMware's own simulator and command line client (github.com/vmware/govmomi).
Point VCSIM and GOVC at them, or put both on PATH:  python vcsim_check.py
No real hypervisor is involved.
"""
import os
import shutil
import subprocess
import sys
import time

VCSIM = os.environ.get("VCSIM") or shutil.which("vcsim")
GOVC = os.environ.get("GOVC") or shutil.which("govc")


def govc(*args, check=True):
    env = dict(os.environ, GOVC_URL="https://user:pass@127.0.0.1:8989/sdk", GOVC_INSECURE="1")
    return subprocess.run([GOVC, *args], env=env, check=check, capture_output=True, text=True, timeout=30).stdout


def wait_for(probe):
    for _ in range(50):
        try:
            return probe()
        except Exception:
            time.sleep(0.3)
    return probe()


def main():
    if not (VCSIM and GOVC):
        sys.exit("vcsim and govc are needed")
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    sim = subprocess.Popen([VCSIM, "-esx", "-l", "127.0.0.1:8989"], **quiet)
    try:
        about = wait_for(lambda: govc("about"))
        assert "ESXi" in about, about
        print(about)
        print(govc("host.info"))
        govc("vm.create", "-m", "1024", "-c", "1", "-on=false", "lab-vm01")
        govc("vm.power", "-on", "lab-vm01")
        govc("snapshot.create", "-vm", "lab-vm01", "before-patch")
        assert "before-patch" in govc("snapshot.tree", "-vm", "lab-vm01")
        govc("snapshot.revert", "-vm", "lab-vm01", "before-patch")
        print(govc("vm.info", "lab-vm01"))
        print("OK")
    finally:
        sim.terminate()
        sim.wait(timeout=10)


if __name__ == "__main__":
    main()
