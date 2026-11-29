# FortiGate slice

What it is, how it runs, what was measured and where it stops. The short version is in [`fortigate/README.md`](../fortigate/README.md).

## What it is

The camera site model in this repo uses Linux `iptables` as its firewall. This slice adds the same job on a Fortinet firewall: a FortiOS policy reviewer that works on saved configuration text, a VLAN switch so QEMU guests can sit on separate VLANs without administrator rights, an applier that writes a FortiGate configuration and reads every table back, and the launch code that joins a FortiGate-VM to the guests.

Four VLANs hang off one trunk port: cameras (10, 10.10.10.0/24), office (20), guest (30) and servers (40, where the recorder lives, so camera traffic to it crosses the firewall). The WAN side is VLAN 900 with an internet stand-in guest at 203.0.113.1, and the firewall's WAN address is 203.0.113.2.

## What ran, with the numbers

All of it on one Windows 11 machine, one run each, no administrator rights.

| What | Result | Saved output |
|---|---|---|
| Reviewer tests | 125 passed | [`2026-11-29-fortigate-pytest.txt`](test-runs/2026-11-29-fortigate-pytest.txt) |
| Switch tests | 27 passed (26 on the forwarding function, one real run over TCP) | same file |
| Applier tests | 57 passed, 40 of them seeded random starting states | same file |
| Mutation run | 73 of 73 deliberate breakages (52 reviewer, 11 applier, 10 switch) turn a test red; the first run caught 71 and the 2 survivors each got a test | [`2026-11-29-fortigate-mutations.txt`](test-runs/2026-11-29-fortigate-mutations.txt) |
| Reviewer on the samples | clean sample 0 findings; the three fault samples 6, 4 and 7 findings, each one a planted fault | [`2026-11-29-fortigate-review-samples.txt`](test-runs/2026-11-29-fortigate-review-samples.txt) |
| VLAN isolation with real guests | 3 Alpine Linux guests under QEMU 11.1.0 and WHPX logged in 3 s after start; same-VLAN pings answered, cross-VLAN pings unanswered, 4 of 4 as expected | [`2026-11-29-fortigate-vlan-switch-selftest.txt`](test-runs/2026-11-29-fortigate-vlan-switch-selftest.txt) |

### What the first runs found

- The reader replaced a table when the same `config` block appeared twice, so a policy that named an address defined in the second block read as an undefined name. A test with a second `config firewall address` block found it. The reader now merges them.
- An `end` with no `next` before it left the entry open and swallowed the next table. Found by a deliberate breakage that no test covered; it has a test now.
- A negated policy was still compared for shadowing, and a trunk that received a frame for a VLAN it does not carry was only caught because no access port happened to carry that VLAN. Both were mutants that survived the first run.
- The applier's readback was redundant while the stand-in answered with an error line. A device that accepts an entry and silently keeps nothing would have passed, so a test with such a device now pins the readback.
- The first guest console run timed out with no output: QEMU drops serial output printed before a client connects. The console helper now sends a newline until a login prompt shows.

## How to run

```
pip install -r fortigate/requirements.txt
python -m pytest fortigate/tests -q
python fortigate/tests/run_mutations.py --jobs 4
python fortigate/fortireview.py fortigate/samples/fault-*.conf
```

The guest check needs QEMU with WHPX (no administrator rights; this machine's copy is 11.1.0 in `C:\Lab\qemu`, unpacked from the installer) and the Alpine Linux virt ISO 3.24.4 (sha256 157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f). The kernel and initramfs are extracted from the ISO with `tar -xf` (Windows' own bsdtar reads ISO files) into `C:\Lab\fortigate\boot\boot`. The WHPX flags that worked: `-accel whpx,kernel-irqchip=on`, `-no-reboot`, `-rtc base=utc`. Then `python fortigate/lab/lab.py selftest`.

## Open item: the FortiGate-VM image

The FortiGate-VM (KVM) image is downloaded from the Fortinet support portal with a free FortiCloud account. On 2026-11-29 the sign-up page (`support.fortinet.com/cred/#/sign-up`) accepted the email address and then showed "Captcha Verification for Enhanced Security ... PLEASE CONFIRM YOU'RE NOT A ROBOT", an hCaptcha checkbox, before it would send the email code. The log-in page asks for a typed image code as well. A human check is a step for a person, so the run stopped there and no image was downloaded. Nothing in this slice has run against a FortiGate-VM: the license activation, the applier, the policy list in the GUI, the allowed and denied log lines, the reachability matrix through the firewall and the induced fault are all still to do. With the image in place the order is: start the switch and guests (`lab.py`), boot the FortiGate-VM, set the admin password over the serial console, run `fortigate_config.py apply` twice, then run the matrix from the guests.

## Limits

- The reviewer and the applier were written from Fortinet's CLI reference and tested on text and on an in-memory stand-in. A setting name or default that differs on a given FortiOS release shows up as an unparsed line (reviewer) or a refused entry (applier), never silently.
- The FortiGate-VM evaluation license has no FortiGuard subscriptions, so antivirus, web filtering and IPS signatures would not update. The policies here use none of them.
- The guests are Alpine Linux with BusyBox tools: they stand in for a camera, an office PC, a guest PC, a recorder and an internet host. They carry no real camera stream.
- One machine, one run. Throughput through the firewall under QEMU says nothing about a hardware appliance and was not measured.
- CI runs the offline tests and the mutation run only. It never starts a FortiGate, since the image and its license are tied to an account.
