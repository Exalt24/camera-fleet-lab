# fortigate

A FortiOS policy reviewer, a VLAN switch for QEMU guests, an idempotent configuration applier for a FortiGate-VM and the topology that joins them, all running as ordinary user processes on one Windows machine.

**Status in one line:** the reviewer, the switch and the guests ran and are tested. The configuration applier and the FortiGate-VM launch code are written and tested against an in-memory stand-in only, because the FortiGate-VM image is not on this machine yet (see [Open item](#open-item-the-fortigate-vm-image)).

## What ran

| Piece | Result |
|---|---|
| `fortireview.py` reads `show full-configuration` text | 14 rules, 125 tests, 52 of 52 deliberate breakages turn a test red. Clean sample: 0 findings. Three samples with planted faults: every planted fault found (6, 4 and 7 findings), nothing else |
| `lab/vswitch.py`, a VLAN-aware learning switch over QEMU `-netdev stream` | 27 tests, 10 of 10 breakages caught. Real run: three Alpine Linux guests under QEMU 11.1.0 with WHPX, two on VLAN 10 and one on VLAN 40 with an address in the same /24. The two answered each other and neither could reach the third (`docs/test-runs/2026-11-29-fortigate-vlan-switch-selftest.txt`) |
| `lab/fortigate_config.py`, the lab configuration as data plus an applier that reads every table back | 57 tests including 40 seeded random starting states with refused and silently dropped entries, 11 of 11 breakages caught. On the stand-in the second run sends nothing |
| CI | `.github/workflows/ci.yml`, job `fortigate-offline`: the 209 tests and the full mutation run on a Linux runner, no FortiGate involved |

## The reviewer

```
python fortigate/fortireview.py fortigate/samples/fault-*.conf
python fortigate/fortireview.py firewall.conf --format json --fail-on high
```

| Rule | Looks for |
|---|---|
| FR001 | an accept policy for any source, any destination and any service (critical from the WAN side or from `any`) |
| FR002 | logging off, or `logtraffic utm` with no security profile attached |
| FR003 | no explicit, logged deny of everything as the last policy |
| FR004 | a policy shadowed by an earlier one: subnets, ranges, groups, zones, service groups and schedules are resolved before comparing |
| FR005 | administration over http or telnet on an interface, or `admin-telnet enable` |
| FR006 | an administrator with no trusted host limit |
| FR007 | management services open on a WAN interface |
| FR008 | an SNMP community named public or private |
| FR009 | a disabled policy left in the list |
| FR010 | an address object that is 0.0.0.0/0 under another name |
| FR011 | an accept for named hosts that allows every service |
| FR012 | an address object nobody uses |
| FR013 | a policy that names an address object that does not exist |
| FR014 | an admin timeout over 60 minutes, or `strong-crypto` disabled |

It reads text, so it needs no device. It was written from Fortinet's CLI reference and run on the samples in `samples/`, which are written in the format of `show full-configuration` on FortiOS 7.4. A line it does not understand is listed as FR000, never dropped.

## The topology

```
alpine guests (cam, office, guest, rec)   one QEMU process each, 256 MB, serial console
        |  -netdev stream (TCP, no tap device)
   vswitch.py   access ports: VLAN 10 cameras, 20 office, 30 guest, 40 servers, 900 wan
        |  trunk port 10,20,30,40            wan port 900 -> inet guest 203.0.113.1
   FortiGate-VM (port1 management on user networking, port2 wan, port3 trunk with four VLAN sub-interfaces)
```

The firewall policy the applier writes: cameras reach only the recorder on tcp 8554, the office reaches the recorder and the internet stand-in with source NAT, the guest network reaches only the internet stand-in inside a schedule, and a last policy denies and logs everything else.

## Run it

```
pip install -r fortigate/requirements.txt
python -m pytest fortigate/tests -q
python fortigate/tests/run_mutations.py --jobs 4
python fortigate/lab/lab.py selftest            # needs QEMU with WHPX and the Alpine boot files, see docs/fortigate.md
python fortigate/lab/fortigate_config.py render # the CLI the applier would send
```

## Open item: the FortiGate-VM image

The image comes from the Fortinet support portal behind a free FortiCloud account. The sign-up page asks for an hCaptcha check before it sends the email code, so that step needs a person. The details are in [`docs/fortigate.md`](https://github.com/Exalt24/camera-fleet-lab/blob/master/docs/fortigate.md). Until the image is in `C:\Lab\fortigate\fortios.qcow2` nothing here has run against a FortiGate-VM, the license, the policy list, the log lines and the induced fault.
