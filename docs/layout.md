# Layout

```
docker-compose.yml        the four containers and three networks
camera/mediamtx.yml       the stand-in camera (RTSP + WebRTC, ffmpeg test pattern)
helpcall/                 two browsers share a screen: server.py, static/, tests/
edge/                     the site router: WireGuard, iptables NAT + firewall
hub/app/                  FastAPI monitor: probe.py (layers), db.py (pool), main.py (API), dashboard.html
hub/tests/                offline tests for the probe layer
scripts/verify.py         end-to-end proof, both faults
demo/record.mjs           Playwright recording of the dashboard through both faults
docs/                     last_run.json, demo.gif, demo.mp4, security.md, vuln-and-iam.md, iot.md and the run files of each slice
security/                 Wazuh rules and decoders, sensors, playbooks, respond.py, junos_review.py, vuln/ (Nuclei, ZAP, CVE triage), iam/ (Keycloak realm, checks), tests
iot/                      the smart lock slice: lock simulator, vendor cloud stand-in, connector, diagnosis tool, tests (iot/README.md)
esp32/                    the smart doormat slice: lib/doormat_core (device logic), firmware/, web/ (control page), host/ (emulation), tests/, qemu/, wokwi/ (esp32/README.md)
wire/                     the handshake slice: synprint.py (SYN reader), probe_server.py, bpf/ (eBPF TC handshake timer), lab.sh, tests/, mutants.py (wire/README.md)
fortigate/                the FortiGate slice: fortireview.py (policy reviewer), lab/ (VLAN switch, guests, applier), samples/, tests/ (fortigate/README.md)
```
