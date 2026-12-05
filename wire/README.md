# wire: what the TCP handshake says about the client

This slice reads the first packets of a connection on the server's own network interface, and uses them two ways: to name the kind of machine that sent the SYN, and to time the handshake with eBPF.

A User-Agent header is chosen by the client. The SYN is chosen by its kernel. When the two disagree, one of them is not what it says it is.

## What is in it

| Part | What it does |
| --- | --- |
| `synprint.py` | Reads an Ethernet frame (IPv4, TCP, an optional VLAN tag) and returns the SYN's TTL, window, MSS, window scale, SACK and timestamps flags and the order of the options. The order names the stack. The TTL is rounded up to its start value (32, 64, 128 or 255) to get the hop count, and a Windows header over a Linux option order is reported. `sniff()` reads frames from an AF_PACKET socket. |
| `probe_server.py` | An HTTP server with a sniffer thread. Each reply says what the wire showed for that request's own source port, next to what the User-Agent claimed. |
| `bpf/hsrtt.bpf.c` | Two TC programs. On egress the SYN-ACK's time is stored per connection. On ingress the client's first ACK finds it and a ring buffer gets the gap. Only the server's own clock is read. |
| `bpf/hsrtt_loader.c` | A libbpf loader. It attaches both programs to one interface, prints one JSON line per handshake and removes what it attached when it exits. |
| `collector/collector.ts` | The browser side, built with `tsc` to `collector.js` and served by the probe server at `/probe`. It posts what the page says about itself: `navigator.platform` and the client hints platform, the WebGL renderer, the WebGPU adapter (vendor, architecture, whether it is the software fallback), and a hand-written WebAssembly module that sums in a loop, so a right answer shows the engine really compiled and ran it. A second tiny module only validates when 128 bit SIMD is supported. |
| `browser_checks.py` | Sets the page's report beside the header and the wire: `platform_windows_wire_linux`, `platform_macos_ua_windows`, `software_gpu_on_desktop`, `webgpu_software_adapter`, `wasm_did_not_run`. `POST /collect` on the probe server returns these together with the wire's own contradictions. |
| `lab.sh`, `Dockerfile` | One privileged container with a client network namespace joined to the server by a veth pair. `tc netem` gives the client a delay, `ip_default_ttl` changes its start TTL, and curl sends a chosen User-Agent. |

## Run it

Needs Docker with a kernel that has eBPF, `cls_bpf` and `netem` (Docker Desktop's WSL2 kernel does).

```
python scripts/verify_wire.py       # builds the image, runs the lab, judges 20 checks, writes docs/wire_last_run.json
python -m pytest wire/tests -q      # the parser and the rules, no Docker needed
python wire/mutants.py              # 23 deliberate breakages of the Python, each must turn a test red
cd wire/collector && npm ci && npm run build && npm test   # the TypeScript build and the WebAssembly probes in Node
node wire/collector/e2e.cjs         # Chromium loads /probe over a stubbed wire (Playwright installed), writes docs/collector_last_run.json
python wire/mutants.py --bpf        # 4 of the eBPF programs, judged by the Docker run
```

## What was measured

From `docs/wire_last_run.json`, one run on one machine. The packets cross a veth pair inside one container, so read the times as orders of magnitude, not network figures.

| Case | What the client did | What the wire said |
| --- | --- | --- |
| plain | Linux header, no delay | stack `linux`, 0 hops, no contradiction, handshake 16 microseconds |
| slow40 | 40 ms netem delay on the client | handshake 40,143 microseconds |
| slow80 | 80 ms netem delay | handshake 80,072 microseconds |
| far4 | start TTL 60 (a path of 4 hops from a 64 start) | start 64, 4 hops, no contradiction |
| windows_header | a Windows User-Agent from a Linux client | `ua_windows_wire_linux` |
| windows_header_ttl128 | the same, with the start TTL 128 | `ua_windows_wire_linux` and `ttl_does_not_match_options` |

`pytest`: 337 passed. Mutation: 23 of 23 Python breakages and 4 of 4 eBPF breakages turn a check red.

The browser side, from `docs/collector_last_run.json` (Chromium 149 headless on Windows, the server run with `--stub-wire` because AF_PACKET does not exist there):

| Visitor | Wire the server was told | What `/collect` reported |
| --- | --- | --- |
| plain Chromium, Windows | windows | no platform contradiction, the WebAssembly sum correct, `software_gpu_on_desktop` (headless draws with SwiftShader) |
| the same browser | linux | `ua_windows_wire_linux`, `platform_windows_wire_linux` |
| `navigator.platform` rewritten to MacIntel and a macOS User-Agent | linux | `ua_macos_wire_linux`, `platform_macos_wire_linux` |
| a stand-in `navigator.gpu` with a fallback adapter | linux | the adapter is read and `webgpu_software_adapter` is added |

## Limits

- **Only the Linux option order was seen on a real wire.** The Windows and macOS orders are in the unit tests from the commonly published signatures, not captured from those machines here.
- **IPv4 only.** An IPv6 frame is ignored, and the TC programs read only frames without a VLAN tag.
- **A proxy or a NAT that rewrites the SYN shows its own SYN.** That is what makes the check useful against a header-spoofing browser, and it is a limit for a real visitor behind a corporate proxy.
- **The round trip is measured on a veth pair.** It shows the programs time a handshake correctly. It is not a measurement of any real network.
- **The browser run had no real GPU adapter.** Headless Chromium on this machine exposes no `navigator.gpu`, so the adapter reading is tested against a stand-in object shaped like the API; a real adapter was not read. The browser run used a stubbed wire, so the browser and the sniffer have not been joined on one live connection in the Docker lab.
- **The WebAssembly probes are small.** One summing loop and one SIMD validation, no timing fingerprint of the machine.
- **Three stacks in the table.** Android and iOS are mapped by the User-Agent to the Linux and macOS option orders, which is not verified here.
