#!/bin/bash
# Runs inside one privileged container. Builds a client network namespace joined to the server by a veth pair, starts the
# probe server and the eBPF handshake timer on the server's end, then makes requests from the client with different
# delays, TTLs and User-Agents. Everything it learned goes to /out as files for scripts/verify_wire.py to judge.
set -u
OUT=/out
mkdir -p "$OUT"
rm -f "$OUT"/*

ip netns add cli
ip link add sv0 type veth peer name cv0
ip link set cv0 netns cli
ip addr add 10.77.0.1/24 dev sv0
ip link set sv0 up
ip netns exec cli ip addr add 10.77.0.2/24 dev cv0
ip netns exec cli ip link set cv0 up
ip netns exec cli ip link set lo up

python3 probe_server.py --iface sv0 --port 8080 > "$OUT/server.log" 2>&1 &
SERVER=$!
./bpf/hsrtt_loader bpf/hsrtt.bpf.o sv0 40 > "$OUT/rtt.jsonl" 2> "$OUT/loader.log" &
LOADER=$!

for _ in $(seq 1 50); do
  grep -q attached "$OUT/loader.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q attached "$OUT/loader.log"; then
  echo "loader did not attach" > "$OUT/error.txt"
  cat "$OUT/loader.log" >> "$OUT/error.txt"
  kill $SERVER $LOADER 2>/dev/null
  exit 1
fi
sleep 0.5

# name | netem delay in ms (0 = none) | initial TTL the client starts from | User-Agent
run_case() {
  local name=$1 delay=$2 ttl=$3 ua=$4
  ip netns exec cli tc qdisc del dev cv0 root 2>/dev/null
  if [ "$delay" != "0" ]; then
    ip netns exec cli tc qdisc add dev cv0 root netem delay "${delay}ms" || echo "netem failed for $name" >> "$OUT/error.txt"
  fi
  ip netns exec cli sysctl -qw net.ipv4.ip_default_ttl="$ttl"
  ip netns exec cli curl -s --max-time 10 -A "$ua" http://10.77.0.1:8080/ > "$OUT/case_$name.json"
  echo >> "$OUT/case_$name.json"
}

LINUX_UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
WIN_UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

run_case plain 0 64 "$LINUX_UA"
run_case slow40 40 64 "$LINUX_UA"
run_case slow80 80 64 "$LINUX_UA"
run_case far4 0 60 "$LINUX_UA"
run_case windows_header 0 64 "$WIN_UA"
run_case windows_header_ttl128 0 128 "$WIN_UA"

sleep 0.5
kill $LOADER 2>/dev/null
wait $LOADER 2>/dev/null
kill $SERVER 2>/dev/null
ip netns del cli
echo done > "$OUT/done"
