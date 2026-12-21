#!/usr/bin/env bash
# netem.sh -- emulates WAN latency between the organizations of the QBFT consortium.
#
#   bash consortium/netem.sh set 50     # 50 ms one-way delay between validators
#   bash consortium/netem.sh clear      # remove the emulation
#   bash consortium/netem.sh show       # show qdiscs and measured RTT
#
# Only validator-to-validator traffic (172.30.0.8/29 = .8-.15) is delayed. The host
# RPC traffic (172.30.0.1) is not, so each organization keeps a local link to its own
# node, as in a real deployment where every organization runs its validator on-site.
# With a one-way delay D on every validator's egress, the RTT between two validators is 2D.

set -euo pipefail
NODES=(qbft-manufacturer qbft-vendor qbft-logistics qbft-auditor)
IMG=sbrc-netem:1

if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    echo "[netem] building helper image $IMG (alpine + iproute2)"
    printf 'FROM alpine:3.20\nRUN apk add --no-cache iproute2 iputils\n' | docker build -q -t "$IMG" - >/dev/null
fi

in_ns() {  # in_ns <container> <command...>
    local c="$1"; shift
    docker run --rm --net "container:$c" --cap-add NET_ADMIN "$IMG" sh -c "$*"
}

trap 'echo "[netem][hint] if tc reports an unknown qdisc, load the module on the host: sudo modprobe sch_netem"' ERR

case "${1:-show}" in
  set)
    D="${2:?delay in ms}"
    for c in "${NODES[@]}"; do
        in_ns "$c" "tc qdisc del dev eth0 root 2>/dev/null; \
            tc qdisc add dev eth0 root handle 1: prio && \
            tc qdisc add dev eth0 parent 1:3 handle 30: netem delay ${D}ms && \
            tc filter add dev eth0 protocol ip parent 1:0 prio 3 u32 match ip dst 172.30.0.8/29 flowid 1:3"
    done
    echo "[netem] one-way delay ${D} ms between validators"
    ;;
  clear)
    for c in "${NODES[@]}"; do in_ns "$c" "tc qdisc del dev eth0 root 2>/dev/null || true"; done
    echo "[netem] cleared"
    ;;
  show)
    for c in "${NODES[@]}"; do echo "== $c"; in_ns "$c" "tc qdisc show dev eth0"; done
    ;;
  *) echo "usage: $0 set <ms> | clear | show"; exit 1 ;;
esac

# verification: RTT manufacturer -> vendor (validator traffic) and -> host gateway (RPC path)
avg_rtt() { in_ns qbft-manufacturer "ping -c 5 -q $1" | awk -F'/' '/rtt|round-trip/{print $5}'; }
R_VAL="$(avg_rtt 172.30.0.12)"
R_HOST="$(avg_rtt 172.30.0.1)"
echo "[netem] avg RTT manufacturer->vendor validator: ${R_VAL} ms"
echo "[netem] avg RTT manufacturer->host (RPC path):   ${R_HOST} ms"
if [[ "${1:-}" == "set" ]]; then
    python3 - "$R_VAL" "$R_HOST" "$D" <<'PY'
import sys
val, host, d = float(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
ok = abs(val - 2 * d) <= max(2.0, 0.1 * 2 * d) and host < 5.0
print(f"[netem] expected validator RTT ~{2*d:.0f} ms -> {'OK' if ok else 'MISMATCH'}")
sys.exit(0 if ok else 1)
PY
fi
