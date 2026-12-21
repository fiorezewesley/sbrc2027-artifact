#!/usr/bin/env bash
# run_consortium.sh -- governance latency on the QBFT consortium, V3 vs V4,
# under emulated one-way delays between organizations (default 0, 20, 50, 100 ms).
#
# Prerequisite: bash consortium/setup_qbft.sh   (consortium running)
# Usage (from the repository root, venv active):
#   bash consortium/run_consortium.sh
#   DELAYS="0 50" REPS=10 bash consortium/run_consortium.sh   # quick check
#   OUT=consortium/results_rerun bash consortium/run_consortium.sh  # keep the paper's runs apart
#
# Each completed run is appended to $OUT/runs_manifest.csv with the block period read
# from the genesis file, which is how analysis/analyze_consortium.py selects runs.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
DELAYS="${DELAYS:-0 20 50 100}"
REPS="${REPS:-30}"
SETTLE="${SETTLE:-15}"
OUT="${OUT:-$HERE/results}"
mkdir -p "$OUT"
MAN="$OUT/runs_manifest.csv"
[[ -f "$MAN" ]] || echo "block_period_s,delay_ms,file,status,note" > "$MAN"
BP="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["config"]["qbft"]["blockperiodseconds"])' "$HERE/network/genesis.json")"
TS="$(date +%Y%m%d_%H%M%S)"
exec > >(tee "$OUT/run_consortium_${TS}.log") 2>&1

for p in 8645 8646 8647 8648; do
    curl -s -m 3 -X POST "http://127.0.0.1:$p" -H 'Content-Type: application/json' \
        --data '{"jsonrpc":"2.0","method":"net_peerCount","params":[],"id":1}' | grep -q result \
        || { echo "[error] validator on port $p is not answering; run setup_qbft.sh first"; exit 1; }
done

trap 'bash "$HERE/netem.sh" clear >/dev/null 2>&1 || true' EXIT

echo "[info] block period: ${BP}s | delays: $DELAYS ms | reps: $REPS | settle: ${SETTLE}s"
for D in $DELAYS; do
    echo "================================================================ delay ${D} ms"
    if [[ "$D" == "0" ]]; then
        bash "$HERE/netem.sh" clear
    else
        bash "$HERE/netem.sh" set "$D"
    fi
    sleep "$SETTLE"
    "$PY" "$HERE/consortium_latency.py" --label "d${D}" --reps "$REPS" --out "$OUT"
    F="$(ls -t "$OUT"/latency_d"${D}"_*.csv | head -1)"
    echo "$BP,$D,$(basename "$F"),complete," >> "$MAN"
done
echo "[done] results in $OUT"
