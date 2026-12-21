#!/usr/bin/env bash
# run_e2e.sh -- builds abe_service inside the OpenABE container and runs the
# end-to-end MQTT matrix: 4 protection modes x publication rates x subscribers.
#
# Uses the MQTT broker on 127.0.0.1:1883 (started by docker/compose.yml) on dedicated topics
# e2e/<run>/...; does not touch /openabe/examples/state, .env or the PoC topics.
#
# Usage (from the repository root, venv active, OpenABE container and broker up):
#   bash e2e/run_e2e.sh                       # full matrix (~40 min)
#   QUICK=1 bash e2e/run_e2e.sh               # smoke test (~2 min)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
C="${OPENABE_CONTAINER:-sbrc-openabe}"
EX=/openabe/examples
if [[ "${QUICK:-0}" == "1" ]]; then OUT="${OUT:-$HERE/results_quick}"; else OUT="${OUT:-$HERE/results}"; fi
TS="$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT"
exec > >(tee "$OUT/run_e2e_${TS}.log") 2>&1

if [[ "${QUICK:-0}" == "1" ]]; then
    MODES="${MODES:-plain abe_bin hybrid}"; RATES="${RATES:-10}"; SUBS="${SUBS:-2}"; DURATION="${DURATION:-5}"
else
    MODES="${MODES:-plain abe_b64 abe_bin hybrid}"; RATES="${RATES:-1 10 25 50 100}"
    SUBS="${SUBS:-1 4 8}"; DURATION="${DURATION:-20}"
fi
EPOCH="${EPOCH:-10}"

echo "[info] modes=($MODES) rates=($RATES) subs=($SUBS) duration=${DURATION}s epoch=${EPOCH}s"
echo "[info] host: $(LC_ALL=C lscpu | grep 'Model name' | sed 's/ \+/ /g'), $(nproc) threads"

# ------------------------------------------------------------------ checks
docker ps --format '{{.Names}}' | grep -qx "$C" || { echo "[error] container $C is not running"; exit 1; }
"$PY" - <<'PY' || { echo "[error] MQTT broker 127.0.0.1:1883 not reachable"; exit 1; }
import paho.mqtt.client as m, sys
c = m.Client(callback_api_version=m.CallbackAPIVersion.VERSION2)
sys.exit(0 if c.connect("127.0.0.1", 1883, 5) == 0 else 1)
PY

# ------------------------------------------------------------------ build abe_service
echo "[build] abe_service (same compile/link commands as cpabe_split)"
docker cp "$HERE/abe_service.cpp" "$C:$EX/abe_service.cpp"
docker exec "$C" bash -lc "cd $EX && make ZROOT=/openabe -n -B cpabe_split | sed 's/cpabe_split/abe_service/g' | bash -e" 2>&1 | grep -v ttyname || true
docker exec "$C" bash -lc "ls -l $EX/abe_service" 2>/dev/null | grep -v ttyname

# ------------------------------------------------------------------ protocol self-test
"$PY" - "$HERE" <<'PY'
import sys; sys.path.insert(0, sys.argv[1])
from abe_client import AbeService
for mode in ("bin", "b64"):
    m = AbeService(mode); m.generate(); mpk = m.export_mpk()
    ok_key, bad_key = m.keygen("|attr1", "a"), m.keygen("|attr3", "b")
    ct = m.encrypt("attr1 or attr2", b"self-test")
    s = AbeService(mode); s.import_mpk(mpk); s.import_usk("k", ok_key)
    u = AbeService(mode); u.import_mpk(mpk); u.import_usk("k", bad_key)
    good, bad = s.decrypt("k", ct), u.decrypt("k", ct)
    assert good == (True, b"self-test"), good
    assert bad[0] is False, bad
    print(f"[self-test] {mode}: authorized decrypts, unauthorized denied, pipe RTT {s.ping():.3f} ms")
    for x in (m, s, u): x.close()
PY

# ------------------------------------------------------------------ matrix
for k in $SUBS; do
  for r in $RATES; do
    for m in $MODES; do
      "$PY" "$HERE/e2e_mqtt.py" run --mode "$m" --rate "$r" --subs "$k" --duration "$DURATION" --epoch "$EPOCH" --out "$OUT"
      sleep 2
    done
  done
done

# one run per mode with an extra subscriber that holds a non-satisfying key
if [[ "${QUICK:-0}" != "1" ]]; then
  for m in $MODES; do
    "$PY" "$HERE/e2e_mqtt.py" run --mode "$m" --rate 10 --subs 1 --unauth 1 --duration "$DURATION" --epoch "$EPOCH" --out "$OUT"
  done
fi
echo "[done] results in $OUT (summary_e2e.csv)"
