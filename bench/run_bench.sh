#!/usr/bin/env bash
# run_bench.sh -- builds and runs the SBRC 2027 crypto benchmark in three layers:
#
#   L1 in-process : cpabe_bench (OpenABE primitives only)            -> bench_<ts>.csv
#   L2 process    : ./cpabe_split launched inside the container      -> layers_<ts>.csv
#   L3 docker exec: ./cpabe_split launched from the host (as the PoC) -> layers_<ts>.csv
#
# L3 - L2 = cost of docker exec; L2 - L1 = process start-up + OpenABE init + file I/O.
#
# The PoC state (/openabe/examples/state) is backed up before L2/L3 and restored
# at the end, so the keys of the integrated demo are preserved.
#
# Do not run the Streamlit UI or run_full_demo.sh while this script is running:
# both use the same state directory inside the container.
#
# Usage (from the repository root):
#   bash bench/run_bench.sh            # 50 repetitions (default)
#   BENCH_REPS=30 bash bench/run_bench.sh

set -euo pipefail

C="${OPENABE_CONTAINER:-sbrc-openabe}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${OUT:-$HERE/results}"
TS="$(date +%Y%m%d_%H%M%S)"
REPS="${BENCH_REPS:-50}"
WARM="${BENCH_WARMUP:-5}"
LD="/openabe/deps/root/lib:/openabe/root/lib:/usr/local/lib"
EX="/openabe/examples"

mkdir -p "$OUT"
exec > >(tee "$OUT/run_${TS}.log") 2>&1

echo "[info] container=$C reps=$REPS warmup=$WARM ts=$TS"
echo "[info] host: $(uname -srm) | $(LC_ALL=C lscpu | grep 'Model name' | sed 's/ \+/ /g')"
docker exec "$C" bash -lc "nproc; uname -r" 2>/dev/null | sed 's/^/[info] container: /'

# ------------------------------------------------------------------ build
echo "[build] copying cpabe_bench.cpp into the container"
docker cp "$HERE/cpabe_bench.cpp" "$C:$EX/cpabe_bench.cpp"

echo "[build] reusing the exact compile/link commands of cpabe_split"
docker exec "$C" bash -lc "cd $EX && make ZROOT=/openabe -n -B cpabe_split" 2>/dev/null \
    | tee "$OUT/build_cmds_cpabe_split_${TS}.txt"

docker exec "$C" bash -lc "cd $EX && export LD_LIBRARY_PATH=$LD:\$LD_LIBRARY_PATH && \
    make ZROOT=/openabe -n -B cpabe_split | sed 's/cpabe_split/cpabe_bench/g' | bash -e -x"

docker exec "$C" bash -lc "ls -l $EX/cpabe_bench"

# ------------------------------------------------------------------ L1
echo "[L1] running in-process benchmark (takes a few minutes)"
docker exec -e BENCH_REPS="$REPS" -e BENCH_WARMUP="$WARM" \
    -e BENCH_OUT="/tmp/bench_${TS}.csv" "$C" \
    bash -lc "cd $EX && export LD_LIBRARY_PATH=$LD:\$LD_LIBRARY_PATH && ./cpabe_bench"
docker cp "$C:/tmp/bench_${TS}.csv" "$OUT/bench_${TS}.csv"
echo "[L1] saved $OUT/bench_${TS}.csv"

# ------------------------------------------------------------------ L2 + L3
BKP="/tmp/state_backup_${TS}"
echo "[state] backing up $EX/state to $BKP"
docker exec "$C" bash -lc "mkdir -p $EX/state $BKP && cp -a $EX/state/. $BKP/"
# second copy on the host, outside the container
docker cp "$C:$EX/state" "$OUT/state_backup_${TS}"
echo "[state] host copy: $OUT/state_backup_${TS} ($(ls "$OUT/state_backup_${TS}" | wc -l) files)"
docker exec "$C" bash -lc "ls -l $EX/state" | tee "$OUT/state_before_${TS}.txt"

restore_state() {
    # overwrite only (no deletion): every file the benchmark touches
    # (mpk.bin, msk.bin, usk_key0.bin, ciphertext.bin) is restored from the backup
    echo "[state] restoring $EX/state from $BKP"
    docker exec "$C" bash -lc "cp -a $BKP/. $EX/state/ && ls -l $EX/state" | tee "$OUT/state_after_${TS}.txt"
    if diff <(docker exec "$C" bash -lc "cd $EX/state && sha256sum *" 2>/dev/null) \
            <(docker exec "$C" bash -lc "cd $BKP && sha256sum *" 2>/dev/null) >/dev/null; then
        echo "[state] OK: PoC state identical to the backup"
    else
        echo "[state][WARN] state differs from backup; host copy kept in $OUT/state_backup_${TS}"
    fi
}
trap restore_state EXIT

MSG='{"temp":24.9,"hum":77.1}'
POL='attr1 or attr2'
LAYERS="$OUT/layers_${TS}.csv"
echo "layer,op,rep,time_us" > "$LAYERS"

docker exec "$C" bash -lc "cd $EX && export LD_LIBRARY_PATH=$LD:\$LD_LIBRARY_PATH && \
    ./cpabe_split setup >/dev/null && OPENABE_ATTRS='|attr1' ./cpabe_split keygen >/dev/null"

echo "[L2] process launched inside the container"
docker exec -e N="$REPS" -e W="$WARM" -e OPENABE_MSG="$MSG" -e OPENABE_POLICY="$POL" "$C" \
    bash -c "cd $EX && export LD_LIBRARY_PATH=$LD:\$LD_LIBRARY_PATH
             for i in \$(seq \$((1-W)) \$N); do
               t0=\$(date +%s%N); ./cpabe_split encrypt >/dev/null 2>&1; t1=\$(date +%s%N)
               ./cpabe_split decrypt >/dev/null 2>&1; t2=\$(date +%s%N)
               if [ \$i -ge 1 ]; then
                 echo \"process,encrypt,\$i,\$(( (t1-t0)/1000 ))\"
                 echo \"process,decrypt,\$i,\$(( (t2-t1)/1000 ))\"
               fi
             done" >> "$LAYERS"

echo "[L3] docker exec from the host (same call pattern as the PoC scripts)"
for i in $(seq $((1-WARM)) "$REPS"); do
    t0=$(date +%s%N)
    docker exec -e OPENABE_MSG="$MSG" -e OPENABE_POLICY="$POL" "$C" \
        bash -lc "cd $EX && export LD_LIBRARY_PATH=$LD:\$LD_LIBRARY_PATH && ./cpabe_split encrypt" >/dev/null 2>&1
    t1=$(date +%s%N)
    docker exec "$C" \
        bash -lc "cd $EX && export LD_LIBRARY_PATH=$LD:\$LD_LIBRARY_PATH && ./cpabe_split decrypt" >/dev/null 2>&1
    t2=$(date +%s%N)
    if [ "$i" -ge 1 ]; then
        echo "docker_exec,encrypt,$i,$(( (t1-t0)/1000 ))" >> "$LAYERS"
        echo "docker_exec,decrypt,$i,$(( (t2-t1)/1000 ))" >> "$LAYERS"
    fi
done
echo "[L2/L3] saved $LAYERS"

echo "[done] results in $OUT"
