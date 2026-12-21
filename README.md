# Artifact: governed cross-organizational IIoT data sharing with CP-ABE and a Besu consortium

Experiments, raw results and analysis scripts of the paper

> **A Blockchain-Enabled Attribute-Based Architecture for Governed Cross-Organizational IIoT Data Sharing**
> Wesley N. F. Costa, Arlindo F. Conceição, Vladimir Rocha. Submitted to SBRC 2027.

The integrated prototype (sensor collection, Attribute Authority, Streamlit demo) that these
experiments build on is in
[cross-org-iiot-security-blockchain](https://github.com/fiorezewesley/cross-org-iiot-security-blockchain).
This repository contains only what is needed to reproduce the paper's evaluation (E1–E6).

## Contents

| Folder | Content |
|---|---|
| `bench/` | CP-ABE benchmark (`cpabe_bench.cpp`), latency layers, raw results (E2, E3) |
| `gas/` | Functional/authorization checks and deterministic gas, V3 vs. V4 (E1, E4) |
| `consortium/` | 4-validator Hyperledger Besu QBFT network, `netem` delay, governance latency (E5) |
| `e2e/` | MQTT data path with the OpenABE service, four protection modes (E6) |
| `contracts/` | `AccessGovernanceV4.sol` (proposed); `v3/` baseline contract of the prototype (source, ABI, deployed bytecode) |
| `analysis/` | Scripts that turn the raw CSVs into the paper's figures, tables and numbers; `out/` holds the generated files |
| `docker/` | OpenABE image (pinned commit) and MQTT broker |
| `infra/` | Mosquitto configuration |

## Claims and where they come from

| Paper | Claim | Raw data | Script | Output |
|---|---|---|---|---|
| E1 | 21/21 functional and authorization checks pass (V4 rejects unauthorized callers, revoked entries) | `gas/results/checks_ShanghaiVM.csv` | `gas/gas_compare.py` | same file |
| E1, E6 | A subscriber without the attributes decrypts 0/200 messages in the protected modes | `e2e/results/summary_e2e.csv` (rows `unauth=1`) | `e2e/run_e2e.sh` | `analysis/out/key_numbers_e2e.txt` |
| E2, Fig. 2 | Protected size: 525 + 1.000·S B (binary), 701 + 1.334·S B (Base64), +38 B per reading in hybrid mode | `bench/results/bench_20261220_231904.csv` | `analysis/analyze_bench.py` | `fig_size_modes.pdf`, `key_numbers.txt` |
| E2, Fig. 3 | ~138 B, ~2.06 ms (encrypt) and ~3.8 ms (decrypt, AND) per policy attribute | same | same | `fig_policy_inprocess.pdf`, `summary_policy.csv` |
| E3 | Cryptography is 10.5 % (encrypt) and 24.6 % (decrypt) of the time measured through `docker exec` | `bench/results/layers_20261220_231904.csv` | same | `summary_layers.csv`, `fig_latency_layers.pdf` |
| E4, Tab. 2 | Onboarding gas 2,334,049 (V3) vs. ~168 k (V4)¹; V3 pending-request scan exceeds 30 M gas at ~1,795 requests | `gas/results/gas_ShanghaiVM.csv` | `gas/gas_compare.py`, `analysis/analyze_consortium.py` | `key_numbers_consortium.txt`, `fig_gas_v3_v4.pdf` |
| E5, Fig. 4 | Key readable ~2 block periods after the request; unchanged up to 100 ms one-way delay; 4 periods at 300 ms | `consortium/results/latency_*.csv` selected by `runs_manifest.csv` | `consortium/run_consortium.sh`, `analysis/analyze_consortium.py` | `fig_consortium_latency.pdf`, `summary_consortium_latency.csv` |
| E6, Fig. 5 | 193,440 deliveries, none lost; hybrid p50 within 1.5 ms of plaintext; per-message CP-ABE saturates at 50 msg/s (1 subscriber) | `e2e/results/summary_e2e.csv` | `e2e/run_e2e.sh`, `analysis/analyze_e2e.py` | `fig_e2e_latency.pdf`, `summary_e2e_clean.csv` |

¹ `gas_ShanghaiVM.csv` measures the 305-B grant twice with different random key bytes
(65,219 and 65,231 gas; zero and non-zero calldata bytes are priced differently). Tab. 2
uses the first (onboarding 167,961); `key_numbers_consortium.txt` uses the second (167,973).

## 1. Check the results without re-running the experiments (~2 min, no Docker)

All raw results are included, so every figure and number can be regenerated on any machine
with Python 3.12:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python analysis/analyze_bench.py      bench/results                    analysis/out
python analysis/analyze_consortium.py consortium/results gas/results   analysis/out
python analysis/analyze_e2e.py        e2e/results                      analysis/out
git status analysis/out    # the CSV/TXT outputs should be unchanged
```

The gas experiment runs on a local EVM (py-evm), so it can be repeated exactly:

```bash
python gas/gas_compare.py contracts/v3/AccessPolicyRegistryV3_abi.json \
    contracts/v3/AccessPolicyRegistryV3_bytecode.txt \
    consortium/build/AccessGovernanceV4.json /tmp/gas ShanghaiVM
diff /tmp/gas/gas_ShanghaiVM.csv gas/results/gas_ShanghaiVM.csv && echo identical
```

To recompile the V4 contract (optional; Node.js ≥ 18):

```bash
cd gas && npm install && cd ..
node gas/compile.js contracts/AccessGovernanceV4.sol AccessGovernanceV4 shanghai 0 > /tmp/v4.json
# bytecode and ABI are identical to consortium/build/AccessGovernanceV4.json
```

## 2. Re-running the experiments

### Requirements

- Linux x86-64 (OpenABE has no official support for other architectures). The paper used
  Ubuntu 24.04.4 LTS, Intel Core i7-1255U (10 cores, 12 threads), 16 GB RAM.
- Docker Engine with Compose v2; `curl`; Python 3.12 with the virtual environment above.
- For E5: the `sch_netem` kernel module (`sudo modprobe sch_netem`).
- About 4 GB of disk for the images. Building the OpenABE image takes 15–25 min.

Software versions used: OpenABE `b8f9d3c` (CP-ABE, BN_P254), Hyperledger Besu 25.7.0,
Mosquitto 2.0.22, solc 0.8.35 (Shanghai, optimizer off), paho-mqtt 2.1.0, web3.py 7.16.0.

### Start the OpenABE container and the broker

```bash
docker compose -f docker/compose.yml up -d --build
docker exec sbrc-openabe ./cpabe_split setup     # smoke test
```

The image builds OpenABE at the same commit as the testbed. RELIC 0.5.0, which OpenABE
pins, does not compile with GCC ≥ 11, so the build selects GCC 9 (`docker/build_openabe.sh`).
The scripts use the container `sbrc-openabe`; set `OPENABE_CONTAINER` to use another one.

### E2, E3 – CP-ABE cost and latency layers (~7 min)

```bash
bash bench/run_bench.sh                       # 50 repetitions + 5 warm-up (default)
python analysis/analyze_bench.py bench/results analysis/out
```

`run_bench.sh` compiles `cpabe_bench` inside the container with the same flags as
`cpabe_split`, runs the in-process benchmark (L1), then times `cpabe_split` launched inside
the container (L2) and through `docker exec` (L3). The analysis uses the newest
`bench_*.csv` and `layers_*.csv` in the folder.

### E4 – Gas (~1 min)

See section 1; it needs no container.

### E5 – Consortium latency (~45 min for both block periods)

```bash
# block period 1 s, delays 0–300 ms
QBFT_BLOCK_PERIOD=1 bash consortium/setup_qbft.sh --reset
DELAYS="0 20 50 100 200 300" OUT=consortium/results_rerun bash consortium/run_consortium.sh

# block period 2 s
QBFT_BLOCK_PERIOD=2 bash consortium/setup_qbft.sh --reset
DELAYS="0 20" OUT=consortium/results_rerun bash consortium/run_consortium.sh

python analysis/analyze_consortium.py consortium/results_rerun gas/results analysis/out_rerun

# remove the network afterwards
docker compose -p sbrc-qbft -f consortium/network/docker-compose.qbft.yml down -v
```

Wait for `[done] results in ...` before stopping or resetting the network. Each completed
run is appended to `runs_manifest.csv` in the output folder. In the paper's folder
(`consortium/results/`), the manifest also marks one partial run (kept, 26 of 30
repetitions) and two interrupted runs (excluded).

The delay is applied only to validator-to-validator traffic (subnet `172.30.0.8/29`);
each organization reaches its own validator without delay.

### E6 – End-to-end MQTT (~35 min; smoke test ~2 min)

```bash
QUICK=1 bash e2e/run_e2e.sh                   # smoke test, writes e2e/results_quick/
OUT=e2e/results_rerun bash e2e/run_e2e.sh     # full matrix: 4 modes x 5 rates x {1,4,8} subscribers
python analysis/analyze_e2e.py e2e/results_rerun analysis/out_rerun
```

Readings are generated with the format and size (~125 B) of the ESP32/DHT22 sensor of the
prototype, because the sensor publishes only one reading every 5 s. The per-run folders of
the paper's E6 run (`e2e/results/<run>/`: one CSV per publisher and subscriber, with the
message timestamps) are included; `summary_e2e.csv` holds the per-configuration results
used by the analysis.

## Notes

- Timing depends on the processor's power state. On the testbed (i7-1255U, with performance and
  efficiency cores) the same container measured 13/22 ms and 16/36 ms (encrypt/decrypt, E6 quick
  test) at different times of the same day. Run timing experiments on AC power with no other load
  (e.g. `powerprofilesctl set performance`). Sizes, delivery counts and authorization outcomes
  do not depend on it.
- Raw logs are kept as produced on the testbed, so they contain its original paths and
  container name (`openabe-lab-split-test`).
- `consortium/setup_qbft.sh` generates fresh test accounts and validator keys on every run
  in `consortium/network/`, which is excluded from version control. The keys hold no value
  outside this local network.
- `bench/run_bench.sh` backs up `/openabe/examples/state` before L2/L3 and restores it at
  the end; the copy written to `bench/results/state_backup_*` is excluded from version control.

## License

The code in this repository is released under the MIT License (`LICENSE`). OpenABE, which
the C++ programs link against, is distributed by Zeutro under the AGPL-3.0 and is downloaded
at build time; it is not included here.

## Citation

See `CITATION.cff`.
