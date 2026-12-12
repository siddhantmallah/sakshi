#!/usr/bin/env bash
# Attacks from the paper that are feasible with one phone and a laptop.
# Phone set up as for run_ble.sh. Devices about 1 m apart.
set -euo pipefail
cd "$(dirname "$0")"
N=${N:-30}
(cd blepeer && cargo build --release -q)
B=./blepeer/target/release/blepeer
common=(--out results/ble-runs.csv --rtt-out results/ble-rtt.csv --state results/pc-state.bin)
$B run --n "$N" --label attack-replay      --attack replay      "${common[@]}"
$B run --n "$N" --label attack-wrong-epoch --attack wrong-epoch "${common[@]}"
$B run --n "$N" --label attack-tamper-head --attack tamper-head "${common[@]}"
for d in 50 200 1000; do
  $B run --n "$N" --label "attack-relay-delay-$d" --attack relay-delay --delay-ms "$d" "${common[@]}"
done
