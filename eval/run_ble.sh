#!/usr/bin/env bash
# Real-radio handshakes: laptop (blepeer, initiator) <-> phone app (responder).
# Before each condition: place the devices, then run e.g.
#   eval/run_ble.sh 1m-los            # 30 classical handshakes at 1 m, line of sight
#   eval/run_ble.sh 2m-wall --hybrid  # 30 hybrid handshakes through a wall
# Phone: app installed, "Accept Bluetooth-only encounters" on, and
#   adb shell am start-foreground-service -n org.sakshi.app/.eval.EvalService --es mode responder --ei minutes 120 --es run ble
# Conditions used for the paper: 0.5m-los 1m-los 2m-los 5m-los 10m-los and the same with -wall.
set -euo pipefail
cd "$(dirname "$0")"
LABEL=${1:?label like 1m-los}; shift
N=${N:-30}
(cd blepeer && cargo build --release -q)
mkdir -p results
./blepeer/target/release/blepeer run --n "$N" --label "$LABEL" \
  --out results/ble-runs.csv --rtt-out results/ble-rtt.csv --state results/pc-state.bin "$@"
