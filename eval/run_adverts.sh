#!/usr/bin/env bash
# How often does the phone's advertising address change? (SPEC 5.6 asks for
# every epoch; Android does not let apps choose.) Phone in responder mode.
#   eval/run_adverts.sh 60     # observe for 60 minutes
set -euo pipefail
cd "$(dirname "$0")"
(cd blepeer && cargo build --release -q)
./blepeer/target/release/blepeer scan --secs $(( ${1:-60} * 60 )) --out results/adverts.csv
