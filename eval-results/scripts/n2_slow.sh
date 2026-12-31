#!/usr/bin/env bash
# one benign-denied session of the repo's noise generator every ~8 min (its own rate exhausted Loki's 5000-stream limit). usage: n2_slow.sh <outdir>
cd "$(dirname "$0")/../.."; O="$1"
until [ "$(tail -1 eval-results/runs-raw/loki-streams.txt | awk '{print $2}')" -lt 4500 ]; do sleep 60; done; echo "$(date -u +%FT%TZ) slow noise on"
while :; do N2_USER_POOL='victim13 victim14 victim15 testuser02' RUNS_FILE=$PWD/$O/n2/runs.jsonl RESULTS_ROUND=../$O DURATION=1 timeout 300 bash tests/crapi_noise_n2.sh >> $O/n2.log 2>&1; sleep $((420 + RANDOM % 120)); done
