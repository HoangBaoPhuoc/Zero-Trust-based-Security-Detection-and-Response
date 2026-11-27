#!/usr/bin/env bash
# Independent, HTTP-only timing diagnostic; no traffic and no threshold tuning.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
OUT=results/b-directions-confirmation-20261114/timing-control
SOURCE=results/b-directions-confirmation-20261114
mkdir -p "$OUT"
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stages.log"; }
trap 'rc=$?; stage "EXIT=$rc"' EXIT
stage 'WAITING_FOR_FROZEN_METHOD_COMPARISON; no traffic generated'
wait_start=$(date +%s)
while ! rg -q 'B_DIRECTIONS_COMPARISON_FINISHED' "$SOURCE/stages.log"; do
  if rg -q 'EXIT=[1-9]' "$SOURCE/stages.log"; then stage 'BLOCKED: source comparison failed'; exit 1; fi
  if (( $(date +%s) - wait_start > 259200 )); then stage 'BLOCKED: exceeded 72h'; exit 1; fi
  sleep 30
done
nice -n 15 "$PY" ml/b_timing_control.py confirm --features "$SOURCE/features/features.csv.gz" \
  --cache results/ab-confirmation-20261114/events --model-dir results/b-directions-20261114/timing-control \
  --out "$OUT/evaluation" > "$OUT/evaluate.log" 2>&1
stage 'HTTP_TIMING_COMPARISON_FINISHED; no automatic promotion'
