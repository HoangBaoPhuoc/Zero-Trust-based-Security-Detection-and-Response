#!/usr/bin/env bash
# Read-only second preregistered analysis of the fixed future campaign.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
DEV=results/ab-development-20261114/evaluation
SOURCE=results/model-confirmation-20261114
OUT=results/ab-confirmation-20261114
mkdir -p "$OUT"
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stages.log"; }
trap 'rc=$?; stage "EXIT=$rc"' EXIT
"$PY" ml/confirm_ab.py verify --experiment-dir "$DEV"
stage "WAITING_FOR_FIXED_FUTURE_CAMPAIGN; no traffic generated"
wait_start=$(date +%s)
while ! rg -q 'CONFIRMATION_FINISHED' "$SOURCE/stages.log"; do
  if rg -q 'EXIT=[1-9]' "$SOURCE/stages.log"; then stage 'BLOCKED: source campaign failed'; exit 1; fi
  if (( $(date +%s) - wait_start > 259200 )); then stage 'BLOCKED: wait exceeded 72h'; exit 1; fi
  sleep 30
done
"$PY" ml/confirm_ab.py verify --experiment-dir "$DEV"
stage "EXTRACT_SOURCE_SEPARATED_FEATURES"
nice -n 15 "$PY" ml/ab_features.py extract --chunks "$SOURCE/chunks/c*" --max-chunk c9999 \
  --out "$OUT/events" --workers 1 > "$OUT/extract.log" 2>&1
nice -n 15 "$PY" ml/ab_features.py build --cache "$OUT/events" --runs "$SOURCE/runs.jsonl" \
  --max-chunk c9999 --out "$OUT/features" > "$OUT/build.log" 2>&1
stage "EVALUATE_FROZEN_AB; no refit or recalibration"
nice -n 15 "$PY" ml/confirm_ab.py evaluate --experiment-dir "$DEV" --features "$OUT/features/*.csv.gz" \
  --out "$OUT/evaluation" > "$OUT/evaluate.log" 2>&1
stage "AB_CONFIRMATION_FINISHED; see evaluation/confirmation.json; no automatic promotion"
