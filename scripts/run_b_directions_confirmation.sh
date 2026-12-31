#!/usr/bin/env bash
# Offline evaluation only; reuses the already-fixed future campaign.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
DEV=results/b-directions-20261114/evaluation
SOURCE=results/ab-confirmation-20261114
OUT=results/b-directions-confirmation-20261114
mkdir -p "$OUT"
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stages.log"; }
trap 'rc=$?; stage "EXIT=$rc"' EXIT
"$PY" ml/confirm_b_directions.py verify --experiment-dir "$DEV"
stage 'WAITING_FOR_FIXED_FUTURE_DATA; no traffic generated'
wait_start=$(date +%s)
while ! rg -q 'AB_CONFIRMATION_FINISHED' "$SOURCE/stages.log"; do
  if rg -q 'EXIT=[1-9]' "$SOURCE/stages.log"; then stage 'BLOCKED: source experiment failed'; exit 1; fi
  if (( $(date +%s) - wait_start > 259200 )); then stage 'BLOCKED: exceeded 72h'; exit 1; fi
  sleep 30
done
"$PY" ml/confirm_b_directions.py verify --experiment-dir "$DEV"
stage 'BUILD_FROZEN_FEATURES'
nice -n 15 "$PY" ml/b_direction_features.py --cache "$SOURCE/events" --features "$SOURCE/features" \
  --max-chunk c9999 --out "$OUT/features" > "$OUT/features.log" 2>&1
stage 'SCORE_ALL_FROZEN_METHODS; no refit or recalibration'
nice -n 15 "$PY" - "$OUT" "$SOURCE" <<'PY'
import pathlib,sys
sys.path.insert(0,'ml')
from b_http_controls import build
out,source=map(pathlib.Path,sys.argv[1:])
frame=build(out/'features/features.csv.gz',source/'events')
frame.to_csv(out/'features/with-http-controls.csv.gz',index=False)
PY
nice -n 15 "$PY" ml/confirm_b_directions.py evaluate --experiment-dir "$DEV" \
  --features "$OUT/features/with-http-controls.csv.gz" --out "$OUT/evaluation" > "$OUT/evaluate.log" 2>&1
stage 'B_DIRECTIONS_COMPARISON_FINISHED; all recipes reported; no automatic promotion'
