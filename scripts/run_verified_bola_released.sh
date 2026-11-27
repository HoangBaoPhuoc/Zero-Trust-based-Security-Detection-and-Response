#!/usr/bin/env bash
# Default corrected collection plus HTTP control preparation. Never auto-train/deploy.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
OUT="${OUT:-results/verified-bola-after-stop-20261115}"
[[ ! -e "$OUT" ]] || { echo "Preserve previous experiment: $OUT" >&2; exit 1; }
cleanup() {
  rc=$?
  if [[ -d "$OUT" ]]; then
    printf '%s EXPERIMENT_EXIT=%s\n' "$(date -u +%FT%TZ)" "$rc" >> "$OUT/stages.log"
  fi
}
trap cleanup EXIT
sha256sum -c docs/VERIFIED-BOLA-RELEASED-2026-11-15.sha256
OUT="$OUT" PY="$PY" bash scripts/run_verified_bola_released_collection.sh
# The collector rechecks its own freeze before traffic; also recheck controls after waiting.
sha256sum -c docs/VERIFIED-BOLA-RELEASED-2026-11-15.sha256 > "$OUT/experiment-freeze-check.log"
"$PY" ml/verified_collection.py prepare --dataset "$OUT/dataset" --out "$OUT/experiment-data" \
  > "$OUT/HTTP-controls.log" 2>&1
printf '%s HTTP_CONTROLS_PREPARED; development data only; no automatic training or deployment\n' \
  "$(date -u +%FT%TZ)" | tee -a "$OUT/stages.log"
