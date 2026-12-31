#!/usr/bin/env bash
# Autonomous detached runner (safe to close terminal):
# 1. Verifies H7 smoke test (single unit verified + merchant01 H6_shared_mechanic HTTP 200 + check_v6 verdict).
# 2. Stops smoke tmux sessions.
# 3. Launches H7 real (28h): h7-bg, h7-hb, h7-att, h7-export
#    + Pure ML shadow mode (h7-shadow -> incident-analyzer :8091)
#    + Periodic GitHub backup (h7-push -> verstecktH0311/kltn-data:h7-live)
#    + Auto-finish watcher (h7-finish -> writes $OUT/STOP when done).
set -euo pipefail
ROOT="/home/usr_23521231_gm_uit_edu_vn/Zero-Trust-based-Security-Detection-and-Response"
PY="/home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python"
SMOKE="${1:-$ROOT/results/campaign-h7-20261221T1104Z-smoke}"
LOG="$ROOT/results/h7-autopilot.log"
cd "$ROOT"

log() { echo "$(date -u +%FT%TZ) [h7-autopilot] $*" | tee -a "$LOG"; }

log "Watching smoke directory: $SMOKE"
DEADLINE=$(( $(date +%s) + 900 ))
SMOKE_OK=0
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  ATT_OK=0
  MECH_OK=0
  if grep -q '"event": "done"' "$SMOKE/attacks-supp/exec/ledger.jsonl" 2>/dev/null \
     && grep -q '"status": "verified"' "$SMOKE/attacks-supp/exec/ledger.jsonl" 2>/dev/null \
     && grep -q '"qa_passed": true' "$SMOKE/attacks-supp/exec/ledger.jsonl" 2>/dev/null; then
    ATT_OK=1
  fi
  if grep '"actor": "merchant01"' "$SMOKE/hardbenign/requests.jsonl" 2>/dev/null \
     | grep '"scenario": "H6_shared_mechanic"' \
     | grep '"object_kind": "report"' \
     | grep -q '"http_code": 200'; then
    MECH_OK=1
  fi
  log "smoke check: ATT_OK=$ATT_OK MECH_OK=$MECH_OK"
  if [ "$ATT_OK" -eq 1 ] && [ "$MECH_OK" -eq 1 ]; then
    SMOKE_OK=1
    break
  fi
  sleep 20
done

if [ "$SMOKE_OK" -ne 1 ]; then
  log "ERROR: Smoke test did NOT pass within 15m (ATT_OK=$ATT_OK MECH_OK=$MECH_OK). Stopping safely without launching real."
  exit 1
fi

if grep -q '"actor": "merchant01"' "$SMOKE/hardbenign/errors.jsonl" 2>/dev/null; then
  log "WARNING: merchant01 had error(s) in smoke errors.jsonl (check before trusting):"
  cat "$SMOKE/hardbenign/errors.jsonl" >> "$LOG"
fi

log "Smoke PASSED! Verifying check_v6.sh verdict..."
bash scripts/check_v6.sh verdict >> "$LOG" 2>&1
log "check_v6.sh verdict PASSED!"

log "Stopping smoke tmux sessions..."
for s in h7smoke-att h7smoke-bg h7smoke-hb; do
  tmux kill-session -t "$s" 2>/dev/null || true
done
sleep 5

log "Launching H7 REAL (28h)..."
OUT="$(bash scripts/launch_h7.sh real | tee -a "$LOG" | tail -n 1)"
if [ ! -d "$OUT" ]; then
  log "ERROR: launch_h7.sh real did not return a valid directory: $OUT"
  exit 1
fi
log "H7 REAL started -> $OUT"
echo "$OUT" > "$ROOT/results/h7-current-dir.txt"

log "Starting Pure ML Shadow Mode (ExtraTrees_18f_hard_neg -> incident-analyzer :8091)..."
tmux new -d -s h7-shadow "cd $ROOT && $PY -u train/shadow_pure_ml.py live \
  --model $ROOT/train/pure_ml/models/ExtraTrees_18f_hard_neg.joblib \
  --loki http://localhost:13100 \
  --analyzer http://127.0.0.1:8091 \
  --out $OUT/shadow-pure-ml \
  --stop-file $OUT/STOP \
  > $OUT/shadow.log 2>&1"

log "Starting live GitHub backup (every 2h -> verstecktH0311/kltn-data:h7-live)..."
tmux new -d -s h7-push "cd $ROOT && bash scripts/push_h7_live.sh $OUT 7200"

log "Starting auto-finish watcher (will write $OUT/STOP 30m after last attack unit)..."
tmux new -d -s h7-finish "cd $ROOT && bash scripts/finish_h7.sh $OUT > $OUT/finish.log 2>&1"

sleep 3
log "Active tmux sessions:"
tmux ls | tee -a "$LOG"
log "ALL H7 REAL SERVICES RUNNING IN BACKGROUND. Autopilot complete!"
