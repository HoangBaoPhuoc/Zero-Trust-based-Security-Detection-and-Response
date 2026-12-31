#!/usr/bin/env bash
# Wait for the last H7 attack unit, keep background 30 more minutes, stop bg/hard-benign/shadow, let the exporter drain.
set -u
OUT="$1"
until grep -q '"event": "done"' "$OUT/attacks-supp/exec/ledger.jsonl" 2>/dev/null; do sleep 300; done
sleep 1800
for s in h7-bg h7-hb; do
  pid=$(tmux list-panes -t "=$s" -F '#{pane_pid}' 2>/dev/null) && { pkill -TERM -P "$pid" || kill -TERM "$pid"; }
done
sleep 240
touch "$OUT/STOP"
echo "STOP written $(date -u +%FT%TZ)"
