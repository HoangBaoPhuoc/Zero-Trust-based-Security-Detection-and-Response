#!/usr/bin/env bash
# waits until every AWS promtail is less than 20 s behind for 2 consecutive checks
cd "$(dirname "$0")/../.."; ok=0
while [ $ok -lt 2 ]; do m=$(~/eval-venv/bin/python eval-results/scripts/lag.py | tail -1); echo "$(date -u +%T) max lag $m"; awk "BEGIN{exit !($m<20)}" && ok=$((ok+1)) || ok=0; [ $ok -lt 2 ] && sleep 30; done
