#!/usr/bin/env bash
cd "$(dirname "$0")/../.."; R=eval-results/runs-raw; ok=0
while [ $ok -lt 2 ]; do s=$(tail -1 $R/loki-streams.txt | awk '{print $2}'); m=$(~/eval-venv/bin/python eval-results/scripts/lag.py | tail -1); echo "$(date -u +%T) streams $s lag $m"; if [ "$s" -lt 4950 ] && awk "BEGIN{exit !($m<15)}"; then ok=$((ok+1)); else ok=0; fi; sleep 30; done
~/eval-venv/bin/python eval-results/scripts/d5.py a > $R/d5a.log 2>&1; ~/eval-venv/bin/python eval-results/scripts/d5.py b > $R/d5b.log 2>&1
