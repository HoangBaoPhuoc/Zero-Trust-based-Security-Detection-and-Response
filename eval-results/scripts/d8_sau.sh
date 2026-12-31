#!/usr/bin/env bash
# after D3-D6: D8 rows that the fix changes, one account, >= 8 min after its last round
E="$(cd "$(dirname "$0")/.." && pwd)"; PY=~/eval-venv/bin/python; cd "$E/scripts"
until grep -q '^done' "$E/runs-raw/d346z.log"; do sleep 10; done
idle() { $PY -c "import json,time; print(int(time.time()-max(r['end'] for r in map(json.loads,open('$E/runs.jsonl')) if r['subject']=='testuser02')))"; }
for x in chua_stepup BFLA; do while [ "$(idle)" -lt 490 ]; do sleep 10; done; echo "$(date -u +%T) $x"; D8_OUT=D8-sau $PY d8.py $x; done; echo "d8 sau xong"
