#!/usr/bin/env bash
# returns when B1 is done or when something needs a look: a unit not verified, the runner gone, a problem line in guard4.log, no unit progress for 45 min
R="$(cd "$(dirname "$0")/.." && pwd)/runs-raw"; L=$R/b1/attacks-supp/exec/ledger.jsonl; G=$R/guard4.log; n=$(wc -l < $G); b0=$(grep '"event": "unit",' $L | grep -vc '"status": "verified"')
while true; do
  grep -q '"event": "done"' $L && { echo XONG; break; }
  tmux has-session -t ev-b1 2>/dev/null || { echo "phien ev-b1 da dung"; break; }
  [ $(grep '"event": "unit",' $L | grep -vc '"status": "verified"') -gt $b0 ] && { echo "co luot khong dat"; break; }
  tail -n +$((n+1)) $G | grep -v 'CANH BAO' | grep -q . && { echo "guard4:"; tail -n +$((n+1)) $G | grep -v 'CANH BAO'; break; }
  tmux has-session -t ev-guard4 2>/dev/null || { echo "guard4 da dung"; break; }
  [ $(date +%s) -gt 1798205400 ] && [ $(( $(date +%s) - $(stat -c %Y $L) )) -gt 2700 ] && { echo "khong co tien trien 45 phut"; break; }
  sleep 30; done
date -u; grep '"event": "unit",' $L | python3 -c "
import json,sys,collections; c=collections.Counter(json.loads(l)['status'] for l in sys.stdin); print(dict(c))"; grep '"event": "unit",' $L | grep -v '"status": "verified"' | tail -3 | cut -c1-500; tail -3 $R/b1/attacks.log
