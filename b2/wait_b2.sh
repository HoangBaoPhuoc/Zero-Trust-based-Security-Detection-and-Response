#!/usr/bin/env bash
# returns when B2 is done, or as soon as something needs a look
cd "$(dirname "$0")/../eval-results/runs-raw"; L=b2/attacks-supp/exec/ledger.jsonl; n0=${1:-0}; T0=$(python3 -c "import json;print(json.load(open('b2/attacks-supp/plan.json'))['start'])")
bad() { grep '"event": "unit",' $L 2>/dev/null | grep -vc '"status": "verified"'; }; age() { echo $(( $(date +%s) - $(stat -c %Y "$1" 2>/dev/null || echo 0) )); }
while true; do
  grep -q '"event": "done"' $L 2>/dev/null && { echo XONG; break; }
  [ "$(bad)" -gt "$n0" ] && { echo "co luot khong dat"; break; }
  for s in ev-b2 ev-bg ev-hb ev-n2 ev-export ev-host; do tmux has-session -t =$s 2>/dev/null || { echo "phien $s da dung"; break 2; }; done
  [ "$(age bg-b2/bg/background.jsonl)" -gt 300 ] && { echo "luu luong nen dung $(age bg-b2/bg/background.jsonl) giay"; break; }
  [ "$(age bg-b2/hardbenign/requests.jsonl)" -gt 1800 ] && { echo "bo sinh nguoi dung dung"; break; }
  [ "$(date +%s)" -gt $((T0+3000)) ] && [ "$(age $L)" -gt 2700 ] && { echo "khong co tien trien 45 phut"; break; }
  [ "$(age b2/export.log)" -gt 5400 ] && { echo "bo xuat log dung"; break; }
  [ "$(df --output=avail -m / | tail -1)" -lt 1800 ] && { echo "dia con it"; break; }
  [ "$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)" -lt 1200 ] && { echo "bo nho con it"; break; }
  sleep 30; done
date -u; grep '"event": "unit",' $L 2>/dev/null | python3 -c "
import json,sys,collections; c=collections.Counter(json.loads(l)['status'] for l in sys.stdin); print(dict(c))"; grep '"event": "unit",' $L 2>/dev/null | grep -v '"status": "verified"' | tail -3 | cut -c1-500; tail -3 b2/attacks.log 2>/dev/null
