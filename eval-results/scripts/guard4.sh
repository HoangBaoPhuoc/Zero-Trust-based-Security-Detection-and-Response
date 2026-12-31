#!/usr/bin/env bash
# one line per problem during block 4; silent when all is well
E="$(cd "$(dirname "$0")/.." && pwd)"; R=$E/runs-raw; seen=""; W0=$(wc -l < $R/watch.jsonl)
say() { case "$seen" in *"|$1|"*) ;; *) echo "$(date -u +%d/%m\ %H:%M:%S) $2"; seen="$seen|$1|";; esac; }; clr() { seen="${seen//|$1|/}"; }
while true; do now=$(date +%s)
 for s in ev-bg ev-hb ev-n2 ev-watch ev-l3 ev-export ev-host ev-guard; do if tmux has-session -t $s 2>/dev/null; then clr $s; else say $s "phien $s da dung"; fi; done
 for f in "bg-khoi4/bg/background.jsonl:300" "bg-khoi4/hardbenign/requests.jsonl:1500" "watch-alive.txt:90" "../evidence/L3/sampler.jsonl:240"; do p=${f%:*}; a=$((now-$(stat -c %Y $R/$p))); if [ $a -gt ${f#*:} ]; then say "$p" "$p khong co dong moi $a giay"; else clr "$p"; fi; done
 fr=$(df --output=avail -m / | tail -1); [ $fr -lt 1500 ] && say disk "dia con ${fr} MB" || clr disk
 m=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo); [ $m -lt 1500 ] && say mem "bo nho con ${m} MB" || clr mem
 W1=$(wc -l < $R/watch.jsonl); if [ $W1 -gt $W0 ]; then sed -n "$((W0+1)),${W1}p" $R/watch.jsonl | python3 -c "
import json,sys
for l in sys.stdin:
    w=json.loads(l)
    if w.get('boot'): continue
    if w['kind']=='rule' and w['state'].startswith('Alerting'): print('CANH BAO', w['rule'], {k:v for k,v in w['labels'].items() if k in ('user','username','source_principal','pod')})
    if w['kind']=='rule' and w.get('health') not in ('ok',None): print('luat khong khoe', w['rule'], w.get('health'), w['state'])
" | sort | uniq -c | while read -r l; do echo "$(date -u +%d/%m\ %H:%M:%S) $l"; done; W0=$W1; fi
 e=$(tail -c 400 $R/export.log | grep -c "error"); [ "$e" -gt 0 ] && say export "xuat log co loi: $(tail -n1 $R/export.log | cut -c1-200)" || clr export
 sleep 60; done
