#!/usr/bin/env bash
# every 2 min: host free disk (ALERT < 1500 MB); a tunnel that is down or hung twice in a row is replaced by our own supervised one (tmux pf-<port>)
H=~/Zero-Trust-based-Security-Detection-and-Response/eval-results; O=$H/runs-raw/hostwatch.txt; i=0
declare -A T=([13100]="ctx-aws plg-stack svc/loki 3100|ready" [8026]="ctx-aws plg-stack svc/mailhog 8025|api/v2/messages?limit=1" [3000]="ctx-aws plg-stack svc/grafana 3000|api/health" [8091]="ctx-aws plg-stack svc/incident-analyzer 8080|metrics" [18444]="ctx-aws istio-system svc/istio-ingressgateway 8443|")
ok() { if [ "$1" = 18444 ]; then timeout 15 bash -c "echo | openssl s_client -connect 127.0.0.1:18444 -servername crapi.ztlab.local -cert /home/usr_23521231_gm_uit_edu_vn/Zero-Trust-based-Security-Detection-and-Response/deploy/vendor/device-ca/issued/test-compliant/device.crt -key /home/usr_23521231_gm_uit_edu_vn/Zero-Trust-based-Security-Detection-and-Response/deploy/vendor/device-ca/issued/test-compliant/device.key 2>/dev/null | grep -q 'BEGIN CERT'"; else curl -s -m 20 -o /dev/null "http://127.0.0.1:$1/${T[$1]#*|}"; fi; }
while :; do N=$(date -u +%FT%TZ); f=$(df -BM --output=avail / | tail -1 | tr -dc 0-9); (( i++ % 5 == 0 )) && echo "$N free=${f}M" >> $O; [ "$f" -lt 1500 ] && echo "$N ALERT host disk ${f}M" >> $O
 for p in "${!T[@]}"; do [ -e /dev/shm/ev-nowatch ] && break; ok $p && continue; sleep 15; ok $p && continue; set -- ${T[$p]%|*}
  tmux kill-session -t =pf-$p 2>/dev/null; pkill -f "kubectl .*port-forward.* '?$p:"; sleep 2; tmux new -d -s pf-$p "$H/scripts/pf.sh $p $1 $2 $3 $4"; echo "$N tunnel $p replaced" >> $O; done
 sleep 120; done
