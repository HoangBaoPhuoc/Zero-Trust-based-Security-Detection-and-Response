#!/usr/bin/env bash
# every 60 s: stop conditions of section 2.3 -> runs-raw/guard.txt (ALERT lines)
cd "$(dirname "$0")/../.."; . eval-results/scripts/nodes.sh; G=eval-results/runs-raw/guard.txt
while :; do T=$(date -u +%FT%TZ)
  for h in aws_master aws_w1 aws_w2 os_master os_w1 os_w2; do r=$(n $h "awk '/MemTotal/{t=\$2}/MemAvailable/{a=\$2}END{printf \"%d \",100*a/t}' /proc/meminfo; df --output=pcent / | tail -1 | tr -d ' %'" 2>/dev/null); set -- $r
    [ -n "${2:-}" ] && { [ "$1" -lt 10 ] || [ "$2" -gt 90 ]; } && echo "$T ALERT $h memfree=$1% disk=$2%" >> $G; echo "$T $h mem_avail%=${1:-?} disk%=${2:-?}" > /dev/shm/ev-guard-$h; done
  hs=$(n aws_gateway "sudo wg show wg0 latest-handshakes | awk '{print systime()-\$2}'" 2>/dev/null); [ -n "$hs" ] && [ "$hs" -gt 180 ] && echo "$T ALERT wireguard handshake ${hs}s" >> $G
  for c in ctx-aws ctx-openstack; do kubectl --context $c get pods -A -o json 2>/dev/null | python3 -c "
import json,sys,datetime as d
n=d.datetime.now(d.timezone.utc)
for p in json.load(sys.stdin)['items']:
  for s in p['status'].get('containerStatuses',[]):
    for k in ('state','lastState'):
      t=s.get(k,{}).get('terminated') or {}
      if t.get('reason')=='OOMKilled' and (n-d.datetime.fromisoformat(t['finishedAt'].replace('Z','+00:00'))).total_seconds()<90: print('ALERT OOMKilled',p['metadata']['name'],s['name'])" | sed "s/^/$T /" >> $G; done
  sleep 45; done
