#!/usr/bin/env bash
# block 3: load -> yc9 -> E1 -> E4 -> K3, nothing else running. usage: block3.sh <step...>   steps: load yc9 e1 e4 k3
E="$(cd "$(dirname "$0")/../.." && pwd)"; PY=~/eval-venv/bin/python; cd "$E/scripts/k3"; K="kubectl --context ctx-aws"; L="$E/evidence/suahatang/timeline.tsv"
note() { printf '%s\t%s\n' "$(date -u +%FT%TZ)" "khoi 3: $*" | tee -a "$L"; }
flush() { curl -s -m 120 -X POST -o /dev/null -w "flush HTTP %{http_code}\n" http://127.0.0.1:13100/flush; }
for s in "$@"; do note "$s bat dau"; case $s in
 load) flush; $PY e2.py load;;
 them) $PY e2.py them;;
 yc9) touch /dev/shm/ev-nowatch; $PY e2.py yc9; rm -f /dev/shm/ev-nowatch; $K -n plg-stack get deploy grafana incident-analyzer; for c in ctx-aws ctx-openstack; do kubectl --context $c -n plg-stack get ds promtail; done;;
 e1) RATE=$($PY - <<'PY'
import json, statistics as st, sys
sys.path.insert(0, '..'); from evallib import EV
# saturation = lowest level at which a stop condition of 2.3 ended the run in at least 2 of 3 repetitions; the highest level that all repetitions sustained is `giu_duoc`
R = [json.loads(l) for l in open(EV/'E2/load.jsonl')]; g = {}
for r in R: g.setdefault(r['rate'], []).append(r)
bad = {k: sum(bool(x.get('aborted') or x.get('error') or x.get('dropped') or (x.get('failed_rate') or 0) > .05) for x in v) for k, v in g.items()}
ok = max(k for k in g if not bad[k]); sat = min((k for k in g if bad[k] >= 2), default=None)
r = max(10, min(100, -(-3*ok//10)-1)); json.dump(dict(so_lan_dung=bad, giu_duoc=ok, bao_hoa=sat, rate_e1=r, luat='duoi 30% cua muc cao nhat ma ca 3 lan deu giu duoc'), open(EV/'E1-rate.json', 'w')); print(r)
PY
); note "E1 muc tai $RATE yeu cau/giay"; ./spire.sh add; $PY e1.yaml.py > /dev/shm/e1.yaml; $K apply -f /dev/shm/e1.yaml 2>&1 | grep -v Warning
   for d in svc0 svc1 svc2 client0 client1 opa; do $K -n eval-bench rollout status deploy/$d --timeout=300s || { note "E1 $d khong len"; exit 1; }; done; sleep 45
   $PY e1_check.py && $PY e1.py $RATE
   mkdir -p "$E/evidence/E1"; cp /dev/shm/e1.yaml "$E/evidence/E1/manifest-tam.yaml"; $K delete -f /dev/shm/e1.yaml --ignore-not-found 2>&1 | grep -vc Warning; ./spire.sh del;;
 e4) $PY e4.py;;
 k3) $PY k3.py;;
 esac; note "$s xong rc=$?"; done
