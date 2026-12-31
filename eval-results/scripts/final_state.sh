#!/usr/bin/env bash
# read-only: state that must hold before block 3; writes evidence/he-thong-cuoi.txt. exit 1 if a condition fails
E="$(cd "$(dirname "$0")/.." && pwd)"; W=~/zt-fix-20261223/repo; bad=0
c() { local n="$1"; shift; local v; v="$("$@")"; echo "$n: $v"; }
t() { if [ "$2" = "$3" ]; then echo "[DAT ] $1: $2"; else echo "[HONG] $1: $2 (can $3)"; bad=1; fi; }
{ echo "# He thong cuoi, $(date -u +%FT%TZ)"; echo "commit (nhanh fix/zt-enforcement): $(git -C $W rev-parse HEAD)"; echo "BFF main.py trong pod: $(kubectl --context ctx-aws -n crapi exec deploy/bff -c bff -- sha256sum main.py | cut -c1-64)"
for x in ctx-aws ctx-openstack; do K="kubectl --context $x"
  t "$x NetworkPolicy eval-tmp-*" "$($K get netpol -A --no-headers 2>/dev/null | grep -c eval-tmp)" 0
  t "$x pod co nhan eval=true" "$($K get pod -A -l eval=true --no-headers 2>/dev/null | wc -l)" 0
  t "$x pod thu (probe, npprobe)" "$($K get pod -A --no-headers 2>/dev/null | grep -ciE 'probe|eval-' )" 0
  t "$x OPA san sang" "$($K -n crapi get deploy opa-server -o jsonpath='{.status.readyReplicas}')" 3
  [ $x = ctx-openstack ] && t "$x user_gate_enforced" "$($K -n crapi get cm opa-policies-crapi -o json | grep -oE 'user_gate_enforced := (true|false)' | sort -u | tr '\n' ' ' | sed 's/ $//')" "user_gate_enforced := true"
done
t "ZT_ENFORCE_AT" "$(kubectl --context ctx-aws -n crapi get deploy bff -o json | python3 -c "import json,sys; print(next((e['value'] for e in json.load(sys.stdin)['spec']['template']['spec']['containers'][0]['env'] if e['name']=='ZT_ENFORCE_AT'),''))")" pdp
t "canh bao bao mat dang keu" "$(~/eval-venv/bin/python - "$E" <<'PY'
import sys; sys.path.insert(0, sys.argv[1]+'/scripts')
from f0_rules import grafana
print(sum(a['state'].startswith(('Alerting','Pending')) for g in grafana('GET','/api/prometheus/grafana/api/v1/rules')['data']['groups'] if g['name'] != 'incident-analyzer' for r in g['rules'] for a in r.get('alerts', [])))
PY
)" 0
echo; echo "# anh dang chay (ma bam)"; for x in ctx-aws ctx-openstack; do kubectl --context $x get pod -A -o json | python3 -c "
import json,sys
S={(p['metadata']['namespace'],c['name'],c['image'],c['imageID'].split('@')[-1]) for p in json.load(sys.stdin)['items'] if p['status']['phase']=='Running' for c in p['status'].get('containerStatuses',[])}
for s in sorted(S): print('$x',*s)"; done
echo; echo "# ma bam cau hinh"; for x in ctx-aws ctx-openstack; do for o in "crapi cm/opa-policies-crapi" "crapi cm/opa-config" "plg-stack cm/promtail-config" "plg-stack cm/grafana-alerting" "plg-stack cm/loki-config" "istio-system envoyfilter" "crapi netpol" "identity netpol"; do set -- $o; echo "$x $1/$2 $(kubectl --context $x -n $1 get $2 -o json 2>/dev/null | python3 -c "
import json,sys,hashlib
try: d=json.load(sys.stdin)
except ValueError: print('khong co'); sys.exit()
I=d.get('items',[d]); print(len(I), hashlib.sha256(json.dumps([[i['metadata']['name'],i.get('data') or i.get('spec')] for i in sorted(I,key=lambda i:i['metadata']['name'])],sort_keys=True).encode()).hexdigest())")"; done; done; } | tee "$E/evidence/he-thong-cuoi.txt.new"
grep -q '^\[HONG\]' "$E/evidence/he-thong-cuoi.txt.new" && { echo CHUA DAT; exit 1; }; mv "$E/evidence/he-thong-cuoi.txt.new" "$E/evidence/he-thong-cuoi.txt"; echo OK
