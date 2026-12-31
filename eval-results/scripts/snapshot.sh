#!/usr/bin/env bash
# usage: snapshot.sh <outdir>  read-only state snapshot of both clusters; Secret values only as sha256
set -u; O="$1"; mkdir -p "$O"; chmod 700 "$O"
for c in ctx-openstack ctx-aws; do
  : > "$O/$c.objects.tsv"
  for r in $(kubectl --context $c api-resources --verbs=list -o name | grep -vE '^(events|events.events.k8s.io|componentstatuses)|metrics.k8s.io'); do
    kubectl --context $c get "$r" -A -o json 2>/dev/null | python3 -c '
import json,sys
r=sys.argv[1]
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for i in d.get("items",[]):
  m=i["metadata"]; print(r,m.get("namespace","-"),m["name"],m.get("uid",""),m.get("resourceVersion",""),m.get("generation",""),sep="\t")' "$r" >> "$O/$c.objects.tsv"
  done
  kubectl --context $c get deploy,sts,ds,cronjob,svc,cm,networkpolicy,peerauthentication,authorizationpolicy,envoyfilter,sa,role,rolebinding,clusterrole,clusterrolebinding -A -o yaml > "$O/$c.objects.yaml"
  kubectl --context $c get secret -A -o json | python3 -c '
import json,sys,hashlib
for i in json.load(sys.stdin)["items"]:
  m=i["metadata"]; print(m["namespace"],m["name"],i.get("type"),hashlib.sha256(json.dumps(i.get("data") or {},sort_keys=True).encode()).hexdigest(),sep="\t")' > "$O/$c.secrets.tsv"
  wc -l "$O/$c.objects.tsv" "$O/$c.secrets.tsv"
done
date -u +%FT%TZ > "$O/taken-at.txt"
