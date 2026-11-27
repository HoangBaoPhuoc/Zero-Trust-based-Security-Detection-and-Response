#!/usr/bin/env bash
# Deploy v6 (object ownership decided by the PDP) to the AWS cluster, step by step, rolling back by itself on any failure.
# Run inside tmux so closing the terminal does not interrupt it:
#   tmux new -d -s v6-deploy 'bash v6/deploy_v6.sh 2>&1 | tee v6/deploy.log'
#
# Steps (each verified before the next):
#   1  add the v6 Rego to ConfigMap opa-policies-crapi     (additive: nothing calls `decision` yet)
#   2  add ConfigMap opa-owners-data + mount + --watch     (rolling restart of the 3 OPA pods)
#   3  publish the first ownership data from the BFF's Redis
#   4  switch the Envoy ext_authz path to .../decision     (the risky step; rolling restart)
#   5  smoke test through the edge + check the decision log carries object_verdict
# On failure: undo what was done, restore the saved opa-config, restart OPA, report.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CTX="${CTX:-ctx-aws}"; NS="${NS:-crapi}"
KC=(kubectl --context "$CTX" -n "$NS")
TS="$(date -u +%Y%m%dT%H%M%SZ)"; BK="$ROOT/v6/backup-$TS"; mkdir -p "$BK"
D="$ROOT/deploy/vendor/device-ca"
S1=0; S2=0; S4=0; ARGS_N=0; VOLS_N=0; MNTS_N=0

log()  { echo "[$(date -u +%FT%TZ)] $*"; }
health() {  # 0 when the edge answers /health with 200 through mTLS
  [[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$D/device-ca.crt" --cert "$D/issued/test-compliant/device.crt" \
        --key "$D/issued/test-compliant/device.key" --resolve crapi.ztlab.local:18444:127.0.0.1 https://crapi.ztlab.local:18444/health)" == "200" ]]
}
pods() {  # running pods only: skip pods already being terminated during a rolling restart
  "${KC[@]}" get pods -l app=opa -o json | python3 -I -c "
import sys,json
for i in json.load(sys.stdin)['items']:
    if not i['metadata'].get('deletionTimestamp') and i['status'].get('phase')=='Running': print(i['metadata']['name'])"
}
wait_ready() {  # wait_ready <seconds>: 3 OPA pods Ready and no old pods left
  local end=$((SECONDS+$1))
  while (( SECONDS < end )); do
    local ready; ready="$("${KC[@]}" get deploy opa-server -o jsonpath='{.status.readyReplicas}/{.status.replicas}/{.status.updatedReplicas}')"
    [[ "$ready" == "3/3/3" ]] && return 0
    sleep 5
  done
  return 1
}
probe_all() {  # every OPA pod must answer the v6 decision
  local ok=0 pod n=0
  local try
  for pod in $(pods); do
    for try in 1 2 3; do   # a pod may need a moment after the rollout; 3 tries, 5 s apart
      python3 "$ROOT/v6/pdp_probe.py" "$pod" --context "$CTX" --namespace "$NS" >> "$BK/probe.log" 2>&1 && break
      (( try == 3 )) && ok=1
      sleep 5
    done
  done
  return $ok
}
clean_cm() {  # clean_cm <name> > yaml-ish json without server-side fields
  "${KC[@]}" get cm "$1" -o json | python3 -I -c "
import sys,json
d=json.load(sys.stdin); m=d['metadata']
print(json.dumps({'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':m['name'],'namespace':m['namespace'],'labels':m.get('labels',{})},'data':d.get('data',{})}))"
}

rollback() {
  log "ROLLBACK started (S1=$S1 S2=$S2 S4=$S4)"
  if (( S4 )); then "${KC[@]}" apply -f "$BK/opa-config.json" >/dev/null && log "opa-config restored"; fi
  if (( S2 )); then
    "${KC[@]}" patch deploy opa-server --type json -p "[
      {\"op\":\"remove\",\"path\":\"/spec/template/spec/containers/0/args/$ARGS_N\"},
      {\"op\":\"remove\",\"path\":\"/spec/template/spec/containers/0/volumeMounts/$MNTS_N\"},
      {\"op\":\"remove\",\"path\":\"/spec/template/spec/volumes/$VOLS_N\"}]" >/dev/null && log "deployment spec restored"
  fi
  if (( S1 )); then "${KC[@]}" patch cm opa-policies-crapi --type json -p '[{"op":"remove","path":"/data/object_authz_v6.rego"}]' >/dev/null && log "v6 policy removed"; fi
  if (( S4 || S2 )); then "${KC[@]}" rollout restart deploy/opa-server >/dev/null; wait_ready 300 && log "OPA back to 3/3 on the v5 configuration"; fi
  health && log "edge /health = 200 after rollback" || log "WARNING: edge /health NOT 200 after rollback — investigate (backups in $BK)"
}
fail() { log "FAIL: $*"; rollback; echo "FAILED at $(date -u +%FT%TZ): $*" > "$ROOT/v6/DEPLOY-STATUS.txt"; exit 1; }

# ── 0. preflight and backups ────────────────────────────────────────────────
log "step 0: preflight (backups in $BK)"
wait_ready 60 || fail "OPA is not 3/3 ready before we start"
health || fail "edge /health is not 200 before we start"
clean_cm opa-config > "$BK/opa-config.json" || fail "cannot back up opa-config"
clean_cm opa-policies-crapi > "$BK/opa-policies-crapi.json" || fail "cannot back up policies"
"${KC[@]}" get deploy opa-server -o json > "$BK/opa-server-deploy.json" || fail "cannot back up the deployment"
grep -q 'zta/crapi/authz/allow' "$BK/opa-config.json" || fail "opa-config does not point at .../allow (already switched?)"
ARGS_N="$(python3 -I -c "import json;print(len(json.load(open('$BK/opa-server-deploy.json'))['spec']['template']['spec']['containers'][0]['args']))")"
MNTS_N="$(python3 -I -c "import json;print(len(json.load(open('$BK/opa-server-deploy.json'))['spec']['template']['spec']['containers'][0]['volumeMounts']))")"
VOLS_N="$(python3 -I -c "import json;print(len(json.load(open('$BK/opa-server-deploy.json'))['spec']['template']['spec']['volumes']))")"

# ── 1. policy (additive) ────────────────────────────────────────────────────
log "step 1: add object_authz_v6.rego to opa-policies-crapi"
PATCH="$(python3 -I -c "
import json
print(json.dumps({'data':{'object_authz_v6.rego':open('$ROOT/v6/opa/object_authz_v6.rego').read()}}))")"
"${KC[@]}" patch cm opa-policies-crapi --type merge -p "$PATCH" >/dev/null || fail "cannot patch the policy ConfigMap"; S1=1
ok=0; for _ in $(seq 1 30); do if probe_all; then ok=1; break; fi; sleep 10; done
(( ok )) || fail "the v6 rule did not load on all OPA pods within 5 minutes"
log "step 1 OK: v6 rules loaded and answering on every pod"

# ── 2. ownership data mount ─────────────────────────────────────────────────
log "step 2: ConfigMap opa-owners-data + mount + --watch"
echo '{"zta_owners":{}}' > "$BK/empty-owners.json"
"${KC[@]}" create configmap opa-owners-data --from-file=data.json="$BK/empty-owners.json" --dry-run=client -o yaml | "${KC[@]}" apply -f - >/dev/null \
  || fail "cannot create opa-owners-data"
"${KC[@]}" patch deploy opa-server --type json -p '[
  {"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"opa-owners-data","configMap":{"name":"opa-owners-data","optional":true}}},
  {"op":"add","path":"/spec/template/spec/containers/0/volumeMounts/-","value":{"name":"opa-owners-data","mountPath":"/owners-data","readOnly":true}},
  {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"/owners-data"}]' >/dev/null || fail "cannot patch the deployment"; S2=1
sleep 10; wait_ready 420 || fail "OPA did not come back 3/3 after adding the data mount"
probe_all || fail "v6 rules not answering after the data mount"
health || fail "edge /health not 200 after the data mount"
log "step 2 OK"

# ── 3. first ownership data ─────────────────────────────────────────────────
log "step 3: publish the first ownership data from Redis"
"${KC[@]}" exec -i deploy/bff -c bff -- python - --out - < "$ROOT/v6/bff/owners_sync.py" > "$BK/owners-first.json" 2>>"$BK/probe.log" \
  || fail "cannot read grants from the BFF"
python3 -I -c "import json;d=json.load(open('$BK/owners-first.json'));assert isinstance(d['zta_owners'],dict);print('kinds:',{k:len(v) for k,v in d['zta_owners'].items()})" \
  || fail "owners data is not valid JSON"
"${KC[@]}" create configmap opa-owners-data --from-file=data.json="$BK/owners-first.json" --dry-run=client -o yaml | "${KC[@]}" apply -f - >/dev/null \
  || fail "cannot publish owners data"
log "step 3 OK (the loop in tmux session v6-owners keeps it fresh)"

# ── 4. switch ext_authz to the decision document ────────────────────────────
log "step 4: switch ext_authz path to zta/crapi/authz/decision (risky step)"
NEWCFG="$(python3 -I -c "
import json
d=json.load(open('$BK/opa-config.json'))
d['data']['opa-config.yaml']=d['data']['opa-config.yaml'].replace('zta/crapi/authz/allow','zta/crapi/authz/decision')
print(json.dumps(d))")"
echo "$NEWCFG" | "${KC[@]}" apply -f - >/dev/null || fail "cannot apply the new opa-config"; S4=1
"${KC[@]}" rollout restart deploy/opa-server >/dev/null || fail "cannot restart OPA"
sleep 10; wait_ready 420 || fail "OPA did not come back 3/3 after the path switch"
probe_all || fail "v6 rules not answering after the path switch"
ok=0; for _ in $(seq 1 12); do if health; then ok=1; break; fi; sleep 5; done
(( ok )) || fail "edge /health is not 200 after the path switch (the plugin may not accept an object result)"
log "step 4 OK: traffic still allowed through the edge"

# ── 5. decision log carries the verdict ─────────────────────────────────────
log "step 5: decision log must now contain object_verdict"
for _ in $(seq 1 6); do health >/dev/null; sleep 2; done
seen=0
for pod in $(pods); do
  n="$("${KC[@]}" logs "$pod" -c opa --since=5m 2>/dev/null | grep -c 'object_verdict')"; seen=$((seen+n))
done
(( seen > 0 )) || fail "no object_verdict found in the OPA decision logs"
log "step 5 OK: $seen decision-log lines with object_verdict"

echo "DEPLOYED at $(date -u +%FT%TZ); backups: $BK" > "$ROOT/v6/DEPLOY-STATUS.txt"
log "v6 DEPLOYED. Start the sync loop:  tmux new -d -s v6-owners 'bash v6/owners_sync_loop.sh 2>&1 | tee v6/owners-sync.log'"
