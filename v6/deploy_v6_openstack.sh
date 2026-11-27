#!/usr/bin/env bash
# Deploy v6 object verdict to the OPENSTACK OPA (PDP of the bff -> crapi-identity hop). Rolls back by itself on any failure.
#   tmux new -d -s v6-os-deploy 'bash v6/deploy_v6_openstack.sh 2>&1 | tee v6/deploy-os.log'
# Steps: 1 add rego (additive)  2 publish data (opa-jwks-data: kc_oidc + zta_owners) and check every pod sees it
#        3 switch ext_authz path crosscloud/allow -> crosscloud/decision  4 smoke through the edge + decision log has object_verdict
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AWS="${AWS:-ctx-aws}"; OS="${OS:-ctx-openstack}"; NS="${NS:-crapi}"
KC=(kubectl --context "$OS" -n "$NS")
TS="$(date -u +%Y%m%dT%H%M%SZ)"; BK="$ROOT/v6/backup-os-$TS"; mkdir -p "$BK"
D="$ROOT/deploy/vendor/device-ca"
S1=0; S2=0; S3=0; PATHDEC='zta/crapi/crosscloud/decision'
log() { echo "[$(date -u +%FT%TZ)] $*"; }
health() { [[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$D/device-ca.crt" --cert "$D/issued/test-compliant/device.crt" \
        --key "$D/issued/test-compliant/device.key" --resolve crapi.ztlab.local:18444:127.0.0.1 https://crapi.ztlab.local:18444/health)" == "200" ]]; }
pods() { "${KC[@]}" get pods -l app=opa -o json | python3 -I -c "
import sys,json
for i in json.load(sys.stdin)['items']:
    if not i['metadata'].get('deletionTimestamp') and i['status'].get('phase')=='Running': print(i['metadata']['name'])"; }
wait_ready() { local end=$((SECONDS+$1)); while (( SECONDS < end )); do
    [[ "$("${KC[@]}" get deploy opa-server -o jsonpath='{.status.readyReplicas}/{.status.replicas}/{.status.updatedReplicas}')" == "3/3/3" ]] && return 0; sleep 5; done; return 1; }
probe_all() {  # $1 = extra args for pdp_probe.py. Needs >=3 pods to answer, each with up to 3 tries.
  local ok=0 n=0 pod try
  for pod in $(pods); do
    n=$((n+1))
    for try in 1 2 3; do
      python3 "$ROOT/v6/pdp_probe.py" "$pod" --context "$OS" --namespace "$NS" --path zta/crapi/crosscloud/decision $1 >> "$BK/probe.log" 2>&1 && break
      (( try == 3 )) && ok=1; sleep 5
    done
  done
  (( n >= 3 )) || return 1
  return $ok
}
rollback() {
  log "ROLLBACK started (S1=$S1 S2=$S2 S3=$S3)"
  (( S3 )) && { "${KC[@]}" apply -f "$BK/opa-config.json" >/dev/null && log "opa-config restored"; }
  (( S2 )) && { "${KC[@]}" delete cm opa-jwks-data >/dev/null 2>&1 && log "opa-jwks-data removed (it did not exist before)"; }
  (( S1 )) && { "${KC[@]}" patch cm opa-policies-crapi --type json -p '[{"op":"remove","path":"/data/object_authz_v6_crosscloud.rego"}]' >/dev/null && log "v6 policy removed"; }
  if (( S3 || S2 )); then "${KC[@]}" rollout restart deploy/opa-server >/dev/null; wait_ready 300 && log "OPA back to 3/3 on the previous configuration"; fi
  health && log "edge /health = 200 after rollback" || log "WARNING: edge /health NOT 200 after rollback (backups in $BK)"
}
fail() { log "FAIL: $*"; rollback; echo "OS FAILED at $(date -u +%FT%TZ): $*" > "$ROOT/v6/DEPLOY-STATUS-OS.txt"; exit 1; }

log "step 0: preflight (backups in $BK)"
wait_ready 60 || fail "OPA (OpenStack) is not 3/3 ready before we start"
health || fail "edge /health is not 200 before we start"
"${KC[@]}" get cm opa-config -o json > "$BK/opa-config.full.json" || fail "cannot back up opa-config"
python3 -I -c "
import json;d=json.load(open('$BK/opa-config.full.json'));m=d['metadata']
print(json.dumps({'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':m['name'],'namespace':m['namespace'],'labels':m.get('labels',{})},'data':d['data']}))" > "$BK/opa-config.json"
grep -q 'zta/crapi/crosscloud/allow' "$BK/opa-config.json" || fail "opa-config does not point at crosscloud/allow (already switched?)"
"${KC[@]}" get cm opa-jwks-data >/dev/null 2>&1 && fail "opa-jwks-data already exists on OpenStack: refusing to overwrite it blindly"
kubectl --context "$AWS" -n "$NS" get cm opa-jwks-data >/dev/null 2>&1 || fail "AWS opa-jwks-data (JWKS source) not readable"

log "step 1: add object_authz_v6_crosscloud.rego to opa-policies-crapi"
PATCH="$(python3 -I -c "
import json
print(json.dumps({'data':{'object_authz_v6_crosscloud.rego':open('$ROOT/v6/opa/object_authz_v6_crosscloud.rego').read()}}))")"
"${KC[@]}" patch cm opa-policies-crapi --type merge -p "$PATCH" >/dev/null || fail "cannot patch the policy ConfigMap"; S1=1
ok=0; for _ in $(seq 1 30); do if probe_all ""; then ok=1; break; fi; sleep 10; done
(( ok )) || fail "the v6 rule did not load on all OpenStack OPA pods within 5 minutes"
log "step 1 OK"

log "step 2: publish merged data (kc_oidc + zta_owners) as opa-jwks-data on OpenStack"
kubectl --context "$AWS" -n "$NS" exec -i deploy/bff -c bff -- python - --out - < "$ROOT/v6/bff/owners_sync.py" > "$BK/owners.json" || fail "cannot read grants from the BFF"
kubectl --context "$AWS" -n "$NS" get cm opa-jwks-data -o jsonpath='{.data.data\.json}' > "$BK/jwks.json" || fail "cannot read AWS JWKS"
python3 -I "$ROOT/v6/merge_os_data.py" "$BK/jwks.json" "$BK/owners.json" > "$BK/merged.json" || fail "cannot merge data"
"${KC[@]}" create configmap opa-jwks-data --from-file=data.json="$BK/merged.json" --dry-run=client -o yaml | "${KC[@]}" apply -f - >/dev/null || fail "cannot publish data"; S2=1
ok=0; for _ in $(seq 1 24); do if probe_all "--require-data kc_oidc/issuer"; then ok=1; break; fi; sleep 10; done
if (( ! ok )); then
  log "data not visible without restart; rolling restart of OPA (OpenStack)"
  "${KC[@]}" rollout restart deploy/opa-server >/dev/null; sleep 10; wait_ready 420 || fail "OPA did not come back 3/3 after restart"
  probe_all "--require-data kc_oidc/issuer" || fail "OpenStack OPA pods do not see kc_oidc after restart"
fi
health || fail "edge /health not 200 after publishing data"
log "step 2 OK"

log "step 3: switch ext_authz path to $PATHDEC (risky step)"
NEWCFG="$(python3 -I -c "
import json
d=json.load(open('$BK/opa-config.json'))
d['data']['opa-config.yaml']=d['data']['opa-config.yaml'].replace('zta/crapi/crosscloud/allow','$PATHDEC')
print(json.dumps(d))")"
echo "$NEWCFG" | "${KC[@]}" apply -f - >/dev/null || fail "cannot apply the new opa-config"; S3=1
"${KC[@]}" rollout restart deploy/opa-server >/dev/null || fail "cannot restart OPA"
sleep 10; wait_ready 420 || fail "OPA did not come back 3/3 after the path switch"
probe_all "--require-data kc_oidc/issuer" || fail "v6 rules not answering after the path switch"
ok=0; for _ in $(seq 1 12); do if health; then ok=1; break; fi; sleep 5; done
(( ok )) || fail "edge /health not 200 after the path switch (the plugin may not accept an object result)"
log "step 3 OK: traffic still allowed through the edge"

log "step 4: decision log must contain object_verdict (needs identity traffic; sending a few health checks and waiting)"
for _ in $(seq 1 6); do health >/dev/null; sleep 2; done
seen=0; for _ in $(seq 1 12); do
  seen=0; for pod in $(pods); do n="$("${KC[@]}" logs "$pod" -c opa --since=3m 2>/dev/null | grep -c 'object_verdict')"; seen=$((seen+n)); done
  (( seen > 0 )) && break; sleep 10
done
(( seen > 0 )) || fail "no object_verdict found in the OpenStack OPA decision logs"
log "step 4 OK: $seen decision-log lines with object_verdict"
echo "OS DEPLOYED at $(date -u +%FT%TZ); backups: $BK" > "$ROOT/v6/DEPLOY-STATUS-OS.txt"
log "v6 (OpenStack) DEPLOYED. Start the sync loop:  tmux new -d -s v6-owners-os 'bash v6/owners_sync_openstack_loop.sh 2>&1 | tee v6/owners-sync-os.log'"
