#!/usr/bin/env bash
# Real workflow pilot queued after all already-frozen measurements/confirmations.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
OUT=results/b-directions-20261114/live-pilot
mkdir -p "$OUT"
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stages.log"; }
private_dir=""
cleanup() { rc=$?; [[ -z "$private_dir" ]] || rm -rf "$private_dir"; stage "EXIT=$rc"; }
trap cleanup EXIT
stage 'WAITING_FOR_EXISTING_CONFIRMATIONS; no traffic generated'
wait_start=$(date +%s)
while :; do
  for log in results/verification-20261114/stages.log results/model-confirmation-20261114/stages.log results/ab-confirmation-20261114/stages.log; do
    if rg -q 'EXIT=[1-9]' "$log"; then stage "BLOCKED: dependency failed: $log"; exit 1; fi
  done
  if rg -q 'AB_CONFIRMATION_FINISHED' results/ab-confirmation-20261114/stages.log &&
     [[ -f results/b-directions-20261114/evaluation/comparison.json ]]; then break; fi
  if (( $(date +%s) - wait_start > 259200 )); then stage 'BLOCKED: exceeded 72h'; exit 1; fi
  sleep 30
done
source tests/lib/crapi_common.sh
stage 'PILOT_START; no policy changes or alternate ingress'
crapi_preflight
private_dir=$(mktemp -d /tmp/b-directions-pilot.XXXXXX)
chmod 700 "$private_dir"
for user in testuser01 testuser02 merchant01; do
  jar=$(crapi_login "$user" 'Test1234!')
  mv "$jar" "$private_dir/$user.cookies"
done
"$PY" - "$private_dir" "$BFF_URL" "$CRAPI_HOST:$_BFF_TUNNEL_PORT:127.0.0.1" "$CRAPI_CA_CERT" "$CRAPI_CLIENT_CERT" "$CRAPI_CLIENT_KEY" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
config=dict(base=sys.argv[2],resolve=sys.argv[3],ca=sys.argv[4],cert=sys.argv[5],key=sys.argv[6],
            jars={u:str(p/(u+'.cookies')) for u in ('testuser01','testuser02','merchant01')},
            mechanic_api='http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report')
(p/'config.json').write_text(json.dumps(config))
PY
set +e
timeout --signal=TERM --kill-after=15s 20m "$PY" tests/b_directions_pilot.py --config "$private_dir/config.json" --out "$OUT" \
  > "$OUT/pilot.log" 2>&1
pilot_rc=$?
set -e
if [[ -f "$OUT/requests.jsonl" ]]; then
  sleep 15 # allow telemetry ingestion before the single export
  "$PY" - "$OUT" <<'PY'
import json,pathlib,subprocess,sys
out=pathlib.Path(sys.argv[1]); rows=[json.loads(line) for line in (out/'requests.jsonl').read_text().splitlines()]
if rows:
    subprocess.run([sys.executable,'tests/phaseb_gate.py','export','--loki','http://localhost:13100',
                    '--start',str(min(r['start'] for r in rows)), '--end',str(max(r['end'] for r in rows)+5),
                    '--out',str(out/'raw')],check=True)
PY
fi
if (( pilot_rc != 0 )); then stage "PILOT_BLOCKED_OR_FAILED rc=$pilot_rc; see failure.json and raw logs"; exit "$pilot_rc"; fi
stage 'PILOT_FINISHED; see pilot.json; not an ML confirmation'
