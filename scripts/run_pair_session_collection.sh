#!/usr/bin/env bash
# Queue a separate pilot after all previously frozen live collection is done.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
OUT="${OUT:-results/pair-session-pilot-20261116}"
[[ ! -e "$OUT" ]] || { echo "Preserve previous pilot: $OUT" >&2; exit 1; }
mkdir -p "$OUT"
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stages.log"; }
private_dir=""
cleanup() {
  rc=$?
  [[ -z "$private_dir" ]] || rm -rf "$private_dir"
  stage "EXIT=$rc"
}
trap cleanup EXIT
exec 9>/tmp/ztlab-matched-v2.lock
flock -n 9 || { stage 'BLOCKED: another matched pilot owns the lock'; exit 1; }
sha256sum -c docs/PAIR-SESSION-PILOT-2026-11-16.sha256 > "$OUT/freeze-check.log"
stage 'WAITING_FOR_EXPLICIT_STOP_RELEASE_AND_NO_OTHER_GENERATORS'
wait_started=$(date +%s)
while :; do
  set +e
  "$PY" - <<'PY'
from pathlib import Path
import sys
p=Path('results/bola-confirmation2-20261114/stages.log')
lines=p.read_text().splitlines() if p.exists() else []
starts=[i for i,line in enumerate(lines) if 'COLLECT_4H_CHUNK=1/8' in line]
tail=lines[starts[-1]:] if starts else lines
import json
marker=Path('results/bola-confirmation2-20261114/stopped-by-user.json')
released=False
if marker.exists():
    release=json.loads(marker.read_text())
    released=(release.get('status')=='stopped_by_user' and release.get('controller_stopped') is True
              and release.get('workload_stopped') is True)
if not released:
    sys.exit(2)  # no silent bypass of the legacy wait; explicit stop proof required
traffic={'crapi_load_n1.sh','crapi_noise_n2.sh','crapi_campaign_phaseb.sh','crapi_run_campaign.sh',
         'bola_confirmation2_workload.sh','candidate_confirmation_workload.sh','b_directions_pilot.py','run_bola_confirmation2.sh','collect_chunked.py'}
for proc in Path('/proc').glob('[0-9]*/cmdline'):
    try:args=proc.read_bytes().decode(errors='replace').split('\0')
    except OSError:continue
    if any(Path(arg).name in traffic for arg in args):sys.exit(1)
sys.exit(0)
PY
  ready=$?
  set -e
  [[ "$ready" -ne 2 ]] || { stage 'BLOCKED: current collection ended before all 8 chunks exported; no new traffic'; exit 1; }
  [[ "$ready" -ne 0 ]] || break
  (( $(date +%s) - wait_started < 216000 )) || { stage 'BLOCKED: wait exceeded 60h'; exit 1; }
  sleep 30
done
# Recheck immutable code/protocol after waiting, before any traffic.
sha256sum -c docs/PAIR-SESSION-PILOT-2026-11-16.sha256 > "$OUT/freeze-check-live.log"
stage 'VERIFY_LIVE_POLICY_AND_IMAGE_SNAPSHOT'
"$PY" tests/collection_runtime.py --out "$OUT/runtime-before.json"
"$PY" tests/pair_session_runtime.py --out "$OUT/session-settings.json"
export CRAPI_PILOT_PASSWORD="${CRAPI_PILOT_PASSWORD:-Test1234!}"
source tests/lib/crapi_common.sh
crapi_preflight
private_dir=$(mktemp -d /tmp/matched-bola-v2.XXXXXX)
chmod 700 "$private_dir"
mapfile -t actors < <("$PY" -c 'import json;print("\n".join(json.load(open("docs/MATCHED-BOLA-V3-2026-11-15.json"))["actors"]))')
for actor in "${actors[@]}"; do
  jar=$(crapi_login "$actor" 'Test1234!')
  mv "$jar" "$private_dir/$actor.cookies"
done
"$PY" - "$private_dir" "$BFF_URL" "$CRAPI_HOST:$_BFF_TUNNEL_PORT:127.0.0.1" "$CRAPI_CA_CERT" "$CRAPI_CLIENT_CERT" "$CRAPI_CLIENT_KEY" "$BROWSER_UA" "$LOKI_URL" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);protocol=json.load(open('docs/MATCHED-BOLA-V3-2026-11-15.json'))
c=dict(base=sys.argv[2],resolve=sys.argv[3],ca=sys.argv[4],cert=sys.argv[5],key=sys.argv[6],
       user_agent=sys.argv[7],loki=sys.argv[8],jars={u:str(p/(u+'.cookies')) for u in protocol['actors']},
       pair_session_budget_seconds=1500,login_password_env='CRAPI_PILOT_PASSWORD',
       mechanic_api='http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report')
(p/'config.json').write_text(json.dumps(c))
PY
stage 'PAIR_SESSION_PILOT_START; counterbalanced first-read/known-object and burst/slow; same actors with both rights outcomes; no model training'
set +e
timeout --signal=TERM --kill-after=20s 6h "$PY" tests/pair_session_collector.py \
  --config "$private_dir/config.json" --out "$OUT/traffic" > "$OUT/pilot.log" 2>&1
pilot_rc=$?
set -e
if (( pilot_rc != 0 )); then stage "PILOT_BLOCKED_OR_FAILED rc=$pilot_rc; inspect traffic/failure.json; no long campaign"; exit "$pilot_rc"; fi
"$PY" tests/collection_runtime.py --compare "$OUT/runtime-before.json" --out "$OUT/runtime-after.json"
stage 'EXPORT_START' 
sleep 15
raw="$OUT/raw/c0001-matched-v3"
"$PY" - "$OUT/traffic/pilot.json" "$raw" "$LOKI_URL" <<'PY'
import json,subprocess,sys
r=json.load(open(sys.argv[1]))
subprocess.run([sys.executable,'ml/loki_export_verified.py','--loki',sys.argv[3],
               '--start',str(r['start']-180),'--end',str(r['end']), '--out',sys.argv[2]],check=True)
PY
stage 'VERIFY_TRACE_AND_BUILD_VERSIONED_FEATURES'
"$PY" ml/verified_collection.py build --raw "$raw" --requests "$OUT/traffic/requests.jsonl" \
  --out "$OUT/dataset" > "$OUT/features.log" 2>&1
stage 'AUDIT_ORIGINAL_B_OBSERVABILITY'
"$PY" ml/b_observability_gate.py --features "$OUT/dataset/features/*.csv.gz" \
  --plan "$OUT/traffic/plan.json" --out "$OUT/B-observability.json" > "$OUT/B-observability.log" 2>&1
stage 'PILOT_FINISHED; paired outcomes and per-episode traces verified; not ML confirmation; no automatic long campaign or deployment'
