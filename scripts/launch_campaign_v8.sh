#!/usr/bin/env bash
# Launch campaign v8 (about 7 days): ONE collection that keeps every log a later analysis may need.
#   freeze -> prechecks -> plan -> executor freeze -> tmux sessions (background, attacks, status, probes, port-forward watchdog, k8s events).
# Usage: scripts/launch_campaign_v8.sh [start-delay-seconds]   (default 2400: time to finish freezing before the schedule starts)
#   DRY_RUN=1   stops after freeze + plan + executor freeze (no tmux, no traffic).
#   PROBES=0    do not run the BFLA / lateral-movement probes.
# Refuses to run if a unit test fails, a frozen file changed after the freeze, disk is below MIN_DISK_GB, or Loki lacks a core stream.
# Does not touch the cluster except read-only checks. See docs/DATASET-SCHEMA-V8.md for what is collected and why.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
DELAY="${1:-2400}"
PY="${PY:-$HOME/ml-venv/bin/python}"
MIN_DISK_GB="${MIN_DISK_GB:-8}"
STAMP=$(date -u +%Y%m%dT%H%MZ)
[[ -z "${DRY_RUN:-}" ]] || STAMP="$STAMP-DRY"
OUT="results/campaign-v8-$STAMP"
[[ ! -e "$OUT" ]] || { echo "Preserve previous output: $OUT" >&2; exit 1; }
for s in campaign8-bg campaign8-exec campaign8-status campaign8-probes campaign8-pf campaign8-events; do
  ! tmux has-session -t "$s" 2>/dev/null || { echo "tmux session $s already exists; a campaign may be running" >&2; exit 1; }
done
echo "== 1/7 tests"; "$PY" -m unittest discover -s tests -p "test_*.py" 2>&1 | tail -3
"$PY" -m unittest discover -s tests -p "test_*.py" >/dev/null 2>&1 || { echo "unit tests failed; not launching" >&2; exit 1; }
echo "== 2/7 consolidated freeze"
mkdir -p "$OUT"
"$PY" tests/freeze_campaign_v8.py freeze --out "docs/FREEZE-V8-$STAMP"
"$PY" tests/freeze_campaign_v8.py verify --manifest "docs/FREEZE-V8-$STAMP.sha256"
echo "== 3/7 environment and prechecks"
source tests/lib/crapi_common.sh
crapi_preflight
export BFF_URL CRAPI_RESOLVE="$CRAPI_HOST:$_BFF_TUNNEL_PORT:127.0.0.1" CRAPI_CA_CERT CRAPI_CLIENT_CERT CRAPI_CLIENT_KEY LOKI_URL BROWSER_UA
export CRAPI_PILOT_PASSWORD="${CRAPI_PILOT_PASSWORD:-Test1234!}"
openssl x509 -in "$CRAPI_CLIENT_CERT" -noout -enddate
free_gb=$(df --output=avail -BG . | tail -1 | tr -dc 0-9)
(( free_gb >= MIN_DISK_GB )) || { echo "only ${free_gb} GB free (< ${MIN_DISK_GB} GB); free space or set MIN_DISK_GB" >&2; exit 1; }
jobs_json=$(curl -s --max-time 10 "$LOKI_URL/loki/api/v1/label/job/values" || true)
for job in envoy-access opa-decisions bff-audit; do
  grep -q "\"$job\"" <<<"$jobs_json" || { echo "Loki has no stream job=$job ($LOKI_URL); not launching" >&2; exit 1; }
done
# Keycloak success events are logged at debug unless KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL=info (enabled again 19/11). A real login
# must show up as type=LOGIN in Loki, otherwise the dataset would silently lack authentication events. SKIP_KC_EVENT_CHECK=1 to bypass.
if [[ -z "${SKIP_KC_EVENT_CHECK:-}" ]]; then
  J="$(crapi_login testuser01 "$CRAPI_PILOT_PASSWORD")" || { echo "test login failed; cannot verify Keycloak events" >&2; exit 1; }
  rm -f "$J"
  seen=0
  for _ in $(seq 1 12); do
    seen=$(curl -s --max-time 10 -G "$LOKI_URL/loki/api/v1/query" \
      --data-urlencode 'query=sum(count_over_time({job="kubernetes-pods", app="keycloak"} |~ "type=.?LOGIN" [3m]))' \
      | "$PY" -c 'import sys,json; r=json.load(sys.stdin)["data"]["result"]; print(int(float(r[0]["value"][1])) if r else 0)' 2>/dev/null || echo 0)
    (( seen >= 1 )) && break
    sleep 10
  done
  (( seen >= 1 )) || { echo "Keycloak LOGIN event not visible in Loki after a real login; not launching" >&2; exit 1; }
  echo "keycloak LOGIN events visible in Loki: $seen"
fi
START=$(( $(date +%s) + DELAY ))
echo "== 4/7 plan (start epoch $START)"
"$PY" tests/campaign_plan_v7.py --start "$START" --out "$OUT/plan.json" | tail -5
if [[ "${PROBES:-1}" != "0" ]]; then
  "$PY" tests/campaign_probes_v8.py plan --start "$START" --hours 168 --windows "$OUT/plan.windows.json" --out "$OUT/probes-plan.json"
fi
SOURCES=()
while read -r _ f; do [[ "$f" == tests/* || "$f" == ml/* || "$f" == services/* || "$f" == opa/* ]] && SOURCES+=(--source "$f"); done < "docs/FREEZE-V8-$STAMP.sha256"
echo "== 5/7 executor freeze"
"$PY" ml/confirmation_plan.py --plan "$OUT/plan.json" --model docs/CAMPAIGN-EVALUATION-BUNDLE-V7.json "${SOURCES[@]}" --out "$OUT/freeze"
private=$(mktemp -d /tmp/campaign8-private.XXXXXX); chmod 700 "$private"
echo "== 6/7 private config"
"$PY" - "$private" "$BFF_URL" "$CRAPI_RESOLVE" "$CRAPI_CA_CERT" "$CRAPI_CLIENT_CERT" "$CRAPI_CLIENT_KEY" "$BROWSER_UA" "$LOKI_URL" "$OUT" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1]); out = pathlib.Path(sys.argv[9])
actors = ['victim%02d' % i for i in range(1, 13)]
cfg = dict(base=sys.argv[2], resolve=sys.argv[3], ca=sys.argv[4], cert=sys.argv[5], key=sys.argv[6], user_agent=sys.argv[7], loki=sys.argv[8],
           jars={a: str(p / (a + '.cookies')) for a in actors},
           mechanic_api='http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report')
proto = dict(actors=actors, actor_emails={a: a + '@ztlab.local' for a in actors}, requests_per_episode=4, gap_seconds=360,
             window_seconds=300, step_seconds=60, observation_delay_seconds=5)
(p / 'config.json').write_text(json.dumps(cfg)); (p / 'protocol.json').write_text(json.dumps(proto))
PY
cp "$OUT/plan.victims.json" "$private/victims.json"
[[ -z "${DRY_RUN:-}" ]] || { echo "DRY_RUN: freeze + prechecks + plan + executor freeze succeeded; stopping before tmux. Artifacts: $OUT, docs/FREEZE-V8-$STAMP.*"; rm -rf "$private"; exit 0; }
echo "== 7/7 tmux sessions"
ENVF="$private/env.sh"
cat > "$ENVF" <<EOF
export BFF_URL='$BFF_URL' CRAPI_RESOLVE='$CRAPI_RESOLVE' CRAPI_CA_CERT='$CRAPI_CA_CERT' CRAPI_CLIENT_CERT='$CRAPI_CLIENT_CERT' CRAPI_CLIENT_KEY='$CRAPI_CLIENT_KEY' LOKI_URL='$LOKI_URL' BROWSER_UA='$BROWSER_UA'
export CRAPI_PILOT_PASSWORD='$CRAPI_PILOT_PASSWORD'
export CAMPAIGN_CONFIG='$private/config.json' CAMPAIGN_PROTOCOL='$private/protocol.json' CAMPAIGN_VICTIMS='$private/victims.json' CAMPAIGN_OUT='$PWD/$OUT/adapter'
EOF
chmod 600 "$ENVF"
tmux new-session -d -s campaign8-bg "cd $PWD && source $ENVF && $PY tests/campaign_background_v8.py run --out $OUT/bg --hours 168 --chunk-hours 6 2>&1 | tee -a $OUT/bg.log"
tmux new-session -d -s campaign8-exec "cd $PWD && source $ENVF && $PY ml/confirmation_executor.py run --freeze $OUT/freeze --out $OUT/exec --adapter campaign_adapter_v7:run_unit 2>&1 | tee -a $OUT/exec.log"
tmux new-session -d -s campaign8-status "cd $PWD && while true; do date -u +%FT%TZ >> $OUT/status.log; ls $OUT/bg/chunks.jsonl >/dev/null 2>&1 && wc -l < $OUT/bg/chunks.jsonl >> $OUT/status.log; df -h --output=avail . | tail -1 >> $OUT/status.log; cat $OUT/bg/heartbeat.json 2>/dev/null >> $OUT/status.log; echo >> $OUT/status.log; sleep 300; done"
tmux new-session -d -s campaign8-pf "cd $PWD && bash scripts/pf_watchdog_v8.sh $OUT/pf-watchdog.log"
tmux new-session -d -s campaign8-events "cd $PWD && $PY tests/k8s_events_v8.py run --out $OUT/k8s-events --hours 170 2>&1 | tee -a $OUT/k8s-events.log"
if [[ "${PROBES:-1}" != "0" ]]; then
  tmux new-session -d -s campaign8-probes "cd $PWD && source $ENVF && $PY tests/campaign_probes_v8.py run --plan $OUT/probes-plan.json --out $OUT/probes 2>&1 | tee -a $OUT/probes.log"
fi
cat > "$OUT/LAUNCH.txt" <<EOF
launched $(date -u +%FT%TZ) stamp=$STAMP schedule_start_epoch=$START probes=${PROBES:-1}
freeze: docs/FREEZE-V8-$STAMP.sha256 (+ .runtime.json)
tmux: campaign8-bg, campaign8-exec, campaign8-status, campaign8-pf, campaign8-events, campaign8-probes ; private dir $private (contains cookie jars paths, never commit)
check: tail -n 20 $OUT/bg/heartbeat.json ; wc -l $OUT/bg/chunks.jsonl ; tail -n 5 $OUT/exec/*.jsonl ; tail $OUT/pf-watchdog.log ; wc -l $OUT/probes/probes.jsonl
resume after a runner death: python3 tests/campaign_background_v8.py run --continue-from $OUT/bg --out <NEW dir> ...
stop: for s in campaign8-bg campaign8-exec campaign8-status campaign8-pf campaign8-events campaign8-probes; do tmux kill-session -t \$s; done
EOF
cat "$OUT/LAUNCH.txt"
