#!/usr/bin/env bash
# Launch the B_authz campaign (about 7 days): freeze -> plan -> executor freeze -> tmux sessions (background, attacks, status).
# Usage: scripts/launch_campaign_b_authz.sh [start-delay-seconds]   (default 2400: time to finish freezing before the schedule starts)
# Refuses to run if any unit test fails or a frozen file changed after the freeze. Does not touch the cluster except read-only checks.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
DELAY="${1:-2400}"
PY="${PY:-$HOME/ml-venv/bin/python}"
STAMP=$(date -u +%Y%m%dT%H%MZ)
[[ -z "${DRY_RUN:-}" ]] || STAMP="$STAMP-DRY"
OUT="results/campaign-v5-$STAMP"
[[ ! -e "$OUT" ]] || { echo "Preserve previous output: $OUT" >&2; exit 1; }
for s in campaign-bg campaign-exec campaign-status; do
  ! tmux has-session -t "$s" 2>/dev/null || { echo "tmux session $s already exists; a campaign may be running" >&2; exit 1; }
done
echo "== 1/6 tests"; "$PY" -m unittest discover -s tests -p "test_*.py" 2>&1 | tail -3
"$PY" -m unittest discover -s tests -p "test_*.py" >/dev/null 2>&1 || { echo "unit tests failed; not launching" >&2; exit 1; }
echo "== 2/6 consolidated freeze"
mkdir -p "$OUT"
"$PY" tests/freeze_b_authz.py freeze --out "docs/FREEZE-B-AUTHZ-$STAMP"
"$PY" tests/freeze_b_authz.py verify --manifest "docs/FREEZE-B-AUTHZ-$STAMP.sha256"
echo "== 3/6 environment"
source tests/lib/crapi_common.sh
crapi_preflight
export BFF_URL CRAPI_RESOLVE="$CRAPI_HOST:$_BFF_TUNNEL_PORT:127.0.0.1" CRAPI_CA_CERT CRAPI_CLIENT_CERT CRAPI_CLIENT_KEY LOKI_URL BROWSER_UA
export CRAPI_PILOT_PASSWORD="${CRAPI_PILOT_PASSWORD:-Test1234!}"
openssl x509 -in "$CRAPI_CLIENT_CERT" -noout -enddate
START=$(( $(date +%s) + DELAY ))
echo "== 4/6 plan (start epoch $START)"
"$PY" tests/campaign_plan_v5.py --start "$START" --out "$OUT/plan.json" | tail -5
SOURCES=()
while read -r _ f; do [[ "$f" == tests/* || "$f" == ml/* || "$f" == services/* || "$f" == opa/* ]] && SOURCES+=(--source "$f"); done < "docs/FREEZE-B-AUTHZ-$STAMP.sha256"
echo "== 5/6 executor freeze"
"$PY" ml/confirmation_plan.py --plan "$OUT/plan.json" --model docs/CAMPAIGN-EVALUATION-BUNDLE-V5.json "${SOURCES[@]}" --out "$OUT/freeze"
private=$(mktemp -d /tmp/campaign-private.XXXXXX); chmod 700 "$private"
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
[[ -z "${DRY_RUN:-}" ]] || { echo "DRY_RUN: freeze + plan + executor freeze succeeded; stopping before tmux. Artifacts: $OUT, docs/FREEZE-B-AUTHZ-$STAMP.*"; rm -rf "$private"; exit 0; }
echo "== 6/6 tmux sessions"
ENVF="$private/env.sh"
cat > "$ENVF" <<EOF
export BFF_URL='$BFF_URL' CRAPI_RESOLVE='$CRAPI_RESOLVE' CRAPI_CA_CERT='$CRAPI_CA_CERT' CRAPI_CLIENT_CERT='$CRAPI_CLIENT_CERT' CRAPI_CLIENT_KEY='$CRAPI_CLIENT_KEY' LOKI_URL='$LOKI_URL' BROWSER_UA='$BROWSER_UA'
export CRAPI_PILOT_PASSWORD='$CRAPI_PILOT_PASSWORD'
export CAMPAIGN_CONFIG='$private/config.json' CAMPAIGN_PROTOCOL='$private/protocol.json' CAMPAIGN_VICTIMS='$private/victims.json' CAMPAIGN_OUT='$PWD/$OUT/adapter'
EOF
chmod 600 "$ENVF"
tmux new-session -d -s campaign-bg "cd $PWD && source $ENVF && $PY tests/campaign_background_v5.py run --out $OUT/bg --hours 168 --chunk-hours 6 2>&1 | tee -a $OUT/bg.log"
tmux new-session -d -s campaign-exec "cd $PWD && source $ENVF && $PY ml/confirmation_executor.py run --freeze $OUT/freeze --out $OUT/exec --adapter campaign_adapter_v5:run_unit 2>&1 | tee -a $OUT/exec.log"
tmux new-session -d -s campaign-status "cd $PWD && while true; do date -u +%FT%TZ >> $OUT/status.log; ls $OUT/bg/chunks.jsonl >/dev/null 2>&1 && wc -l < $OUT/bg/chunks.jsonl >> $OUT/status.log; cat $OUT/bg/heartbeat.json 2>/dev/null >> $OUT/status.log; echo >> $OUT/status.log; sleep 300; done"
cat > "$OUT/LAUNCH.txt" <<EOF
launched $(date -u +%FT%TZ) stamp=$STAMP schedule_start_epoch=$START
freeze: docs/FREEZE-B-AUTHZ-$STAMP.sha256 (+ .runtime.json)
tmux: campaign-bg, campaign-exec, campaign-status ; private dir $private (contains cookie jars paths, never commit)
check: tail -n 20 $OUT/bg/heartbeat.json ; wc -l $OUT/bg/chunks.jsonl ; tail -n 5 $OUT/exec/*.jsonl
stop: tmux kill-session -t campaign-bg ; tmux kill-session -t campaign-exec ; tmux kill-session -t campaign-status
EOF
cat "$OUT/LAUNCH.txt"
