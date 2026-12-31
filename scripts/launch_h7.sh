#!/usr/bin/env bash
# Usage: scripts/launch_h7.sh smoke|real
# H7 (~28 h): H1-H5 + H6_shared_mechanic (merchant01) + 54 attack units across 6 variants
# (burst, slow, interleave, scan, single-shot, repeated). Attacker keeps normal traffic.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
MODE="$1"; PY="$HOME/ml-venv/bin/python"; NOW=$(date +%s); STAMP=$(date -u +%Y%m%dT%H%MZ)
if [[ $MODE == real ]]; then bash scripts/check_v6.sh verdict; else bash scripts/check_v6.sh; fi
OUT="$PWD/results/campaign-h7-$STAMP"; [[ $MODE == real ]] || OUT="$OUT-smoke"
mkdir -p "$OUT"; P=$(mktemp -d /tmp/h7-private.XXXXXX); chmod 700 "$P"
export CRAPI_PILOT_PASSWORD="${CRAPI_PILOT_PASSWORD:-$(sed -n 's/^CRAPI_PILOT_PASSWORD=//p' .env)}"
if [[ $MODE == real ]]; then START=$((NOW + 2*3600)); HOURS=28; else START=$((NOW - 6*3600 - 600 + 60)); HOURS=0.25; fi
"$PY" tests/campaign_attacks_h7.py plan --start "$START" --out "$OUT/attacks-supp" | tail -3
if [[ $MODE != real ]]; then
  # smoke: run 1 `single` unit + 1 `scan` unit starting in 30s
  "$PY" - "$OUT/attacks-supp" <<'PY'
import json, sys, time
d = sys.argv[1]; p = json.load(open(d + '/plan.json'))
u1 = next(u for u in p['units'] if u['variant_group'] == 'holdout:single')
u1['start'] = int(time.time()) + 30; u1['end'] = u1['start'] + 900
p['units'] = [u1]
json.dump(p, open(d + '/plan.json', 'w'))
json.dump([dict(actor=u1['actor'], start=u1['start'] - 420, end=u1['end'])], open(d + '/plan.windows.json', 'w'))
PY
fi
"$PY" - "$P" "$OUT/attacks-supp" <<'PY'
import json, pathlib, sys
sys.path.insert(0, 'tests'); import campaign_background_v7 as bg7
p, d = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
c = bg7.default_config(); actors = ['victim%02d' % i for i in range(1, 13)]
c.update(user_agent=c['user_agent'], jars={a: str(p / (a + '.cookies')) for a in actors},
         mechanic_api='http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report')
(p / 'config.json').write_text(json.dumps(c))
(p / 'protocol.json').write_text(json.dumps(dict(actors=actors, actor_emails={a: a + '@ztlab.local' for a in actors},
    requests_per_episode=4, gap_seconds=360, window_seconds=300, step_seconds=60, observation_delay_seconds=5)))
(p / 'bg.json').write_text(json.dumps(dict(measurement_windows=[])))
PY
T="h7$([[ $MODE == real ]] || echo smoke)"
E="cd $PWD && export CRAPI_PILOT_PASSWORD='$CRAPI_PILOT_PASSWORD' CAMPAIGN_CONFIG=$P/config.json CAMPAIGN_PROTOCOL=$P/protocol.json CAMPAIGN_OUT=$OUT/attacks-supp/adapter CAMPAIGN_VICTIMS=$OUT/attacks-supp/plan.victims.json"
tmux new -d -s $T-bg  "$E && $PY tests/campaign_h5_run.py background --out $OUT/bg --config $P/bg.json --hours $HOURS > $OUT/bg.log 2>&1"
tmux new -d -s $T-hb  "$E && $PY tests/campaign_hardbenign_h7.py run --out $OUT/hardbenign --hours $HOURS > $OUT/hardbenign.log 2>&1"
tmux new -d -s $T-att "$E && $PY tests/campaign_attacks_h7.py run --plan $OUT/attacks-supp/plan.json --out $OUT/attacks-supp/exec > $OUT/attacks.log 2>&1"
[[ $MODE != real ]] || tmux new -d -s $T-export "$E && $PY tests/campaign_h5_run.py export --campaign $OUT --start $NOW > $OUT/export.log 2>&1"
echo "$OUT"
