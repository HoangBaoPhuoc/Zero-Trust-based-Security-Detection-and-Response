#!/usr/bin/env bash
# usage: bg_start_b2.sh <tag> <hours> <state.json>   same as bg_start.sh, but the generator continues with the given list of reports
# Noise uses accounts that are never BOLA attackers/victims (victim13-15, testuser02).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."; TAG="$1"; HOURS="$2"; PY="$HOME/ml-venv/bin/python"
OUT="$PWD/eval-results/runs-raw/bg-$TAG"; mkdir -p "$OUT/n2" "$OUT/hardbenign"; cp "$3" "$OUT/hardbenign/state.json"; P=$(mktemp -d /tmp/ev-private.XXXXXX); chmod 700 "$P"
export CRAPI_PILOT_PASSWORD="${CRAPI_PILOT_PASSWORD:-$(sed -n 's/^CRAPI_PILOT_PASSWORD=//p' .env)}"
"$PY" - "$P" <<'PY'
import json, pathlib, sys
sys.path.insert(0, 'tests'); import campaign_background_v7 as bg7
p = pathlib.Path(sys.argv[1]); actors = ['victim%02d' % i for i in range(1, 13)]; c = bg7.default_config()
c.update(jars={a: str(p / (a + '.cookies')) for a in actors}, mechanic_api='http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report')
(p/'config.json').write_text(json.dumps(c)); (p/'bg.json').write_text(json.dumps(dict(measurement_windows=[])))
(p/'protocol.json').write_text(json.dumps(dict(actors=actors, actor_emails={a: a+'@ztlab.local' for a in actors}, requests_per_episode=4, gap_seconds=360, window_seconds=300, step_seconds=60, observation_delay_seconds=5)))
PY
E="cd $PWD && export CRAPI_PILOT_PASSWORD='$CRAPI_PILOT_PASSWORD' CAMPAIGN_CONFIG=$P/config.json CAMPAIGN_PROTOCOL=$P/protocol.json"
tmux new -d -s ev-bg "$E && $PY tests/campaign_h5_run.py background --out $OUT/bg --config $P/bg.json --hours $HOURS > $OUT/bg.log 2>&1"
tmux new -d -s ev-hb "$E && $PY tests/campaign_hardbenign_h7.py run --resume --seed 20261226 --out $OUT/hardbenign --hours $HOURS > $OUT/hardbenign.log 2>&1"
tmux new -d -s ev-n2 "cd $PWD && N2_USER_POOL='victim13 victim14 victim15 testuser02' RUNS_FILE=$OUT/n2/runs.jsonl RESULTS_ROUND=../eval-results/runs-raw/bg-$TAG DURATION=$(python3 -c "print(int($HOURS*3600))") bash tests/crapi_noise_n2.sh > $OUT/n2.log 2>&1"
date -u +%FT%TZ > "$OUT/started"; echo "$P" > "$OUT/private-dir"; echo "$OUT"
