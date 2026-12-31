#!/usr/bin/env bash
# BOLA confirmation #2 (preregistered in docs/B-OBJECT-BINDING-PROTOCOL-2026-11-14.json).
# Waits for the benchmark + CROSSCLOUD, intentionally stops the 24h benign shadow (to be rerun later),
# then collects fixed 8 x 4h chunks of BOLA-only attack traffic and scores the ALREADY FROZEN methods.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
export RESULTS_ROUND=bola-confirmation2-20261114
OUT=results/$RESULTS_ROUND
VER=results/verification-20261114
DEVAB=results/ab-development-20261114/evaluation
DEVB=results/b-directions-20261114/evaluation
export RUNS_FILE="$PWD/$OUT/runs.jsonl"
export SPLIT_FILE="$PWD/docs/bola-hard-variants-split-2026-11-14.json"
export CHUNK_MIN=240 PYTHONUNBUFFERED=1
N_CHUNKS=8
mkdir -p "$OUT"
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stages.log"; }
trap 'rc=$?; stage "EXIT=$rc"' EXIT
sha256sum -c "$OUT/PREREG.sha256" > "$OUT/prereg-check.log" 2>&1 || { stage "BLOCKED: preregistered files changed"; exit 1; }
"$PY" ml/confirm_b_directions.py verify --experiment-dir "$DEVB"
stage "WAITING_FOR_PERF_AND_CROSSCLOUD; no traffic generated"
t0=$(date +%s)
while ! grep -qE 'CROSSCLOUD_FINISHED' $VER/stages.log; do
  if grep -qE 'EXIT=[1-9]' $VER/stages.log; then stage "BLOCKED: measurement failed"; exit 1; fi
  if (( $(date +%s) - t0 > 86400 )); then stage "BLOCKED: wait exceeded 24h"; exit 1; fi
  sleep 20
done
"$PY" - <<'PY'
import json
r = json.load(open('results/verification-20261114/perf-formal.json'))
assert all(r['a_mtls_opa_overhead']['reverted_ok'].values()), 'Benchmark did not restore policy'
PY
if pgrep -f run_thesis_verification.sh >/dev/null; then
  stage "STOPPING 24h shadow N1 on purpose to free cluster for BOLA confirmation; rerun shadow later"
  echo "$(date -u +%FT%TZ) SHADOW_SKIPPED_BY_DECISION: stopped for bola-confirmation2; perf+crosscloud complete and valid" >> $VER/stages.log
  pkill -TERM -f run_thesis_verification.sh || true
  for _ in $(seq 1 30); do pgrep -f 'run_thesis_verification.sh|crapi_load_n1.sh|ml/score.py loop' >/dev/null || break; sleep 2; done
  pkill -TERM -f 'crapi_load_n1.sh' || true; pkill -INT -f 'ml/score.py loop' || true; sleep 5
  ! pgrep -f 'crapi_load_n1.sh|ml/score.py loop' >/dev/null || { stage "BLOCKED: background still running"; exit 1; }
fi
stage "SEED_POSTS (victims post so vehicle IDs are discoverable; benign setup, no attack)"
bash tests/phaseb_seed_posts.sh > "$OUT/seed-posts.log" 2>&1
stage "PREFLIGHT"
bash tests/phaseb_chunk_preflight.sh > "$OUT/preflight.log" 2>&1
NEED=15 bash tests/phaseb_seed_verify.sh > "$OUT/seed-verify.log" 2>&1
for chunk in $(seq 1 $N_CHUNKS); do
  stage "COLLECT_4H_CHUNK=$chunk/$N_CHUNKS (no automatic retries)"
  "$PY" tests/collect_chunked.py --ledger "$RUNS_FILE" --chunks 1 --chunk-minutes $CHUNK_MIN \
    --precondition-timeout 180 -- bash tests/bola_confirmation2_workload.sh >> "$OUT/collect.log" 2>&1 || true
  "$PY" - "$RUNS_FILE" "$OUT" "$chunk" <<'PY'
import json,pathlib,subprocess,sys
by={}
for line in open(sys.argv[1]):
    r=json.loads(line)
    if 'chunk_id' in r: by.setdefault(r['chunk_id'],{}).update(r)
c=max(by.values(),key=lambda r:r.get('t_start',0))
root=pathlib.Path(sys.argv[2]); n=int(sys.argv[3])
assert c.get('status')=='valid', 'Chunk quality failed: '+str(c.get('reason'))
requests=max((root/'n1').glob('*.requests.tsv'),key=lambda p:p.stat().st_mtime)
codes=[row.split('\t')[4].strip() for row in requests.open() if len(row.split('\t'))>=5]
assert len(codes)>=100 and sum(x!='200' for x in codes)/len(codes)<=.01, 'N1 quality failed'
dest=root/'chunks'/c['chunk_id']
subprocess.run([sys.executable,'tests/phaseb_gate.py','export','--loki','http://localhost:13100',
  '--start',str(c['t_start']),'--end',str(c['t_end']),'--out',str(dest)],check=True)
counts=json.loads((dest/'export_counts.json').read_text())['counts']
assert all(counts.get(s,0)>0 for s in ('envoy','opa','bff')), 'Missing log stream'
PY
  stage "QUALITY_AND_EXPORT_OK chunk=$chunk"
done
stage "EXTRACT_AND_BUILD_FEATURES"
nice -n 5 "$PY" ml/ab_features.py extract --chunks "$OUT/chunks/c*" --max-chunk c9999 --out "$OUT/events" --workers 1 > "$OUT/extract.log" 2>&1
nice -n 5 "$PY" ml/ab_features.py build --cache "$OUT/events" --runs "$RUNS_FILE" --max-chunk c9999 --out "$OUT/features" > "$OUT/build.log" 2>&1
stage "EVALUATE_FROZEN_AB (no refit, no recalibration)"
"$PY" ml/confirm_ab.py evaluate --experiment-dir "$DEVAB" --features "$OUT/features/*.csv.gz" --out "$OUT/evaluation-ab" > "$OUT/evaluate-ab.log" 2>&1 || stage "AB_EVAL_FAILED (see evaluate-ab.log)"
stage "EVALUATE_FROZEN_B_DIRECTIONS (B_workload_object is the preregistered primary)"
nice -n 5 "$PY" ml/b_direction_features.py --cache "$OUT/events" --features "$OUT/features" --max-chunk c9999 --out "$OUT/bfeatures" > "$OUT/bfeatures.log" 2>&1
nice -n 5 "$PY" - "$OUT" <<'PY'
import pathlib,sys
sys.path.insert(0,'ml')
from b_http_controls import build
out=pathlib.Path(sys.argv[1])
build(out/'bfeatures/features.csv.gz',out/'events').to_csv(out/'bfeatures/with-http-controls.csv.gz',index=False)
PY
"$PY" ml/confirm_b_directions.py evaluate --experiment-dir "$DEVB" --features "$OUT/bfeatures/with-http-controls.csv.gz" \
  --out "$OUT/evaluation-b" > "$OUT/evaluate-b.log" 2>&1
stage "BOLA_CONFIRMATION2_FINISHED; all frozen recipes reported; no automatic promotion"
