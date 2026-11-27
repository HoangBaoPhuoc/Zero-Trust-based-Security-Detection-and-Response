#!/usr/bin/env bash
# Queue independent confirmation behind the existing benchmark/N1-only observation.
# No training, threshold tuning, production model replacement, or policy updates.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
DEV=results/model-development-20261114/candidates
OUT=results/model-confirmation-20261114
export RESULTS_ROUND=model-confirmation-20261114
export RUNS_FILE="$PWD/$OUT/runs.jsonl"
export SPLIT_FILE="$PWD/docs/candidate-confirmation-split-2026-11-14.json"
export PYTHONUNBUFFERED=1
mkdir -p "$OUT"
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stages.log"; }
trap 'rc=$?; stage "EXIT=$rc"' EXIT
stage "WAITING_FOR_BENCHMARK_AND_24H_SHADOW; no traffic generated while waiting"
wait_start=$(date +%s)
while ! rg -q 'MEASUREMENTS_FINISHED' results/verification-20261114/stages.log; do
  if rg -q 'EXIT=[1-9]' results/verification-20261114/stages.log; then
    stage "BLOCKED: previous measurement failed"; exit 1
  fi
  if (( $(date +%s) - wait_start > 172800 )); then stage "BLOCKED: wait exceeded 48h"; exit 1; fi
  sleep 30
done
"$PY" - "$DEV" <<'PY'
import hashlib,json,pathlib,sys
p=pathlib.Path(sys.argv[1]);m=json.loads((p/'confirmation-freeze.json').read_text())
assert hashlib.sha256((p/'candidate.joblib').read_bytes()).hexdigest()==m['candidate_sha256']
for f,h in m['code_sha256'].items():
    assert hashlib.sha256(pathlib.Path(f).read_bytes()).hexdigest()==h, 'Changed after freeze: '+f
r=json.load(open('results/verification-20261114/perf-formal.json'))
assert all(r['a_mtls_opa_overhead']['reverted_ok'].values()), 'Benchmark did not restore policy'
PY
stage "PREFLIGHT"
bash tests/phaseb_chunk_preflight.sh > "$OUT/preflight.log" 2>&1
bash tests/phaseb_seed_posts.sh > "$OUT/seed-posts.log" 2>&1
NEED=15 bash tests/phaseb_seed_verify.sh > "$OUT/seed-verify.log" 2>&1
for chunk in 1 2 3 4; do
  stage "COLLECT_2H_CHUNK=$chunk (first chunk is quality gate; no automatic retries)"
  "$PY" tests/collect_chunked.py --ledger "$RUNS_FILE" --chunks 1 --chunk-minutes 120 \
    --precondition-timeout 180 -- bash tests/candidate_confirmation_workload.sh \
    >> "$OUT/collect.log" 2>&1
  "$PY" - "$RUNS_FILE" "$OUT" <<'PY'
import json,pathlib,subprocess,sys
by={}
for line in open(sys.argv[1]):
    r=json.loads(line)
    if 'chunk_id' in r:by.setdefault(r['chunk_id'],{}).update(r)
c=max(by.values(),key=lambda r:r.get('t_start',0))
assert c.get('status')=='valid', 'Chunk quality failed: '+str(c.get('reason'))
root=pathlib.Path(sys.argv[2])
assert not list((root/'n1').glob('*.STOP')), 'N1 non-200 quality threshold exceeded'
requests=max((root/'n1').glob('*.requests.tsv'),key=lambda p:p.stat().st_mtime)
rows=[line.rstrip('\n').split('\t') for line in requests.open() if line.strip()]
codes=[row[4].strip() for row in rows if len(row)>=5]
assert len(codes)>=100, 'Too little N1 traffic'
assert sum(code!='200' for code in codes)/len(codes)<=.01, 'N1 non-200 exceeded 1% in full chunk'
dest=root/'chunks'/c['chunk_id']
subprocess.run([sys.executable,'tests/phaseb_gate.py','export','--loki','http://localhost:13100',
               '--start',str(c['t_start']),'--end',str(c['t_end']),'--out',str(dest)],check=True)
counts=json.loads((dest/'export_counts.json').read_text())['counts']
assert all(counts.get(s,0)>0 for s in ('envoy','opa','bff')), 'Missing log stream'
PY
  stage "QUALITY_AND_EXPORT_OK chunk=$chunk"
done
stage "FEATURES_START"
chunks=$("$PY" -c 'import glob;print(*sorted(glob.glob("results/model-confirmation-20261114/chunks/c*")),sep=",")')
"$PY" ml/features_v2.py build --chunks "$chunks" --runs "$RUNS_FILE" --out "$OUT/features_v2" \
  > "$OUT/features.log" 2>&1
"$PY" ml/xuser_extract.py extract --chunks "$OUT/chunks/c*" --out "$OUT/object-events" --workers 1 \
  > "$OUT/object-events.log" 2>&1
stage "EVALUATE_FROZEN_CANDIDATE (no refit or threshold selection)"
"$PY" ml/confirm_candidate.py evaluate --candidate-dir "$DEV" --features "$OUT/features_v2/*.csv.gz" \
  --events "$OUT/object-events" --runs "$RUNS_FILE" --out "$OUT/evaluation" > "$OUT/evaluate.log" 2>&1
stage "CONFIRMATION_FINISHED (pass/fail in evaluation/confirmation.json; no automatic promotion)"
