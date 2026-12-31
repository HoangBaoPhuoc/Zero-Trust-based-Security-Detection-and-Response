#!/usr/bin/env bash
# Long-running measurements. Run in tmux; artifacts stay outside the training set.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
OUT="${OUT:-results/verification-20261114}"
MODEL="${MODEL:-$OUT/model/bola_detector.joblib}"
mkdir -p "$OUT"
export PYTHONUNBUFFERED=1
N1_PID=""; SHADOW_PID=""
stage() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stages.log"; }
cleanup() {
  local rc=$?
  trap - EXIT
  [[ -z "$SHADOW_PID" ]] || kill "$SHADOW_PID" 2>/dev/null || true
  [[ -z "$N1_PID" ]] || kill "$N1_PID" 2>/dev/null || true
  stage "EXIT=$rc (xem log; không đồng nghĩa mọi tiêu chí đạt)"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

[[ -f "$MODEL" ]] || { stage "BLOCKED: model missing"; exit 1; }
stage "PERF_START n=2000 warmup=50; OPA policy temporarily toggled by benchmark"
"$PY" tests/perf_overhead.py --n 2000 --warmup 50 --skip-crosscloud \
  --output "$OUT/perf-formal.json" > "$OUT/perf-formal.log" 2>&1
"$PY" - "$OUT/perf-formal.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert all(r['a_mtls_opa_overhead']['reverted_ok'].values()), 'Policy restoration failed'
PY
stage "PERF_FINISHED (budget verdict in JSON; not assumed to pass)"

stage "CROSSCLOUD_START"
"$PY" - "$OUT/crosscloud.json" > "$OUT/crosscloud.log" 2>&1 <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location('perf', 'tests/perf_overhead.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
result = module.measure_cross_cloud_latency(30)
with open(sys.argv[1], 'w') as file:
    json.dump(result, file, indent=2, ensure_ascii=False)
PY
stage "CROSSCLOUD_FINISHED"

# Isolated N1-only observation: no attacks, no writes to the training run ledger,
# no --post (notification delivery was tested separately against the lab sink).
stage "SHADOW_N1_START duration=24h; first 30min/entity is warmup"
RESULTS_ROUND="verification-20261114/shadow-observation" DURATION=86400 WORKERS=8 \
  timeout --signal=TERM --kill-after=30s 24h bash tests/crapi_load_n1.sh \
  > "$OUT/n1-observation.log" 2>&1 &
N1_PID=$!
timeout --signal=INT --kill-after=30s 24h "$PY" ml/score.py loop \
  --model "$MODEL" --out "$OUT/shadow-observation/scores" --interval 60 \
  > "$OUT/shadow-observation.log" 2>&1 &
SHADOW_PID=$!
while kill -0 "$N1_PID" 2>/dev/null && kill -0 "$SHADOW_PID" 2>/dev/null; do sleep 30; done
set +e
kill "$N1_PID" 2>/dev/null
wait "$N1_PID"; n1_rc=$?
kill "$SHADOW_PID" 2>/dev/null
wait "$SHADOW_PID"; shadow_rc=$?
set -e
N1_PID=""; SHADOW_PID=""
stage "SHADOW_FINISHED n1_exit=$n1_rc shadow_exit=$shadow_rc (124=timeout; inspect quality and elapsed duration)"
"$PY" - "$OUT" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
path = root / 'shadow-observation/scores/shadow_scores.jsonl'
rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
eligible = [r for r in rows if not r.get('warmup', True)]
summary = {'scored_windows': len(rows), 'eligible_windows': len(eligible),
           'alerts': sum(r['alert'] for r in eligible),
           'note': 'Observation only. Confirm N1 quality, coverage, duplicate windows and absence of attacks before estimating FPR.'}
(root / 'shadow-summary.json').write_text(json.dumps(summary, indent=2))
PY
stage "MEASUREMENTS_FINISHED; xem báo cáo nghiệm thu cho các tiêu chí còn thiếu"
