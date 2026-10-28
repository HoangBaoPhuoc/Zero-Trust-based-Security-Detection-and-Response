#!/usr/bin/env bash
# CỔNG 2 GIỜ (HUONG-DAN-TIEP-THEO-VM.md §2) chạy nền, pipeline phân tích theo ĐÚNG
# đề cương (xem tests/gate2h_analyze.sh). Kết quả: results/gate2/ ; log: ~/gate2h.log
#   nohup bash tests/run_gate2h.sh > ~/gate2h.log 2>&1 &
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export RESULTS_ROUND="${RESULTS_ROUND:-gate2}"
PY="${PY:-$HOME/ml-venv/bin/python}"; export PY
NCHUNK="${NCHUNK:-6}"
mkdir -p "results/$RESULTS_ROUND/pace"
say(){ echo "[$(date -u +%FT%TZ)] $*"; }

"$PY" -c "import xgboost, sklearn, shap" 2>/dev/null \
  || { say "THIẾU xgboost/sklearn/shap trong $PY"; echo "GATE_EXIT=NO_ML_LIBS"; exit 2; }

say "PHA 0 — N1 nền 3h + seed"
DURATION=10800 WORKERS=8 bash tests/crapi_load_n1.sh &
N1_PID=$!
bash tests/phaseb_seed_posts.sh
NEED=15 bash tests/phaseb_seed_verify.sh || { say "BLOCKER 1b"; kill $N1_PID; echo "GATE_EXIT=BLOCKER_1b"; exit 1; }
say "N1 chạy một mình 30'"; sleep 1800
curl -s -G "http://localhost:13100/loki/api/v1/query" \
  --data-urlencode 'query=sum(count_over_time({job="envoy-access"} |~ `vehicle/[^/]+/location` [30m]))' \
  --data-urlencode "time=$(date +%s)000000000" | python3 -c 'import json,sys
r=json.load(sys.stdin)["data"]["result"]; n=int(float(r[0]["value"][1])) if r else 0
print(f"N1 gọi /vehicle/location 30 phút: {n} (cần >=20)"); sys.exit(0 if n>=20 else 1)' \
  || { say "BLOCKER 1c"; kill $N1_PID; echo "GATE_EXIT=BLOCKER_1c"; exit 1; }

say "PHA 1 — cửa sổ cổng 7200s"
T0=$(date +%s); echo "T0=$T0"
DURATION=10800 bash tests/crapi_noise_n2.sh &
sleep 60
bash tests/crapi_campaign_phaseb.sh --repeat 1 --groups train,holdout --gap 120 --duration-min 3
for fam in bola brute_force access_denied_spike large_response bfla; do
  python3 tests/phaseb_pace_accept.py --family "$fam" --runs tests/runs.jsonl \
    --loki http://localhost:13100 --out "results/$RESULTS_ROUND/pace" || say "!! $fam chưa đạt nhịp"
done
while [ $(( $(date +%s) - T0 )) -lt 7200 ]; do sleep 30; done
T1=$(( $(date +%s) + 1 )); sleep 30
kill $N1_PID 2>/dev/null; pkill -f crapi_noise_n2 2>/dev/null || true

say "PIPELINE CỔNG (đề cương: v2 → XGBoost)"
python3 tests/opa_pdp_latency.py --start "$T0" --end "$T1" --output "results/$RESULTS_ROUND/opa_pdp_latency.json"
bash tests/gate2h_analyze.sh "$T0" "$T1" "$NCHUNK"
for f in results/$RESULTS_ROUND/pace/*.json; do
  python3 -c "import json;d=json.load(open('$f'));print(d['family'],'pass=',d.get('pass'),'exempt=',d.get('exempt'),d.get('reasons'))"
done
echo "GATE_EXIT=0"
