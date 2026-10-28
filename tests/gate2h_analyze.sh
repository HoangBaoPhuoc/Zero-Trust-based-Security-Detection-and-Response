#!/usr/bin/env bash
# PIPELINE CỔNG 2 GIỜ theo ĐÚNG đề cương KLTN (mục 6 Bước 2–4, mục 7):
#   export log theo KHÚC → ml/features_v2.py (cửa sổ 300 s trượt 60 s, nhóm A/B,
#   gán user bằng cookie/JWT) → ml/evaluate.py (XGBoost; baseline / A / A+B; chia
#   thời gian có khúc đệm; PR-AUC, recall@FPR 1%, CI bootstrap, đối chứng âm,
#   biến thể chưa thấy, 3 phạm vi âm gồm same-user) + soát rò rỉ của phaseb_gate.
#
# Dùng:  bash tests/gate2h_analyze.sh <T0> <T1> [NCHUNK=6]
#   Chạy lại được trên dữ liệu cũ nếu Loki còn giữ log của [T0,T1].
#   Biến: OUT (mặc định results/${RESULTS_ROUND:-gate2}), PY, LOKI, RUNS,
#         GATE_WARMUP (giây, mặc định 600). Đợt dài dùng mặc định 1800 của evaluate.py;
#         cổng chỉ 2 giờ chia 6 khúc, warmup 1800 nuốt gần hết 2 khúc đầu → train
#         không còn mẫu dương. Đây là điều chỉnh DUY NHẤT so với cấu hình đề cương.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
T0="${1:?T0}"; T1="${2:?T1}"; NCHUNK="${3:-6}"
PY="${PY:-$HOME/ml-venv/bin/python}"
LOKI="${LOKI:-http://localhost:13100}"
OUT="${OUT:-results/${RESULTS_ROUND:-gate2}}"
RUNS_SRC="${RUNS:-tests/runs.jsonl}"
say(){ echo "[$(date -u +%FT%TZ)] $*"; }
"$PY" -c "import xgboost, sklearn, shap" 2>/dev/null \
  || { say "THIẾU xgboost/sklearn/shap trong $PY — đề cương yêu cầu XGBoost + SHAP"; echo "ANALYZE_EXIT=NO_ML_LIBS"; exit 2; }

# runs của cổng: chỉ lượt chạm cửa sổ [T0-120, T1] (runs.jsonl cộng dồn nhiều vòng)
RUNS_GATE="$OUT/runs.gate.jsonl"; mkdir -p "$OUT/chunks" "$OUT/gate" "$OUT/c4"
"$PY" - "$RUNS_SRC" "$RUNS_GATE" "$T0" "$T1" <<'P'
import json, sys, datetime
src, dst, t0, t1 = sys.argv[1], sys.argv[2], float(sys.argv[3]) - 120, float(sys.argv[4])
def ts(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
n = 0
with open(dst, "w") as f:
    for l in open(src):
        r = json.loads(l)
        try: a, b = ts(r["t_start"]), ts(r["t_end"])
        except Exception: continue
        if b >= t0 and a <= t1:
            f.write(l); n += 1
print(f"[runs] {n} lượt trong cửa sổ cổng → {dst}")
P

# ── 1. export theo khúc: c0001..c000N, mỗi khúc có đủ envoy/opa/bff ─────────────
span=$(( (T1 - T0) / NCHUNK )); dirs=()
for ((i=0; i<NCHUNK; i++)); do
  s=$(( T0 + i*span )); e=$(( s + span )); [[ $i -eq $((NCHUNK-1)) ]] && e="$T1"
  d="$OUT/chunks/$(printf 'c%04d' $((i+1)))-gate"; mkdir -p "$d"
  say "export khúc $((i+1))/$NCHUNK [$s,$e]"
  python3 tests/phaseb_gate.py export --loki "$LOKI" --start "$s" --end "$e" --out "$d" 2>&1 | grep -v get_own_vehicle | tail -2
  dirs+=("$d")
done

# ── 2. đặc trưng v2 (cửa sổ 300 s, bước 60 s) ───────────────────────────────────
say "features_v2 build"
"$PY" ml/features_v2.py selftest 2>&1 | tail -1
"$PY" ml/features_v2.py inspect --chunk "${dirs[0]}" 2>&1 | tail -1
"$PY" ml/features_v2.py build --chunks "$(IFS=,; echo "${dirs[*]}")" --runs "$RUNS_GATE" \
      --out "$OUT/c4/features_v2" 2>&1 | grep -v get_own_vehicle | tail -8

# ── 3. đánh giá XGBoost theo đề cương (test 2 khúc + 1 khúc đệm khi chỉ có 6 khúc)
say "evaluate (XGBoost)"
"$PY" ml/evaluate.py --features "$OUT/c4/features_v2/*.csv.gz" --out "$OUT/c4/eval" \
      --test-chunks 2 --buffer-chunks 1 --warmup-sec "${GATE_WARMUP:-600}" 2>&1 | tail -30
EV=${PIPESTATUS[0]}

# ── 4. soát rò rỉ danh tính / path + độ trễ PDP trên toàn cửa sổ ────────────────
say "soát rò rỉ (phaseb_gate, cửa sổ 300 s)"
mkdir -p "$OUT/gate"
for f in envoy opa bff; do
  "$PY" - "$OUT/chunks" "$OUT/gate/$f.jsonl.gz" "$f" <<'P'
import sys, glob, gzip
root, dst, f = sys.argv[1:4]
with gzip.open(dst, "wt") as o:
    for p in sorted(glob.glob(f"{root}/c*-gate/{f}.jsonl.gz")):
        for l in gzip.open(p, "rt"): o.write(l)
P
done
"$PY" tests/phaseb_gate.py run --logs "$OUT/gate" --runs "$RUNS_GATE" --window 300 --step 60 --out "$OUT/gate" 2>&1 \
  | grep -E "rò rỉ|VERDICT|attack_idle holdout|không tính được" | cut -c1-300

# ── 5. tóm tắt theo tiêu chí mục 2.1 + mục 4.5 của HUONG-DAN-TIEP-THEO-VM.md ──
"$PY" - "$OUT" <<'P'
import glob, json, sys, os
import pandas as pd
out = sys.argv[1]
f = sorted(glob.glob(f"{out}/c4/features_v2/*.csv.gz"))
if f:
    d = pd.concat([pd.read_csv(x) for x in f], ignore_index=True); a = d[(d.label == "attack") & (d.scenario == "bola")]
    print("\n== BOLA (mục tiêu ML của đề cương) ==")
    print("cửa sổ attack bola:", len(a), "| lượt bola:", a.run_id.nunique(), "| kẻ tấn công:", a.entity.value_counts().to_dict())
    print("tiêu chí 2.1/2: ≥2 kẻ tấn công BOLA khác nhau →", "ĐẠT" if a.entity.nunique() >= 2 else "KHÔNG ĐẠT")
    ben = d[(d.label == "benign") & d.entity.isin(set(a.entity))]
    print("cửa sổ benign của chính các kẻ tấn công (mẫu âm same-user):", ben.entity.value_counts().to_dict())
r = f"{out}/c4/eval/eval_report.md"
if os.path.exists(r):
    print("\n== eval_report.md ==\n" + open(r).read()[:3500])
else:
    print("\n!! không có eval_report.md — evaluate.py không chạy được trên dữ liệu này")
P
echo "ANALYZE_EXIT=$EV"
