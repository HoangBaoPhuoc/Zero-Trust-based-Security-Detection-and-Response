#!/usr/bin/env bash
# Đánh giá đầy đủ trên bảng đặc trưng v2 với đặc trưng lịch sử + ngưỡng FPR chọn trên 3 khúc val.
# Dùng:  tmux new -s eval 'bash scripts/run_eval_hist.sh'
set -u
cd "$(dirname "$0")/.."
R=results/final; PY=${PY:-$HOME/ml-venv/bin/python}; F="$R/features_v2/*.csv.gz"
$PY ml/evaluate.py --features "$F" --out $R/eval_hist_v3 > $R/eval_hist_v3.log 2>&1 &
$PY ml/variant_analysis.py --features "$F" --out $R/variant_analysis_hist_v3 > $R/variant_analysis_hist_v3.log 2>&1 &
$PY ml/cv_ablation.py --features "$F" --out $R/cv_ablation_hist_v3 > $R/cv_ablation_hist_v3.log 2>&1 &
wait
echo "XONG $(date -u +%FT%TZ)" | tee $R/eval_hist_v3.done
