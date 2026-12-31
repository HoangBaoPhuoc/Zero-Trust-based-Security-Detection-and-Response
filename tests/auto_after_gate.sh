#!/usr/bin/env bash
# Tự động sau cổng 2h: đọc eval_result.json, áp tiêu chí đã chốt trước khi thấy số.
# ĐẠT  -> đóng băng B (sha256), lưu sổ cũ, chạy thu thật 150h (phaseb_collect_loop.sh).
# KHÔNG -> ghi lý do vào ~/auto_gate_decision.txt và DỪNG (cần người/Claude sửa B hoặc dữ liệu).
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROUND="${ROUND:-gate6}"; DEC=~/auto_gate_decision.txt
GATE_LOG="${GATE_LOG:-$HOME/${ROUND}h.log}"   # log của chính cổng này, không dùng log cổng cũ

until grep -q "GATE_EXIT=" "$GATE_LOG" 2>/dev/null || ! tmux has-session -t "$ROUND" 2>/dev/null; do sleep 30; done
sleep 5
J="results/$ROUND/c4/eval/eval_result.json"
# Cổng phải thoát sạch (GATE_EXIT=0); BLOCKER/ANALYZE_FAIL thì không thu, dù còn eval_result.json cũ.
if ! grep -q "^GATE_EXIT=0" "$GATE_LOG" 2>/dev/null; then
  echo "FAIL: cổng $ROUND không thoát sạch ($(grep -o 'GATE_EXIT=.*' "$GATE_LOG" 2>/dev/null | tail -1))" > "$DEC"
  cat "$DEC"; echo "KHÔNG thu thật. Cần sửa tiếp."; exit 2
fi

~/ml-venv/bin/python - "$J" > "$DEC" <<'P'
import json, sys, os
f = sys.argv[1]; why = []
if not os.path.exists(f):
    print("FAIL: không có eval_result.json (gate/evaluate lỗi)"); sys.exit(0)
S = json.load(open(f))["scopes"]
for sc in ("all", "same-user"):
    s = S.get(sc)
    if not s: why.append(f"thiếu scope {sc}"); continue
    if "metrics" not in s: print(f"NOTE: scope {sc} bị bỏ qua ({s.get('skipped')}) — gate nhỏ, không tính là thất bại"); continue
    if s["n"]["train"]["pos_runs"] < 2: why.append(f"{sc}: train chỉ {s['n']['train']['pos_runs']} run dương")
    a, ab = s["metrics"]["A"]["pr_auc"], s["metrics"]["A+B"]["pr_auc"]
    if ab < a: why.append(f"{sc}: PR-AUC A+B {ab} < A {a}")
    if sc == "same-user" and s["negative_control_pr_auc"] > 2 * s["base_rate_test"]:
        why.append(f"same-user: negative control {s['negative_control_pr_auc']} > 2x base rate {s['base_rate_test']}")
print("FAIL: " + " | ".join(why) if why else "PASS")
P
cat "$DEC"
grep -q '^PASS' "$DEC" || { echo "KHÔNG thu thật. Cần sửa tiếp." ; exit 2; }

# Dữ liệu khúc của cụm/tài khoản cũ trong results/final không được lẫn vào đợt thu mới: cất đi (không xoá).
[[ -n "$(ls -A results/final 2>/dev/null)" ]] && mv results/final "results/final.archive-$(date -u +%Y%m%d%H%M)"
mkdir -p results/final
sha256sum ml/features_v2.py ml/evaluate.py ml/score.py policy/variant-split.yaml > results/final/FROZEN.sha256
[[ -s tests/runs.jsonl ]] && mv tests/runs.jsonl "tests/runs.archive-$(date -u +%Y%m%d%H%M).jsonl"
RESULTS_ROUND=final bash tests/phaseb_collect_loop.sh > ~/final_collect.log 2>&1
echo "COLLECT_EXIT=$?" >> ~/final_collect.log
