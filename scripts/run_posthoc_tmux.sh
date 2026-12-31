#!/usr/bin/env bash
# post-hoc analyses, sequential; status in results/posthoc-STATUS.txt
cd "$(dirname "$0")/.."
S=results/posthoc-STATUS.txt; : > "$S"
run() { echo "$(date -u +%FT%TZ) start $1" >> "$S"; ~/ml-venv/bin/python3 "ml/$1.py" > "$2" 2>&1; echo "$(date -u +%FT%TZ) exit $? $1" >> "$S"; }
run h5b_posthoc_explain results/h5b-posthoc/explain.log
run pooled_models results/pooled-models.log
echo "$(date -u +%FT%TZ) ALL DONE" >> "$S"
