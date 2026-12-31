#!/usr/bin/env bash
# usage: run_b1.sh plan <start epoch> | freeze | run      (background of block 4 must be running; smoke test in runs-raw/b1/smoke)
set -euo pipefail; cd "$(dirname "$0")/.."; PY=~/ml-venv/bin/python; C=$PWD/eval-results/runs-raw/b1; A=$C/attacks-supp
export CRAPI_PILOT_PASSWORD="${CRAPI_PILOT_PASSWORD:-$(sed -n 's/^CRAPI_PILOT_PASSWORD=//p' .env)}"
case $1 in
plan) $PY b1/attacks_b1.py plan --start $2 --out $A --smoke $C/smoke --ledger eval-results/runs-raw/bg-block1/hardbenign --ledger eval-results/runs-raw/bg-khoi4/hardbenign;;
freeze) [ ! -e b1/KHOA-TRUOC-KHI-CHAY.sha256 ]; { date -u +%FT%TZ; sha256sum b1/*.py b1/run_b1.sh b1/KE-HOACH-B1.md eval-results/runs-raw/b1/attacks-supp/plan*.json train/final-xgb-20261223/model.joblib; } > b1/KHOA-TRUOC-KHI-CHAY.sha256; cat b1/KHOA-TRUOC-KHI-CHAY.sha256;;
run) tail -n +2 b1/KHOA-TRUOC-KHI-CHAY.sha256 | sha256sum -c --quiet; P=$(cat eval-results/runs-raw/bg-khoi4/private-dir)
  tmux new -d -s ev-b1 "cd $PWD && export CRAPI_PILOT_PASSWORD='$CRAPI_PILOT_PASSWORD' CAMPAIGN_CONFIG=$P/config.json CAMPAIGN_PROTOCOL=$P/protocol.json CAMPAIGN_OUT=$A/adapter CAMPAIGN_VICTIMS=$A/plan.victims.json && $PY b1/attacks_b1.py run --plan $A/plan.json --out $A/exec > $C/attacks.log 2>&1";;
esac
