#!/usr/bin/env bash
# usage: run_b2.sh freeze | run
set -euo pipefail; cd "$(dirname "$0")/.."; C=$PWD/eval-results/runs-raw/b2; A=$C/attacks-supp; K=b2/KHOA-TRUOC-KHI-CHAY.sha256; PY=~/ml-venv/bin/python
case $1 in
freeze) [ ! -e $K ]; { date -u +%FT%TZ; sha256sum b2/*.py b2/*.sh b2/KE-HOACH-B2.md b1/score_b1.py eval-results/runs-raw/b2/attacks-supp/*.json train/final-xgb-20261223/model.joblib results/rf-sosanh-20261226/model/model.joblib; } > $K; cat $K;;
run) tail -n +2 $K | sha256sum -c --quiet; P=$(cat eval-results/runs-raw/bg-b2/private-dir); W=$(grep -oP "CRAPI_PILOT_PASSWORD=\K\S+" b2/bg_start_b2.sh | head -1 | tr -d "'\"")
  tmux new -d -s ev-b2 "cd $PWD && export CRAPI_PILOT_PASSWORD=$W CAMPAIGN_CONFIG=$P/config.json CAMPAIGN_PROTOCOL=$P/protocol.json CAMPAIGN_OUT=$A/adapter CAMPAIGN_VICTIMS=$A/plan.victims.json && $PY b2/attacks_b2.py run --plan $A/plan.json --out $A/exec > $C/attacks.log 2>&1";;
esac
