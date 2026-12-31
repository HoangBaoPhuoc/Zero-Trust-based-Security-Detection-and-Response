#!/usr/bin/env bash
cd ~/Zero-Trust-based-Security-Detection-and-Response; O=results/rf-sosanh-20261226; P=~/ml-venv/bin/python
for f in 0 1 2 3 4; do nice -n 10 $P ml/posthoc_pooled_blockcv_rf_20261226.py $f 2 $O > $O/rf-fold$f-b2.log 2>&1 || { echo "fold $f loi"; exit 1; }; echo "$(date -u +%T) fold $f xong"; done
nice -n 10 $P ml/final_model_rf_20261226.py > $O/final.log 2>&1 || { echo "final loi"; exit 1; }; echo "$(date -u +%T) final xong"
