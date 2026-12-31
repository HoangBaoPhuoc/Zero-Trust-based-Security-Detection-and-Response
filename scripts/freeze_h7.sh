#!/usr/bin/env bash
# Wait until the export covers S+8h (piece ending 12:03 UTC), then freeze the H7 model once, before the test starts (13:33 UTC). Never scores.
cd /home/usr_23521231_gm_uit_edu_vn/Zero-Trust-based-Security-Detection-and-Response || exit 1
C=results/campaign-h7-20261222T0133Z
until grep -q -- '-> 20261222T1203Z done' $C/export.log; do [ "$(date -u +%s)" -gt "$(date -u -d '2026-12-22 13:20' +%s)" ] && { echo "NOT FROZEN: export late"; exit 1; }; sleep 30; done
OMP_NUM_THREADS=3 nice -n 10 /home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python -u train/h7.py freeze $C; echo "exit $? $(date -u +%FT%TZ)"
