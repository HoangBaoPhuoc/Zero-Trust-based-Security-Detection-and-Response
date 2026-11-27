#!/usr/bin/env bash
# Runs only under collect_chunked.py (it owns and terminates this process group).
# BOLA-only confirmation workload, 4h chunks; same N1/N2 background as the frozen campaign.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
: "${RESULTS_ROUND:?}" "${RUNS_FILE:?}" "${SPLIT_FILE:?}"
CHUNK_MIN="${CHUNK_MIN:-240}"
start_epoch=$(date +%s)
DURATION=$((CHUNK_MIN*60-600)) WORKERS=8 bash tests/crapi_load_n1.sh &
n1_pid=$!
DURATION=$((CHUNK_MIN*60-600)) N2_ATTACKER_PCT=10 bash tests/crapi_noise_n2.sh &
n2_pid=$!
sleep 1800
kill -0 "$n1_pid" "$n2_pid"
CHUNK_DEADLINE_EPOCH=$(( start_epoch + CHUNK_MIN*60 - 180 )) \
  bash tests/crapi_campaign_phaseb.sh --families bola --groups train,holdout --repeat 30 --gap 600 &
campaign_pid=$!
# N1/N2 end on their own at DURATION (chunk - 10 min). That is the NORMAL end of a chunk: exit 0.
# Fail (rc=1) only if N1 or N2 exited non-zero (real failure).
rc=0
wait "$n1_pid" || rc=1
wait "$n2_pid" || rc=1
kill "$campaign_pid" 2>/dev/null || true
wait "$campaign_pid" 2>/dev/null || true
[[ $rc -eq 0 ]] || echo "Confirmation background (N1/N2) exited with error" >&2
exit "$rc"
