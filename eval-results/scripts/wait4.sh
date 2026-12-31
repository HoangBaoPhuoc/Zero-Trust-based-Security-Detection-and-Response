#!/usr/bin/env bash
# returns at the first problem line of guard4.log (alerts are data, not problems), when guard4 dies, or at the given time. usage: wait4.sh <until, date string>
E="$(cd "$(dirname "$0")/.." && pwd)"; L=$E/runs-raw/guard4.log; n=$(wc -l < $L); U=$(date -d "$1" +%s)
while [ $(date +%s) -lt $U ] && tmux has-session -t ev-guard4 2>/dev/null; do tail -n +$((n+1)) $L | grep -v 'CANH BAO' | grep -q . && break; sleep 30; done
date -u; echo "moi trong guard4.log:"; tail -n +$((n+1)) $L | tail -40
