#!/usr/bin/env bash
# own tunnel supervisor: pf.sh <local port> <ctx> <ns> <target> <remote port>
while :; do kubectl --context "$2" -n "$3" port-forward "$4" "$1:$5" --address=127.0.0.1 >/dev/null 2>&1; sleep 2; done
