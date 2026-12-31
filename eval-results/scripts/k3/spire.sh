#!/usr/bin/env bash
# temporary SPIRE entries for eval-bench: spire.sh add | del
set -euo pipefail; K="kubectl --context ctx-aws -n spire"; P=$($K get pod -o name | grep spire-server | head -1)
s() { $K exec "$P" -- /opt/spire/bin/spire-server "$@"; }
if [ "$1" = add ]; then for x in client svc opa; do s entry create -spiffeID spiffe://ztlab.local/eval/$x -parentID spiffe://ztlab.local/nodes/aws-k3s -selector k8s:ns:eval-bench -selector k8s:sa:bench-$x | grep -iE 'entry id'; done
else for x in client svc opa; do for id in $(s entry show -spiffeID spiffe://ztlab.local/eval/$x | awk '/Entry ID/{print $4}'); do s entry delete -entryID "$id"; done; done; s entry show | grep -c 'ztlab.local/eval' || true; fi
