#!/usr/bin/env bash
# Preflight for collection: object-ownership verdicts must be live, or the logs are useless for features (H6, 16/12).
#   check_v6.sh          : OPA points at the v6 decision and the owners loop runs
#   check_v6.sh verdict  : also require a real "foreign" verdict in the OPA logs of the last 6 h (run after the smoke test)
set -euo pipefail
KC=(kubectl --context "${CTX:-ctx-aws}" -n "${NS:-crapi}")
die() { echo "check_v6 FAIL: $*" >&2; exit 1; }
"${KC[@]}" get cm opa-config -o yaml | grep -q 'zta/crapi/authz/decision' || die "opa-config is not on .../decision (run v6/deploy_v6.sh)"
OS=(kubectl --context "${OSCTX:-ctx-openstack}" -n "${NS:-crapi}")   # vehicle reads are decided HERE (bff -> identity)
"${OS[@]}" get cm opa-config -o yaml | grep -q 'zta/crapi/crosscloud/decision' || die "OpenStack opa-config is not on .../crosscloud/decision"
tmux has-session -t =v6-owners-os 2>/dev/null || die "OpenStack owners sync loop (tmux v6-owners-os) is not running"
tmux has-session -t =v6-owners 2>/dev/null || die "owners sync loop (tmux v6-owners) is not running"
if [[ "${1:-}" == verdict ]]; then
  n=0   # must come from OpenStack: an AWS-only foreign (mechanic report) would hide a dead vehicle verdict
  for p in $("${OS[@]}" get pods -l app=opa -o name); do
    c=$("${OS[@]}" logs "$p" -c opa --since=6h | grep -cE '"object_verdict": ?"foreign"' || true); n=$((n + c))
  done
  (( n > 0 )) || die "no foreign verdict in the last 6 h of OpenStack OPA logs (run launch_h6.sh smoke first)"
  echo "check_v6: $n foreign verdicts"
fi
echo "check_v6 OK"
