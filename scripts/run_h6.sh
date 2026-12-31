#!/usr/bin/env bash
# One command for the H6 rerun on 7 machines: preflight -> deploy -> smoke -> real collection -> freeze/post watchers.
#   bash scripts/run_h6.sh check    only the preflight, creates nothing
#   bash scripts/run_h6.sh wait     wait for the vCPU quota, then run everything
#   bash scripts/run_h6.sh go       run everything now
# Start it from a normal shell (not inside an old tmux server: that one lacks the docker group):
#   nohup bash scripts/run_h6.sh wait > ~/run-h6.log 2>&1 &
# It NEVER destroys AWS. About 0.4 USD/h while the machines exist: destroy by hand after the backup.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
MODE="${1:-check}"; REGION=ap-southeast-2; ACCOUNT=290330817921; NEED=14
say() { echo "$(date '+%F %T %Z') $*"; }
die() { say "STOP: $*"; exit 1; }
set -a; source <(grep -v '^#' .env | grep '='); set +a
export PATH="$HOME/kolla-venv/bin:$PATH"

quota() { aws service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A --region $REGION --query Quota.Value --output text; }
preflight() {
  [[ "$(aws sts get-caller-identity --query Account --output text)" == "$ACCOUNT" ]] || die "key in .env is not account $ACCOUNT"
  [[ "${AWS_DEFAULT_REGION:-}" == "$REGION" && "${TF_VAR_aws_region:-}" == "$REGION" ]] || die ".env region is not $REGION"
  docker ps >/dev/null 2>&1 || die "this shell cannot use docker"
  for i in ztlab/bff:repair-20261116-2 ztlab/incident-analyzer:repair-20261116-2; do
    docker image inspect "$i" >/dev/null 2>&1 || die "local image $i is missing"; done
  for c in terraform ansible kubectl openstack tmux; do command -v $c >/dev/null || die "missing $c"; done
  openstack server list >/dev/null 2>&1 || die "local OpenStack does not answer"
  [[ ! -e train/h6/FROZEN.sha256 && ! -e train/h6/results/test.csv ]] || die "train/h6 already frozen or scored"
  for s in h6-bg h6-att h6-export; do ! tmux has-session -t "=$s" 2>/dev/null || die "tmux $s already running"; done
  say "preflight OK; vCPU quota $(quota) (need $NEED)"
}

preflight
[[ $MODE == check ]] && exit 0
[[ $MODE == go || $MODE == wait ]] || die "usage: run_h6.sh check|wait|go"
until q=$(quota) && (( ${q%.*} >= NEED )); do
  [[ $MODE == wait ]] || die "quota ${q:-?} < $NEED"
  sleep 600
done
# too late to finish before the 20/12 deadline (2 h warm-up + 29 h collection + scoring + report)
(( $(date +%s) < $(TZ=Asia/Ho_Chi_Minh date -d '2026-12-18 08:00' +%s) )) || die "past 18/12 08:00 VN: decide by hand"
say "quota OK, deploying"

# state file of the OLD account must not be applied to the new one
if grep -q 895600395328 terraform/aws/terraform.tfstate 2>/dev/null; then
  B=results/_old-aws-state-h6-20261216/moved-$(date +%s); mkdir -p "$B"
  mv terraform/aws/terraform.tfstate* "$B"/; say "old terraform state moved to $B"
fi
tmux kill-session -t =v6-owners 2>/dev/null || true      # loop left from an earlier cluster
bash scripts/k8s-tunnel.sh down all || true               # tunnels may still point at the old bastion
bash scripts/deploy-all.sh --skip-tools || die "deploy failed; machines may be running and billing"

say "smoke test"
S=$(bash scripts/launch_h6.sh smoke | tail -1)
while tmux has-session -t =h6smoke-att 2>/dev/null || tmux has-session -t =h6smoke-bg 2>/dev/null \
      || tmux has-session -t =h6smoke-hb 2>/dev/null; do sleep 60; done
grep -q '"event": "done"' "$S/attacks-supp/exec/ledger.jsonl" || die "smoke attack did not finish, see $S/attacks.log"
bash scripts/check_v6.sh verdict || die "no foreign verdict after smoke"
curl -sf -o /dev/null http://localhost:13100/ready || die "Loki port-forward 13100 is not up (export would fail)"

say "real collection"
OUT=$(bash scripts/launch_h6.sh real | tail -1)
tmux new -d -s h6-finish "bash scripts/finish_h6.sh $OUT > $OUT/finish.log 2>&1"
tmux new -d -s h6-freeze "bash scripts/freeze_h6.sh $OUT"
tmux new -d -s h6-post "bash scripts/post_h6.sh $OUT"
say "LAUNCHED $OUT  (watch: export.log, FREEZE-STATUS.txt, POST-STATUS.txt). AWS is NOT destroyed automatically."
