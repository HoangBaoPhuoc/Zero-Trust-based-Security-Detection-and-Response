#!/usr/bin/env bash
# Authorised by the user 15/12/2026: destroy AWS (only AWS, not the local OpenStack) as soon as H6 is exported, the data check
# passed and the backup tarball exists. If the data check FAILS it does NOT destroy (a human decides). Status: $OUT/DESTROY-STATUS.txt
set -u
OUT="$1"; REPO="$(cd "$(dirname "$0")/.." && pwd)"; cd "$REPO"
ST="$OUT/DESTROY-STATUS.txt"; PO="$OUT/POST-STATUS.txt"
say() { echo "$(date -u +%FT%TZ) $*" | tee -a "$ST"; }
while :; do
  if grep -q "CHECK FAILED" "$PO" 2>/dev/null; then say "data check FAILED - NOT destroying, waiting for a human"; exit 1; fi
  grep -q "^.* backup /home" "$PO" 2>/dev/null && break
  sleep 120
done
B=$(grep -o "backup /home[^ ]*" "$PO" | tail -1 | cut -d' ' -f2)
tar tzf "$B" >/dev/null 2>&1 && [ "$(stat -c %s "$B")" -gt 1000000 ] || { say "backup $B unreadable - NOT destroying"; exit 1; }
say "backup verified: $B ($(du -h "$B" | cut -f1))"
bash scripts/push_h6_once.sh "$OUT" >> "$ST" 2>&1 || say "final repo push failed (backup tarball exists locally); continuing"
say "destroying AWS only"
bash scripts/destroy-all.sh --only aws --yes > "$OUT/destroy.log" 2>&1; rc=$?
set -a; source .env; set +a
N=$(aws ec2 describe-instances --region ap-southeast-2 --query 'length(Reservations[].Instances[?State.Name!=`terminated`][])' 2>&1)
E=$(aws ec2 describe-addresses --region ap-southeast-2 --query 'length(Addresses)' 2>&1)
V=$(aws ec2 describe-volumes --region ap-southeast-2 --query 'length(Volumes)' 2>&1)
say "destroy rc=$rc; remaining instances=$N EIPs=$E volumes=$V (all 0 = clean)"
