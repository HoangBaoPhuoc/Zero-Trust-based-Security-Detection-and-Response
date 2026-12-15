#!/usr/bin/env bash
# Starts H5c right after H5b is finished and scored (tmux h5c-chain). Logs to results/h5c-chain.log.
# Conditions: H5b post-run finished with a scored result; AWS credit >= 29 USD (48 h of the lab; waits and polls if lower, e.g. until
# the extra credit is added); lab healthy. Then: BFF grant TTL 1800 s (verified in Redis) -> launch -> finish/post/watch sessions.
# It never destroys AWS.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."
B=$PWD/results/campaign-h5b-20261213T0827Z; LOG=$PWD/results/h5c-chain.log
say() { echo "$(date -u +%FT%TZ) $*" | tee -a "$LOG"; }
set -a; . ./.env >/dev/null 2>&1; set +a
ls -d results/campaign-h5c-2* >/dev/null 2>&1 && { say "an H5c campaign dir already exists - not starting a second one"; exit 1; }
until grep -q 'AWS NOT destroyed' "$B/POST-STATUS.txt" 2>/dev/null; do
  grep -q 'CHECK FAILED\|hash differs\|without DONE' "$B/POST-STATUS.txt" 2>/dev/null && { say "H5b post-run did not finish cleanly - H5c NOT started, decide by hand"; exit 1; }
  sleep 120
done
grep -q 'SCORED\|already scored' "$B/POST-STATUS.txt" || { say "H5b not scored - H5c NOT started"; exit 1; }
say "H5b scored"
while :; do
  c=$(aws freetier get-account-plan-state --region us-east-1 --query accountPlanRemainingCredits.amount --output text 2>/dev/null || echo 0)
  python3 -c "import sys; sys.exit(0 if float('$c') >= 29 else 1)" && break
  say "AWS credit $c USD < 29 needed for 48 h + export + margin - waiting (add the extra credit)"; sleep 600
done
say "credit $c USD ok"
kubectl --context ctx-aws -n crapi get deploy bff redis -o jsonpath='{range .items[*]}{.metadata.name}={.status.readyReplicas} {end}' | grep -q 'bff=1' || { say "bff not ready - H5c NOT started"; exit 1; }
scripts/h5c_ttl.sh set >> "$LOG" 2>&1 || { say "TTL set/verify FAILED - restoring, H5c NOT started"; scripts/h5c_ttl.sh restore >> "$LOG" 2>&1; exit 1; }
say "BFF grant TTL env = 1800 s (Redis check after launch)"
NOW=$(date +%s); OUT=$(scripts/launch_h5c.sh real | tail -1) || { say "launch failed"; exit 1; }
say "H5c launched: $OUT"
tmux new -d -s h5c-finish "scripts/finish_h5c.sh $OUT > $OUT/finish.log 2>&1"
tmux new -d -s h5c-post   "scripts/post_h5c.sh $OUT > $OUT/post.log 2>&1"
tmux new -d -s h5c-watch  "python3 scripts/watch_h5b.py $OUT --interval 300 --prefix h5c --export-start $NOW --credit-min 4 > $OUT/watch.log 2>&1"
say "finish/post/watch sessions started. Data ends ~48 h after launch."
ok=0
for wait in 720 600 600; do                        # background traffic re-learns grants; then check that they really expire in <= 1800 s
  sleep $wait
  if scripts/h5c_ttl.sh verify >> "$LOG" 2>&1; then ok=1; break; fi
  say "Redis TTL check not yet satisfied (retrying)"
done
if [ $ok = 1 ]; then say "Redis check passed: grants expire within 1800 s"
else
  say "Redis TTL check FAILED - stopping H5c (sessions started by this chain) and restoring TTL"
  for s in h5c-att h5c-bg h5c-hb h5c-export h5c-finish h5c-post h5c-watch; do tmux kill-session -t "=$s" 2>/dev/null; done
  scripts/h5c_ttl.sh restore >> "$LOG" 2>&1; exit 1
fi
