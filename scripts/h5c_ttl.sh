#!/usr/bin/env bash
# Usage: scripts/h5c_ttl.sh set|verify|restore
#   set     BFF ownership-grant TTL = 1800 s (H5c condition), rolls out bff, checks the pod env
#   verify  needs background traffic: >= 5 vehicle grants in Redis must have <= 1800 s left (impossible with the old 86400 s TTL)
#   restore back to the default 86400 s
# Only an environment variable on deploy/bff changes; no code, no policy.
set -euo pipefail
K="kubectl --context ctx-aws -n crapi"
case "${1:-}" in
  set)     $K set env deploy/bff OBJECT_GRANT_TTL_SECONDS=1800 ;;
  restore) $K set env deploy/bff OBJECT_GRANT_TTL_SECONDS- ;;
  verify)  ;;
  *) echo "usage: $0 set|verify|restore"; exit 2 ;;
esac
if [[ $1 != verify ]]; then $K rollout status deploy/bff --timeout=300s; fi
if [[ $1 == set ]]; then
  v=$($K exec deploy/bff -- printenv OBJECT_GRANT_TTL_SECONDS); [[ $v == 1800 ]] || { echo "pod env is '$v'"; exit 1; }
fi
if [[ $1 == verify ]]; then
  P=$($K exec deploy/bff -- printenv REDIS_PASSWORD)
  out=$($K exec deploy/redis -- sh -c "redis-cli -a '$P' --no-auth-warning --scan --pattern 'objgrant:vehicle:*' | while read k; do redis-cli -a '$P' --no-auth-warning ttl \"\$k\"; done")
  python3 - "$out" <<'PY'
import sys
t = [int(x) for x in sys.argv[1].split() if x.lstrip('-').isdigit() and int(x) > 0]
ok = sum(x <= 1800 for x in t)
print(f'vehicle grants with ttl>0: {len(t)}, <=1800s: {ok}')
# Before the change no vehicle grant can have <= 1800 s left (all were relearned < 30 min ago, TTL ~86400), so >= 5 such keys prove the new TTL is live.
sys.exit(0 if ok >= 5 else 1)
PY
fi
echo "TTL $1 done $(date -u +%FT%TZ)"
