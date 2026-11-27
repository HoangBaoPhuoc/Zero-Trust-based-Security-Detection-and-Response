#!/usr/bin/env bash
# Offline repair only: never changes cluster policy, campaigns or deployed models.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
OUT="${OUT:-results/proposal-ab-repair-$(date -u +%Y%m%dT%H%M%SZ)}"
CACHE="${CACHE:-results/ab-development-20261114/events}"
RUN_LEDGER="${RUN_LEDGER:-tests/runs.jsonl}"
[[ ! -e "$OUT" ]] || { echo "Preserve previous output: $OUT" >&2; exit 1; }
mkdir -p "$OUT"
"$PY" - "$CACHE" <<'PY'
import json, pathlib, sys
sys.path.insert(0, 'ml')
import ab_features as ab
root=pathlib.Path(sys.argv[1])
paths=sorted(root.glob('*.jsonl.gz'))
assert paths, 'No event cache'
for path in paths:
    if path.name[:5] > 'c0022':
        continue
    meta=json.loads(path.with_name(path.name.removesuffix('.jsonl.gz')+'.meta.json').read_text())
    assert meta['extractor_sha256']==ab.sha256('ml/ab_features.py'), 'Extractor changed: '+str(path)
    assert meta['cache_sha256']==ab.sha256(path), 'Cache changed: '+str(path)
print('Event cache provenance verified')
PY
"$PY" ml/ab_features.py build --cache "$CACHE" --runs "$RUN_LEDGER" \
  --out "$OUT/features" --max-chunk c0022 > "$OUT/build.log" 2>&1
"$PY" ml/proposal_ab.py --features "$OUT/features/*.csv.gz" \
  --out "$OUT/evaluation" > "$OUT/evaluate.log" 2>&1
"$PY" ml/confirm_ab.py verify --experiment-dir "$OUT/evaluation"
echo "Development report: $OUT/evaluation/report.md"
echo 'Development is not independent confirmation; requires new complete post-freeze data.'
