#!/usr/bin/env bash
# H6: when the exporter has covered START+12h and the 14 train units are verified, freeze the model ONCE (train/h6.py freeze).
# Never opens the test phase. Status in $OUT/FREEZE-STATUS.txt.
set -u
OUT="$1"; REPO="$(cd "$(dirname "$0")/.." && pwd)"; cd "$REPO"
ST="$OUT/FREEZE-STATUS.txt"; PY=/home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python
say() { echo "$(date -u +%FT%TZ) $*" | tee -a "$ST"; }
START=$($PY -c "import json;print(json.load(open('$OUT/attacks-supp/plan.json'))['start'])")
NEED=$((START + 12*3600 + 600))
while :; do
  COV=$($PY -I - "$OUT" <<'P'
import json, sys
from pathlib import Path
o = Path(sys.argv[1]); g = o / 'gaps'
ps = sorted(p for p in g.iterdir() if not p.name.startswith('.partial')) if g.exists() else []
prev = None; ok = bool(ps)
for p in ps:
    j = json.loads((p / 'gap.json').read_text())
    if j['audit'].get('passed') is not True or (prev is not None and abs(j['start'] - prev) > 1): ok = False
    prev = j['end']
print(int(prev) if ok and prev else 0)
P
)
  [ "${COV:-0}" -ge "$NEED" ] && break
  sleep 300
done
say "export contiguous and audited up to $COV (need $NEED)"
N=$($PY -I - "$OUT" <<'P'
import json, sys
o = sys.argv[1]; plan = json.load(open(o + '/attacks-supp/plan.json'))
led = [json.loads(l) for l in open(o + '/attacks-supp/exec/ledger.jsonl')]
ok = {e['unit_id'] for e in led if e.get('event') == 'unit' and e.get('status') == 'verified' and e.get('qa_passed') is True}
train = [u['unit_id'] for u in plan['units'] if u['end'] <= plan['start'] + 12 * 3600]
print(sum(1 for t in train if t in ok), len(train))
P
)
say "verified train units: $N"
set -- $N; [ "$1" = "$2" ] || { say "NOT all train units verified - freeze NOT run, decide by hand"; exit 1; }
$PY train/h6.py freeze --campaign "$OUT" > "$OUT/freeze.log" 2>&1; rc=$?
if [ -e train/h6/FROZEN.sha256 ]; then say "FROZEN: $(sha256sum train/h6/FROZEN.sha256 | cut -c1-16)... (test phase not opened)"; else say "freeze exited rc=$rc without FROZEN.sha256, see $OUT/freeze.log"; fi
