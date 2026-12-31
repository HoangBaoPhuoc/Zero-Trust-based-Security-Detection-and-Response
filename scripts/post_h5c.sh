#!/usr/bin/env bash
# After H5c: wait for the exporter, verify the data is complete, back it up, restore the BFF TTL, then run the frozen analysis ONCE
# (only if ml/h5c_confirm.py exists and its sha256 is pinned in docs/H5C-FROZEN.sha256).
# It never destroys AWS and never reruns a scored study. Status in $OUT/POST-STATUS.txt.
set -u
OUT="$1"; REPO="$(cd "$(dirname "$0")/.." && pwd)"; cd "$REPO"
ST="$OUT/POST-STATUS.txt"; PY=/home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python
say() { echo "$(date -u +%FT%TZ) $*" | tee -a "$ST"; }
until grep -q 'export complete' "$OUT/export.log" 2>/dev/null; do sleep 120; done
say "export complete"
scripts/h5c_ttl.sh restore >> "$OUT/post.log" 2>&1 && say "BFF grant TTL restored to default (86400 s)" || say "WARNING: TTL restore failed - run scripts/h5c_ttl.sh restore by hand"
$PY -I - "$OUT" <<'P' > "$OUT/post-check.log" 2>&1; rc=$?
import json, sys, time
from pathlib import Path
o = Path(sys.argv[1]); bad = []
plan = json.loads((o / 'attacks-supp/plan.json').read_text())
led = [json.loads(l) for l in open(o / 'attacks-supp/exec/ledger.jsonl')]
units = {e['unit_id']: e for e in led if e.get('event') == 'unit'}
if not any(e.get('event') == 'done' for e in led): bad.append('ledger has no done event')
if len(units) != len(plan['units']): bad.append(f'units finished {len(units)} of {len(plan["units"])}')
for k, e in units.items():
    if e.get('status') != 'verified' or e.get('qa_passed') is not True: bad.append(f'unit {k} not verified: {e.get("status")} {e.get("qa_reasons")}')
pieces = sorted(p for p in (o / 'gaps').iterdir())
if any(p.name.startswith('.partial') for p in pieces): bad.append('partial export piece left')
pieces = [p for p in pieces if not p.name.startswith('.partial')]
prev = None
for p in pieces:
    g = json.loads((p / 'gap.json').read_text())
    if g['audit'].get('passed') is not True: bad.append(f'{p.name} audit failed')
    if prev is not None and abs(g['start'] - prev) > 1: bad.append(f'gap in coverage before {p.name}')
    prev = g['end']
if not pieces: bad.append('no export pieces')
stop = (o / 'STOP').stat().st_mtime
if prev is None or prev < stop - 60: bad.append('export does not reach STOP')
if pieces and json.loads((pieces[0] / 'gap.json').read_text())['start'] > plan['start']: bad.append('export starts after plan start')
for name in ('bg', 'hardbenign'):
    f = o / name / 'heartbeat.json'
    if f.exists() and json.loads(f.read_text()).get('fatal_reason'): bad.append(f'{name} fatal_reason')
print(json.dumps(dict(problems=bad, pieces=len(pieces), units=len(units)), indent=1))
sys.exit(1 if bad else 0)
P
if [ $rc -ne 0 ]; then say "CHECK FAILED - analysis NOT run. See post-check.log. Decide by hand (this study has one shot)."; exit 1; fi
say "data check passed: $(tr -d '\n ' < "$OUT/post-check.log")"
B=/home/usr_23521231_gm_uit_edu_vn/kltn-backups/h5c-$(date -u +%Y%m%d).tar.gz
tar -czf "$B" -C "$(dirname "$OUT")" "$(basename "$OUT")" && sha256sum "$B" > "$B.sha256" && say "backup $B"
if [ ! -f ml/h5c_confirm.py ] || [ ! -f docs/H5C-FROZEN.sha256 ]; then say "analysis not frozen yet (ml/h5c_confirm.py + docs/H5C-FROZEN.sha256) - NOT run. Data is ready."; say "AWS NOT destroyed - waiting for the user."; exit 0; fi
[ "$(sha256sum ml/h5c_confirm.py | cut -d' ' -f1)" = "$(cut -d' ' -f1 docs/H5C-FROZEN.sha256)" ] || { say "h5c_confirm.py hash differs from frozen - NOT run"; exit 1; }
[ -e results/h5c-confirm/DONE ] && { say "already scored - not rerun"; exit 0; }
say "running h5c_confirm.py (once)"
$PY ml/h5c_confirm.py --campaign "$OUT" > results/h5c-confirm.run.log 2>&1; rc=$?
if [ -e results/h5c-confirm/DONE ]; then say "SCORED. Result: results/h5c-confirm/summary.md"; else say "analysis exited rc=$rc without DONE; see results/h5c-confirm.run.log (not scored, fix and rerun by hand)"; fi
say "AWS NOT destroyed - waiting for the user."
