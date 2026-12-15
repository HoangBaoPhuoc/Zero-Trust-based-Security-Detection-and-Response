#!/usr/bin/env python3
"""Export from Loki the env2 periods that no valid chunk export covers (read-only on Loki).

Background chunks export only their own 6 h (from t_start - 180 s). Hard-benign and attacks-supp ran continuously, so the
~3 h export gaps between chunks, and the invalid chunk c0016, hold data that exists only in Loki (retention 720 h, and Loki
dies with the machine). This writes them in the chunk format (opa/envoy/bff .jsonl.gz, identity stub, credentials scrubbed),
through the same code path as the chunk exporter (campaign_chunks_v8 core export), into
results/campaign-v8-env2-*/gaps/<start>-<end>/ with a gap.json, which ml/uop_v8.py picks up as an extra source.

  --attacks-only : only [unit start - 35 min, unit end + 5 min] around attack units that fall in a gap (30-min lookback features)
  --dry-run      : list the pieces and stop
Pieces are at most --piece-minutes long; a finished piece is skipped on rerun, so the export can be stopped and resumed.
Do not run it while the background runner is exporting a chunk (Loki was OOM-killed once under two exports): by default it
refuses while tmux session campaign8-bg exists; --allow-during-campaign overrides that.
"""
import argparse, json, os, shutil, subprocess, sys, time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_chunks_v7 as v7          # noqa: E402
import campaign_chunks_v8 as v8          # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CAMPAIGN = ROOT / 'results/campaign-v8-env2-20261129T1521Z'


def stamp(t):
    return time.strftime('%Y%m%dT%H%MZ', time.gmtime(t))


def covered():
    rows = []
    for part in ('bg', 'bg2'):
        f = CAMPAIGN / part / 'chunks.jsonl'
        if f.exists():
            rows += [json.loads(l) for l in open(f)]
    rows.sort(key=lambda j: j['t_start'])
    return rows, [(j['t_start'] - 180, j['t_end']) for j in rows if j['status'] == 'valid']


def gaps(until):
    rows, cov = covered()
    start = rows[0]['t_start'] - 180
    out, cur = [], start
    for a, b in cov:
        if a > cur:
            out.append((cur, min(a, until)))
        cur = max(cur, b)
    if cur < until:
        out.append((cur, until))
    return [(a, b) for a, b in out if b - a > 60]


def attack_slices(gs):
    units = json.load(open(CAMPAIGN / 'attacks-supp/plan.json'))['units']
    want = sorted((u['start'] - 2100, u['end'] + 300) for u in units)
    merged = []
    for a, b in want:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    out = []
    for a, b in merged:
        for ga, gb in gs:
            lo, hi = max(a, ga), min(b, gb)
            if hi - lo > 60:
                out.append((lo, hi))
    return out


def pieces(intervals, minutes):
    step = minutes * 60
    for a, b in intervals:
        t = a
        while t < b:
            yield t, min(b, t + step)
            t += step


class Deadline(Exception):
    pass


def export_piece(loki, a, b, deadline=None):
    target = CAMPAIGN / 'gaps' / f'{stamp(a)}-{stamp(b)}'
    if (target / 'gap.json').exists():
        return 'skip'
    tmp = target.with_name('.partial-' + target.name)
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.parent.mkdir(parents=True, exist_ok=True)

    def check():
        if deadline and time.time() > deadline:
            raise Deadline()
    try:
        with patch.object(v7, 'scrub', v8.scrub_v8):
            audit = v7.safe_export(loki, a, b, tmp, check=check)
    except Deadline:
        shutil.rmtree(tmp, ignore_errors=True)
        return 'aborted (runner export window)'
    if audit.get('passed') is not True:
        raise RuntimeError(f'export of {target.name} incomplete: {audit}')
    (tmp / 'gap.json').write_text(json.dumps(dict(start=a, end=b, audit=audit), indent=1, default=str))
    tmp.rename(target)
    return 'done'


def runner_state():
    """-> (running chunk start, planned data end) of the chunk the background runner is in, or None when no chunk runs."""
    done = set()
    for part in ('bg', 'bg2'):
        f = CAMPAIGN / part / 'chunks.jsonl'
        if f.exists():
            done |= {json.loads(l)['chunk_id'] for l in open(f)}
    for f in sorted(CAMPAIGN.glob('bg*/c*-campaign-v7/chunk-start.json')):
        j = json.loads(f.read_text())
        if j['chunk_id'] not in done:
            return j['t_start'], j['planned_end']
    return None


def scheduled(loki, minutes, margin):
    """Export closed gaps only while the runner is in a data phase; stop `margin` s before its next chunk export."""
    while True:
        bg_alive = subprocess.run(['tmux', 'has-session', '-t', 'campaign8-bg'], capture_output=True).returncode == 0
        st = runner_state()
        now = time.time()
        if bg_alive and st is None:                     # between ledger write and next chunk start: wait
            time.sleep(60); continue
        if st:
            t_start, data_end = st
            if now > data_end - margin:                 # runner exports (or is about to): stay off Loki
                print(time.strftime('%H:%M:%S'), 'runner export window; waiting', flush=True)
                time.sleep(300); continue
            until, deadline = t_start - 180, data_end - margin
        else:
            until, deadline = now - 120, None
        todo = [p for p in pieces(gaps(until), minutes)
                if not (CAMPAIGN / 'gaps' / f'{stamp(p[0])}-{stamp(p[1])}' / 'gap.json').exists()]
        if not todo:
            if not bg_alive:
                print(time.strftime('%H:%M:%S'), 'campaign ended and every gap is exported', flush=True); return
            print(time.strftime('%H:%M:%S'), 'all closed gaps exported; waiting for the next one', flush=True)
            time.sleep(900); continue
        x, b = todo[0]
        t0 = time.time()
        try:
            r = export_piece(loki, x, b, deadline)
        except Exception as error:                      # Loki busy / port-forward restart: retry the piece later
            print(time.strftime('%H:%M:%S'), stamp(x), 'error', type(error).__name__, str(error)[:200], flush=True)
            time.sleep(300); continue
        print(time.strftime('%H:%M:%S'), stamp(x), '->', stamp(b), r, f'{time.time() - t0:.0f}s', f'left={len(todo) - 1}',
              flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--attacks-only', action='store_true')
    p.add_argument('--dry-run', action='store_true')
    p.add_argument('--until', type=float, default=None, help='epoch seconds; default: now')
    p.add_argument('--piece-minutes', type=int, default=60)
    p.add_argument('--loki', default=os.environ.get('LOKI_URL', 'http://localhost:13100'))
    p.add_argument('--allow-during-campaign', action='store_true')
    p.add_argument('--scheduled', action='store_true',
                   help='loop: export closed gaps only during the runner data phase, until the campaign ends')
    p.add_argument('--margin-minutes', type=int, default=20)
    a = p.parse_args()
    if a.scheduled:
        return scheduled(a.loki, a.piece_minutes, a.margin_minutes * 60)
    gs = gaps(a.until or time.time() - 120)
    todo = attack_slices(gs) if a.attacks_only else gs
    ps = list(pieces(todo, a.piece_minutes))
    print(f'{len(gs)} gaps, {sum(b - x for x, b in gs) / 3600:.1f} h; to export: {len(ps)} pieces, '
          f'{sum(b - x for x, b in ps) / 3600:.1f} h')
    for x, b in ps:
        print(' ', stamp(x), '->', stamp(b), f'{(b - x) / 60:.0f} min',
              '(exists)' if (CAMPAIGN / 'gaps' / f'{stamp(x)}-{stamp(b)}' / 'gap.json').exists() else '')
    if a.dry_run:
        return
    if not a.allow_during_campaign and subprocess.run(['tmux', 'has-session', '-t', 'campaign8-bg'],
                                                      capture_output=True).returncode == 0:
        sys.exit('campaign8-bg is still running: run after it ends, or pass --allow-during-campaign')
    for x, b in ps:
        t0 = time.time()
        r = export_piece(a.loki, x, b)
        print(time.strftime('%H:%M:%S'), stamp(x), r, f'{time.time() - t0:.0f}s', flush=True)


if __name__ == '__main__':
    main()
