#!/usr/bin/env python3
"""Background traffic runner for campaign v8: the v7 generator (unchanged) driven by the v8 chunk orchestration
(identity-preserving export, extra log streams, v6-aware runtime snapshot, per-chunk dataset inventory).

  python3 tests/campaign_background_v8.py run --out <new dir> --hours 168 --chunk-hours 6
"""
import argparse
import fcntl
import json
import signal
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_background_v7 as bg7
from campaign_background_v7 import Background, Client, default_config, plan, positive
import campaign_chunks_v8 as chunks8


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    r = sub.add_parser('run')
    r.add_argument('--out', type=Path, required=True)
    r.add_argument('--hours', type=positive, default=168)
    r.add_argument('--continue-from', type=Path)
    r.add_argument('--chunk-hours', type=positive, default=6)
    r.add_argument('--seed', type=int, default=23520414)
    r.add_argument('--config', type=Path)
    r.add_argument('--dry-run', action='store_true')
    a = p.parse_args()
    description = plan(a.hours, a.chunk_hours, a.seed)
    resumed = chunks8.continuation(a.continue_from, time.time()) if a.continue_from else None
    if resumed:
        description['continuation'] = resumed
    if a.dry_run:
        print(json.dumps(description, indent=2))
        return
    if a.hours < 6:
        p.error('Production chunks require at least 6h')
    if a.out.exists():
        p.error('Preserve previous output')
    if a.continue_from and a.out.resolve().is_relative_to(a.continue_from.resolve()):
        p.error('Continuation output must be outside the old run directory')
    with open('/tmp/ztlab-campaign-bg.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if a.continue_from:
            resumed = chunks8.continuation(a.continue_from, time.time())
            description['continuation'] = resumed
        a.out.mkdir(parents=True, mode=0o700)
        (a.out / 'plan.json').write_text(json.dumps(description, indent=2))
        config = default_config()
        if a.config:
            config.update(json.loads(a.config.read_text()))
        with tempfile.TemporaryDirectory(prefix='campaign-bg-') as private:
            bg = Background(Client(config, private), a.out, seed=a.seed)

            def interrupted(*_):
                bg.error = 'Interrupted'
                bg.stop.set()
            signal.signal(signal.SIGTERM, interrupted)
            signal.signal(signal.SIGINT, interrupted)
            chunks8.Campaign(bg, config, a.out).run(description['chunks'], description['chunk_hours'] * 3600, resumed=resumed)


if __name__ == '__main__':
    main()
