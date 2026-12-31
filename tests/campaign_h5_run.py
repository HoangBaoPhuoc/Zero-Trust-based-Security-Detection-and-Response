#!/usr/bin/env python3
"""Supplementary H5 collection: continuous v7 background (no export stalls) and a parallel 30-min Loki exporter.
  background --out <dir>/bg --config <cfg.json> --hours 43
  export     --campaign <dir> --start <epoch>          (stops after <dir>/STOP exists and everything up to it is exported)"""
import argparse, json, re, signal, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_background_v7 as bg7
import export_gaps_v8 as gaps


def background(a):
    a.out.mkdir(parents=True, mode=0o700)
    config = bg7.default_config()
    if a.config:
        config.update(json.loads(a.config.read_text()))
    with tempfile.TemporaryDirectory(prefix='h5-bg-') as private:
        bg = bg7.Background(bg7.Client(config, private), a.out, seed=20261211)
        done = []
        signal.signal(signal.SIGTERM, lambda *_: done.append(1))
        bg.set_chunk('h000')
        bg.start()
        end, n = time.time() + a.hours * 3600, 0
        while not done and not bg.stop.is_set() and time.time() < end:
            time.sleep(10)
            if int((time.time() - bg.run_started) // 3600) > n:      # hourly: revive workers paused after failures
                n += 1
                bg.set_chunk('h%03d' % n)
        bg.close()


def export(a):
    gaps.CAMPAIGN = a.campaign
    # 13/12: the bff sidecar printed a plain-text debug line into envoy-access, which the exporter rejects (fail closed).
    # Drop exactly that line; it is counted and hashed in proxy-lines-dropped.json like the other proxy noise.
    gaps.v7.PROXY_OPERATIONAL = re.compile(gaps.v7.PROXY_OPERATIONAL.pattern + r'|^app URL path = /health$')
    t, step = a.start, 1800
    while True:
        stop = a.campaign / 'STOP'
        last = stop.stat().st_mtime if stop.exists() else None
        b = min(t + step, last) if last else t + step
        if last and b - t < 60:
            print('export complete', flush=True)
            return
        if time.time() < b + 180:
            time.sleep(60)
            continue
        try:
            r = gaps.export_piece(a.loki, t, b)
        except Exception as error:
            print(time.strftime('%H:%M:%S'), gaps.stamp(t), 'error', type(error).__name__, str(error)[:200], flush=True)
            time.sleep(180)
            continue
        print(time.strftime('%H:%M:%S'), gaps.stamp(t), '->', gaps.stamp(b), r, flush=True)
        t = b


p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
s = p.add_subparsers(dest='cmd', required=True)
q = s.add_parser('background'); q.add_argument('--out', type=Path, required=True); q.add_argument('--config', type=Path)
q.add_argument('--hours', type=float, default=43)
q = s.add_parser('export'); q.add_argument('--campaign', type=Path, required=True); q.add_argument('--start', type=float, required=True)
q.add_argument('--loki', default='http://localhost:13100')
a = p.parse_args()
background(a) if a.cmd == 'background' else export(a)
