#!/usr/bin/env python3
"""Periodic, read-only collector of Kubernetes events from both clusters (campaign v8).

Kubernetes keeps events for about an hour, so they are NOT in any chunk export. They show pod restarts, probe failures,
scheduling and image problems, i.e. what the platform did while the traffic was running. Each distinct event state (uid, count,
last timestamp) is appended once to <out>/events.jsonl. Only `kubectl get events` is run; nothing is changed.

  python3 tests/k8s_events_v8.py run --out <new dir> [--interval 300] [--hours 170]
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
CONTEXTS = ('ctx-aws', 'ctx-openstack')


def fetch(ctx, runner=subprocess.run):
    result = runner(['kubectl', '--context', ctx, '--request-timeout=20s', 'get', 'events', '-A', '-o', 'json'],
                    capture_output=True, text=True, timeout=40, check=True)
    return json.loads(result.stdout).get('items', [])


def row(ctx, item, collected):
    from campaign_chunks_v8 import redact_text
    meta, involved = item.get('metadata', {}), item.get('involvedObject', {})
    return dict(ctx=ctx, collected=collected, namespace=meta.get('namespace'), uid=meta.get('uid'),
                kind=involved.get('kind'), name=involved.get('name'), type=item.get('type'), reason=item.get('reason'),
                message=redact_text(item.get('message') or '')[:600], count=item.get('count', 1),
                first=item.get('firstTimestamp') or item.get('eventTime'), last=item.get('lastTimestamp') or item.get('eventTime'),
                source=(item.get('source') or {}).get('component') or item.get('reportingComponent'))


def collect_once(out, seen, fetcher=fetch, clock=time.time):
    new, errors = 0, []
    with (Path(out) / 'events.jsonl').open('a') as file:
        for ctx in CONTEXTS:
            try:
                items = fetcher(ctx)
            except Exception as error:                      # a cluster that does not answer must not stop the other one
                errors.append((ctx, type(error).__name__))
                continue
            for item in items:
                r = row(ctx, item, clock())
                key = (ctx, r['uid'], r['count'], r['last'])
                if key in seen:
                    continue
                seen.add(key)
                file.write(json.dumps(r) + '\n')
                new += 1
        file.flush()
        os.fsync(file.fileno())
    if errors:
        with (Path(out) / 'errors.jsonl').open('a') as file:
            file.write(json.dumps(dict(t=clock(), errors=errors)) + '\n')
    return new, errors


def run(out, interval, hours, stop=None, fetcher=fetch, clock=time.time):
    out, stop = Path(out), stop or threading.Event()
    out.mkdir(parents=True, mode=0o700)
    seen, deadline = set(), clock() + hours * 3600
    while not stop.is_set() and clock() < deadline:
        collect_once(out, seen, fetcher, clock)
        stop.wait(interval)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('run')
    r.add_argument('--out', type=Path, required=True)
    r.add_argument('--interval', type=float, default=300)
    r.add_argument('--hours', type=float, default=170)
    args = p.parse_args()
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    run(args.out, args.interval, args.hours, stop)
