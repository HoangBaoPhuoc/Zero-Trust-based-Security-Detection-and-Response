#!/usr/bin/env python3
"""Prospective shadow scorer using the corrected HTTP/OPA feature contract.

First-observed time is persisted at ingestion, never inferred from event time.
HTTP and OPA share a frozen deadline per window; late events cannot revise scores.
No labels, owner maps, attack ledgers or automated containment are accepted.
"""
import argparse
from collections import defaultdict
import hashlib
import json
import math
import shutil
from pathlib import Path
import sqlite3
import tempfile
import time
from unittest.mock import patch

import pandas as pd
import ab_features as ab
import bola_experiment as experiment
import feature_contract as contract
import http_experiment_data as controls
import loki_export_verified as exporter
import score as legacy_delivery


def semantic_contract(delay):
    if not isinstance(delay, int) or not 5 <= delay <= 300:
        raise ValueError('Declare a common observation delay between 5 and 300 seconds')
    return dict(format='prospective-shadow-v4', feature_schema=controls.semantic_schema(),
                window_seconds=300, step_seconds=60, history_seconds=7200,
                observation_delay_seconds=delay, availability='first successful local observation',
                revisions='never revise emitted windows; late events retained for future windows')


class Store:
    def __init__(self, path, manifest):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS contract (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, available REAL NOT NULL, ts REAL NOT NULL, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS scores (id TEXT PRIMARY KEY, body TEXT NOT NULL);
        ''')
        body = json.dumps(manifest, sort_keys=True)
        row = self.db.execute('SELECT body FROM contract WHERE id=1').fetchone()
        if row and row[0] != body: raise ValueError('Output state belongs to a different frozen model/contract')
        self.db.execute('INSERT OR IGNORE INTO contract VALUES (1,?)', (body,)); self.db.commit()

    def observe(self, events, available):
        # The collector supplies local observation time, including parsing latency.
        # Canonicalization must not invent availability for events in old exports.
        forbidden = {'label','owner','verified_label','origin_label','pair_id','episode_id'}
        if not math.isfinite(available): raise ValueError('Nonfinite observation time')
        with self.db:
            for event in events:
                if event.get('entity_type') != 'user' or event.get('stream') not in ('envoy','opa'):
                    raise ValueError('Only attributed user HTTP/OPA events are accepted')
                if not math.isfinite(event['ts']): raise ValueError('Nonfinite event time')
                if forbidden.intersection(event): raise ValueError('Ground truth forbidden in online input')
                body = json.dumps(dict(event, objs=sorted(event.get('objs', []))), sort_keys=True, allow_nan=False)
                identity = hashlib.sha256(body.encode()).hexdigest()
                self.db.execute('INSERT OR IGNORE INTO events VALUES (?,?,?,?)',
                                (identity, available, event['ts'], body))

    def as_of(self, end, deadline):
        rows = self.db.execute('SELECT available,body FROM events WHERE available<=? AND ts<? ORDER BY ts', (deadline, end))
        groups = defaultdict(list); observed = {}
        for available, body in rows:
            event = json.loads(body); event['objs'] = set(event.get('objs', []))
            groups[event['entity']].append(event)
            observed[event['entity']] = min(observed.get(event['entity'], available), available)
        return groups, observed

    def record(self, identity, record):
        with self.db:
            return self.db.execute('INSERT OR IGNORE INTO scores VALUES (?,?)',
                                   (identity, json.dumps(record, allow_nan=False))).rowcount == 1


def rows_as_of(store, end, deadline):
    start = end-300; groups, observed = store.as_of(end, deadline)
    output = []
    for entity, events in groups.items():
        events = contract.canonical(events)
        for event in events:
            if event['stream'] == 'envoy': event['objs'] = contract.object_ids(event.get('path',''))
        timeline = ab.Timeline(entity, events, ab.History())
        current = timeline.window(start, end)
        if not any(e['stream'] == 'envoy' for e in current): continue
        row = contract.window_features(timeline, current, start, end)
        row.update(controls.controls(events, start, end))
        row.update(entity=entity, window_start=start, window_end=end,
                   hist_sec=max(0., start-events[0]['ts']))
        reasons = []
        if observed[entity] > start-7200: reasons.append('prospective_history_warmup')
        for key in experiment.COVERAGE:
            if row[key] < .95: reasons.append(key)
        if row['qa_http_missing_id'] or row['qa_opa_missing_id']: reasons.append('missing_request_id')
        policy_keys={(e.get('req_id'),e.get('method'),e.get('path')) for e in current
                     if e['stream']=='opa' and ab.pair(e) and isinstance(e.get('decision'),bool)}
        http=[e for e in current if e['stream']=='envoy']
        trace_coverage=sum((e.get('req_id'),e.get('method'),e.get('path')) in policy_keys for e in http)/len(http)
        if trace_coverage < .95: reasons.append('HTTP_OPA_trace_coverage')
        row['ineligible_reasons'] = reasons
        output.append(row)
    return output


def score_window(store, bundle, model_id, end, delay, now, post=False, incident_url=''):
    deadline = end+delay
    if now < deadline: raise ValueError('Window observation deadline has not passed')
    records = []
    for row in rows_as_of(store, end, deadline):
        eligible = not row['ineligible_reasons']
        table = pd.DataFrame([row]); predictions = {}
        for name, recipe in bundle['recipes'].items():
            value = float(experiment.predict(recipe, table)[0])
            predictions[name] = dict(risk=value, threshold=recipe['threshold'],
                                      alert=eligible and value >= recipe['threshold'])
        identity = hashlib.sha256(json.dumps([model_id, row['entity'], end]).encode()).hexdigest()
        record = dict(score_id=identity, model_id=model_id, entity=row['entity'],
                      window_start=end-300, window_end=end, deadline=deadline, scored_at=now,
                      eligible=eligible, ineligible_reasons=row['ineligible_reasons'],
                      predictions=predictions, mode='shadow', response_capability=False)
        if store.record(identity, record):
            records.append(record)
            selected = predictions.get('A+B')
            if post and selected and selected['alert']:
                from datetime import datetime, timezone
                legacy_delivery._post_alert(incident_url, dict(record, **selected,
                    ts=datetime.now(timezone.utc).isoformat(), model_scope='corrected-A+B'))
    return records


def poll(loki, out, now):
    """Complete source export and parsing; failures never produce an empty success."""
    with tempfile.TemporaryDirectory(prefix='online-shadow-') as temp:
        root = Path(temp); raw = root/'poll'
        # Start with a broad bounded query, recursively split saturated intervals.
        # Avoid hundreds of empty minute queries on every 60-second tick.
        exporter.export(loki, now-7800, now, raw, limit=2000, span_seconds=7800)
        cache = root/'cache'; cache.mkdir()
        with patch.object(ab.fv, '_make_opa_parser', contract.strict_opa_parser), \
             patch.object(ab.fv, 'object_ids', contract.object_ids), \
             patch.object(ab, 'deduplicate', contract.canonical):
            audit = ab.extract_one((raw, cache))
        events = [e for e in ab.read_cache(cache/'poll.jsonl.gz') if e['stream'] in ('envoy','opa')]
        if audit['ambiguous_user_request_ids']: raise ValueError('Ambiguous user trace attribution')
        # Retain the source digest/query audit beside the persistent observation store.
        archive = out/'polls'/str(time.time_ns())
        archive.parent.mkdir(exist_ok=True)
        shutil.copytree(raw, archive)
        audit['raw_archive'] = str(archive.resolve())
        audit['observed_at'] = time.time()
        audit['poll_seconds'] = audit['observed_at']-now
        with (out/'poll-audit.jsonl').open('a') as file: file.write(json.dumps(audit)+'\n')
        return events, audit['observed_at']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--model', type=Path, required=True); p.add_argument('--out', type=Path, required=True)
    p.add_argument('--loki', default='http://localhost:13100'); p.add_argument('--delay', type=int, default=30)
    p.add_argument('--once', action='store_true'); p.add_argument('--post', action='store_true')
    p.add_argument('--incident-url', default='http://localhost:8091')
    args = p.parse_args(); args.out.mkdir(parents=True, exist_ok=True)
    # An output directory has one scorer owner. Prevent concurrent polls/emissions.
    import fcntl
    lock = (args.out/'writer.lock').open('a'); fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    bundle = experiment.load_bundle(args.model); model_id = ab.sha256(args.model)
    manifest = dict(semantic_contract(args.delay), model_id=model_id,
                    scorer_sha256=ab.sha256(__file__), mode='shadow', deployment_ready=False)
    store = Store(args.out/'observations.sqlite3', manifest)
    (args.out/'contract.json').write_text(json.dumps(manifest, indent=2))
    while True:
        now = time.time(); events, available = poll(args.loki, args.out, now)
        store.observe(events, available)
        end = int((available-args.delay)//60)*60
        records = score_window(store, bundle, model_id, end, args.delay, available,
                               args.post, args.incident_url)
        print(json.dumps(dict(window_end=end, new_scores=len(records), eligible=sum(r['eligible'] for r in records))), flush=True)
        if args.once: break
        time.sleep(max(1., (end+60+args.delay)-time.time()))


if __name__ == '__main__': main()
