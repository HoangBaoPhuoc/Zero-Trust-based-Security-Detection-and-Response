#!/usr/bin/env python3
"""Append-only chunk QA and read-only runtime/export orchestration."""
import argparse
from collections import Counter
import hashlib
import math
import os
import re
import gzip
import json
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

from campaign_background_v7 import (ROOT, MIX, OWN, append, Outages, OutageExpired,
                                    RunnerStopped, ServiceUnavailable, unavailable)
sys.path.insert(0, str(ROOT/'ml'))
from confirmation_executor import background_hours
import loki_export_verified as exporter


def iter_rows(path):
    if Path(path).exists():
        with Path(path).open() as file:
            for line in file:
                if line.strip():
                    yield json.loads(line)


def rows(path):
    return list(iter_rows(path))


def scrub(value):
    """No credential/session fields are persisted, including nested JWT claims."""
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items()
                if not any(word in key.lower() for word in
                           ('cookie', 'token', 'password', 'authorization', 'secret', 'sid', 'jwt', 'session'))}
    if isinstance(value, list):
        return [scrub(item) for item in value]
    return value


# Operational lines the Istio sidecar itself writes into the envoy-access stream (xDS, config), e.g.
# "2026-11-17T08:30:29.266762Z<TAB>info<TAB>xdsproxy<TAB>connected to delta upstream ..." and start-up banners such as
# "...Z<TAB>info<TAB>FLAG: --concurrency=0". Measured live 17/11: ~4% of that stream.
# They are not requests and carry no session data. ONLY this exact shape, ONLY in envoy-access, is dropped (and counted);
# every other non-JSON line, in any stream, still fails the export.
PROXY_OPERATIONAL = re.compile(r'^\d{4}-\d{2}-\d{2}T[\d:.]+Z\t(trace|debug|info|warn|warning|error|critical)\t')
ENVOY_JOB = 'envoy-access'
# CronJob pods (opa-jwks-fetcher, posture-agent) start a fresh Istio sidecar every few minutes; its start-up banner and the multi-line
# YAML config dump land in the same Loki stream. Their non-JSON output is dropped by SOURCE POD; any other pod still fails closed.
CRON_PODS = ('opa-jwks-fetcher-', 'posture-agent-')


def safe_export(loki, start, end, out, check=None):
    """Export through the verified exporter with credentials scrubbed and proxy operational noise dropped.

    Ordering matters: `exporter.interval` decides whether a Loki page is saturated (and must be split) from the number of entries it
    received. Dropping non-JSON lines BEFORE that count made saturated pages look unsaturated and silently lost the entries behind them
    (measured live 17/11: Envoy coverage 85% although every sampled request was present in Loki). So `query` keeps every entry and
    scrubs JSON ones; the drop/fail-closed decision is taken on the rows `interval` YIELDS, after the count."""
    original_query, original_interval = exporter.query, exporter.interval
    dropped = []                                   # (stream job, sha256 of the dropped line)

    def query(*args):
        if check:
            check()
        streams = original_query(*args)
        if check:
            check()
        clean = []
        for stream in streams:
            values = []
            for ts, line in stream['values']:
                try:
                    values.append([ts, json.dumps(scrub(json.loads(line)))])
                except ValueError:
                    values.append([ts, line])      # keep for a truthful page count; decided in interval()
            clean.append(dict(stream=scrub(stream['stream']), values=values))
        return clean

    def interval(fetch, a, b, limit):
        for row in original_interval(fetch, a, b, limit):
            try:
                json.loads(row['line'])
            except ValueError:
                labels = row['labels'] or {}
                job, pod = labels.get('job'), labels.get('pod') or ''
                if job == ENVOY_JOB and (pod.startswith(CRON_PODS) or PROXY_OPERATIONAL.match(row['line'])):
                    dropped.append((job, hashlib.sha256(row['line'].encode()).hexdigest()))
                    continue
                raise                              # fail closed on anything else rather than copy opaque secrets
            yield row

    with patch.object(exporter, 'query', query), patch.object(exporter, 'interval', interval):
        try:
            audit = exporter.export(loki, start, end, out)
        except ValueError as error:
            if str(error) in ('Loki query failed or warned; export completeness is unknown',
                              'Required HTTP/OPA stream empty'):
                raise ServiceUnavailable('Loki export not available') from error
            raise
    summary = dict(dropped_proxy_operational_lines={ENVOY_JOB: len(dropped)},
                   dropped_lines_sha256=hashlib.sha256(''.join(sorted(h for _, h in dropped)).encode()).hexdigest(),
                   pattern=PROXY_OPERATIONAL.pattern, cron_pod_prefixes=list(CRON_PODS), content_not_stored=True)
    if Path(out).is_dir():                             # the real exporter creates it; tests may pass a dummy path
        (Path(out) / 'proxy-lines-dropped.json').write_text(json.dumps(summary, indent=2) + '\n')
    return dict(audit, **summary)


def coverage(raw, sent):
    expected = {r['request_id'] for r in sent}
    result = {}
    for stream in ('envoy', 'opa'):
        seen = set()
        with gzip.open(Path(raw)/(stream+'.jsonl.gz'), 'rt') as file:
            for line in file:
                wrapper = json.loads(line)
                body = json.loads(wrapper['line'])
                if stream == 'envoy':
                    rid = body.get('trace_id', '')
                else:
                    node = body
                    for key in ('input', 'attributes', 'request', 'http', 'headers'):   # OPA rows may carry input=null (malformed query)
                        node = node.get(key) if isinstance(node, dict) else None
                    rid = node.get('x-request-id', '') if isinstance(node, dict) else ''
                if rid in expected:
                    seen.add(rid)
        result[stream] = len(seen)/len(expected) if expected else 0.
    return result


def qa(sent, start, end, actors, cover, runtime_ok, complete, stopped):
    reasons = []
    if not complete:
        reasons.append('export_incomplete')
    if not runtime_ok:
        reasons.append('runtime_changed_or_snapshot_failed')
    if stopped:
        reasons.append('background_interrupted')
    if not sent:
        reasons.append('no_background_requests')
    if any(cover.get(k, 0) < .95 for k in ('envoy', 'opa')):
        reasons.append('http_or_opa_coverage_below_95pct')
    for actor in actors:
        selected = sorted((r for r in sent if r['actor'] == actor), key=lambda r: r['start'])
        points = [start]+[r['start'] for r in selected]+[end]
        if max((b-a for a, b in zip(points, points[1:])), default=end-start) > 300:
            reasons.append('background_gap_over_300s:'+actor)
        own = [r['start'] for r in selected if r['path'] == OWN and r['http_code'] == 200]
        points = [start]+own+[end]
        if not own or max(b-a for a, b in zip(points, points[1:])) > 3600:
            reasons.append('own_list_missing_or_gap_over_1h:'+actor)
        if set(r['scenario'] for r in selected) != set(MIX):
            reasons.append('scenario_mix_not_observed:'+actor)
    if any(not isinstance(r.get('session_setup_started'), (int, float)) or
           r['start']-r['session_setup_started'] > 900 for r in sent):
        reasons.append('session_age_unverified_or_over_15m')
    if any(r['http_code'] == 0 or (r['http_code'] == 401 and r['phase'] != 'setup') for r in sent):
        reasons.append('transport_or_authentication_failure')
    return reasons


def summary(chunks):
    intervals = [dict(start=c['t_start'], end=c['t_end'], scenario_mix=MIX) for c in chunks
                 if c['t_end'] > c['t_start']]
    hours, rejected = background_hours(dict(background_intervals=intervals), chunks)
    return dict(valid_background_hours=hours, invalid_chunks=sum(c['status'] != 'valid' for c in chunks),
                rejected_chunks=rejected, chunks=len(chunks))




def ledger_rows(path, warnings=None):
    """Only a malformed final, non-newline-terminated append can be torn."""
    result = []
    if not Path(path).exists():
        return result
    lines = Path(path).read_text().splitlines(keepends=True)
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            result.append(json.loads(line))
        except json.JSONDecodeError:
            if index == len(lines)-1 and not line.endswith('\n'):
                if warnings is not None:
                    warnings.append(str(path))
                break
            raise ValueError('Malformed committed ledger record') from None
    return result

def validate_entries(entries):
    ids = set()
    intervals = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError('Chunk ledger record must be an object')
        cid = entry.get('chunk_id')
        if not isinstance(cid, str) or not cid or cid in ids:
            raise ValueError('Missing or duplicate chunk_id')
        ids.add(cid)
        start, end = entry.get('t_start'), entry.get('t_end')
        if not all(isinstance(t, (int, float)) and not isinstance(t, bool) and math.isfinite(t)
                   for t in (start, end)) or end < start:
            raise ValueError('Invalid chunk interval')
        if entry.get('status') not in ('valid', 'invalid') or (entry['status'] == 'valid' and end == start):
            raise ValueError('Invalid chunk status/duration')
        if end > start:
            intervals.append((start, end))
    previous_end = float('-inf')
    for start, end in sorted(intervals):
        if start < previous_end:
            raise ValueError('Overlapping chunk intervals')
        previous_end = end


def merge(out, inputs):
    out = Path(out)
    if out.exists():
        raise ValueError('Preserve previous merged ledger')
    entries = []
    warnings = []
    for path in inputs:
        if not Path(path).is_file():
            raise ValueError('Missing input ledger')
        entries.extend(ledger_rows(path, warnings))
    validate_entries(entries)
    entries.sort(key=lambda e: (e['t_start'], e['t_end'], e['chunk_id']))
    with out.open('x') as file:
        for entry in entries:
            file.write(json.dumps(entry, sort_keys=True)+'\n')
        file.flush()
        os.fsync(file.fileno())
    return dict(summary(entries), ignored_torn_tails=warnings)


def continuation(source, now):
    """Read-only recovery: materialize unfinished old chunks in the NEW ledger."""
    source = Path(source).resolve()
    if not source.is_dir():
        raise ValueError('Continuation source is not a run directory')
    ledger = source/'chunks.jsonl'
    warnings = []
    completed = ledger_rows(ledger, warnings)
    if not ledger.exists() and not any(source.glob('c*-campaign-v7')):
        raise ValueError('Continuation source has no campaign state')
    validate_entries(completed)
    known = {e['chunk_id'] for e in completed}
    numbers = []
    for entry in completed:
        match = re.fullmatch(r'c(\d+)-campaign-v7', entry['chunk_id'])
        if not match:
            raise ValueError('Unexpected continuation chunk ID')
        numbers.append(int(match[1]))
    recovered = []
    for folder in sorted(source.glob('c*-campaign-v7')):
        match = re.fullmatch(r'c(\d+)-campaign-v7', folder.name)
        if not folder.is_dir() or not match:
            continue
        numbers.append(int(match[1]))
        if folder.name in known:
            continue
        marker = folder/'chunk-start.json'
        try:
            state = json.loads(marker.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            # Unknown bounds are never credited or fabricated from directory mtime.
            recovered.append(dict(chunk_id=folder.name, t_start=now, t_end=now,
                                  status='invalid', scenario_mix=MIX, interval_unknown=True,
                                  reason=['interrupted_previous_process', 'missing_or_incomplete_start_checkpoint'],
                                  recovered_from=str(source)))
            continue
        if state['chunk_id'] != folder.name:
            raise ValueError('Checkpoint chunk ID mismatch')
        end = min(now, state['planned_end'])
        recovered.append(dict(chunk_id=folder.name, t_start=state['t_start'], t_end=end,
                              status='invalid', scenario_mix=MIX,
                              reason=['interrupted_previous_process'], recovered_from=str(source)))
    all_entries = completed+recovered
    validate_entries(all_entries)
    if any(e['t_end'] > now for e in all_entries):
        raise ValueError('Continuation source contains future intervals')
    inherited = None
    if (source/'continuation.json').exists():
        inherited = json.loads((source/'continuation.json').read_text())
    elif (source/'plan.json').exists():
        inherited = json.loads((source/'plan.json').read_text()).get('continuation')
    # The inherited total already includes recovered rows now present in this ledger.
    consecutive = max(0, inherited['consecutive_invalid']-len(inherited['recovered_chunks'])) if inherited else 0
    if inherited:
        numbers.append(inherited['next_number']-1)
    for entry in sorted(all_entries, key=lambda e: (e['t_start'], e['chunk_id'])):
        consecutive = consecutive+1 if entry['status'] == 'invalid' else 0
    return dict(source=str(source), next_number=max(numbers, default=0)+1,
                recovered_chunks=recovered, consecutive_invalid=consecutive, ignored_torn_tails=warnings,
                source_ledger_sha256=hashlib.sha256(ledger.read_bytes()).hexdigest() if ledger.exists() else None)


class Campaign:
    def __init__(self, background, config, out, clock=time, snapshot=None, export=safe_export):
        self.bg, self.config, self.out, self.clock = background, config, Path(out), clock
        self.snapshot = snapshot or self.runtime
        self.export = export
        self.entries = []
        self.outages = getattr(background, 'outages', None) or Outages(out, background.stop, clock, self.wait)

    def tick(self):
        if hasattr(self.bg, 'heartbeat'):
            self.bg.heartbeat()
        self.outages.check()
        if self.bg.stop.is_set():
            raise RunnerStopped('Runner stopping')

    def wait(self, seconds):
        deadline = self.clock.monotonic()+seconds
        while self.clock.monotonic() < deadline:
            self.tick()
            duration = min(1, deadline-self.clock.monotonic())
            if self.clock is time:
                self.bg.stop.wait(duration)
            else:
                self.clock.sleep(duration)
        self.tick()

    def runtime(self, target, compare=None):
        cmd = [sys.executable, str(ROOT/'tests/collection_runtime.py'), '--out', str(target)]
        if compare:
            cmd += ['--compare', str(compare)]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if result.returncode:
            if target.exists():
                raise RuntimeError('Runtime snapshot mismatch')
            if any(word in result.stderr for word in ('CalledProcessError', 'TimeoutExpired', 'ConnectionError')):
                raise ServiceUnavailable('kubectl unavailable')
            raise RuntimeError('Runtime snapshot failed')
        if not json.loads(target.read_text())['passed']:
            raise RuntimeError('Runtime snapshot failed')

    def take_snapshot(self, target, compare=None):
        attempt = 0
        def action():
            nonlocal attempt
            attempt += 1
            candidate = target.with_name(target.stem+f'-attempt-{attempt:04d}.json')
            self.snapshot(candidate, compare) if compare else self.snapshot(candidate)
            candidate.replace(target)
        self.outages.run('kubectl', action)

    def take_export(self, start, end, raw):
        attempt = 0
        def action():
            nonlocal attempt
            attempt += 1
            # Keep failed exports; retrying into an existing directory is forbidden.
            candidate = raw.with_name(raw.name+f'-attempt-{attempt:04d}')
            if self.export is safe_export:
                audit = self.export(self.config['loki'], start-180, end, candidate, check=self.tick)
            else:
                audit = self.export(self.config['loki'], start-180, end, candidate)
            if audit.get('passed') is not True:
                raise ServiceUnavailable('Incomplete Loki export')
            candidate.rename(raw)
            return audit
        return self.outages.run('loki', action)

    def requests(self, start, end):
        with self.bg.lock:
            return [r for r in iter_rows(self.out/'background.jsonl') if start <= r['start'] < end]

    def run(self, count, seconds, resumed=None):
        started_bg = False
        first = resumed['next_number'] if resumed else 1
        consecutive = resumed.get('consecutive_invalid', 0) if resumed else 0
        stopped_reason = None
        try:
            with (self.out/'chunks.jsonl').open('x') as ledger:
                ledger.flush()
                os.fsync(ledger.fileno())
            if hasattr(self.bg, 'start_monitor'):
                self.bg.start_monitor()
            if resumed:
                with (self.out/'continuation.json').open('x') as file:
                    json.dump(resumed, file, indent=2)
                    file.flush()
                    os.fsync(file.fileno())
                for recovered in resumed['recovered_chunks']:
                    append(self.out/'chunks.jsonl', recovered)
                    self.entries.append(recovered)
            if consecutive >= 3:
                stopped_reason = 'three_consecutive_invalid_chunks'
                raise RunnerStopped(stopped_reason)
            for number in range(first, first+count):
                self.tick()
                cid = f'c{number:04d}-campaign-v7'
                folder = self.out/cid
                folder.mkdir(mode=0o700)
                start = self.clock.time()
                deadline = self.clock.monotonic()+seconds
                with (folder/'chunk-start.json').open('x') as file:
                    json.dump(dict(chunk_id=cid, t_start=start, planned_end=start+seconds), file)
                    file.flush()
                    os.fsync(file.fileno())
                if hasattr(self.bg, 'set_chunk'):
                    self.bg.set_chunk(cid)
                end = start
                reasons = []
                cover = {}
                runtime_ok = complete = False
                fatal = False
                try:
                    before_ok = False
                    try:
                        self.take_snapshot(folder/'runtime-before.json')
                        before_ok = True
                    except (OutageExpired, RunnerStopped):
                        raise
                    except Exception as error:
                        reasons.append('before_snapshot_failed:'+type(error).__name__)
                    if not started_bg:
                        self.bg.start()
                        started_bg = True
                    self.wait(max(0, deadline-self.clock.monotonic()))
                    end = self.clock.time()
                    if before_ok:
                        try:
                            self.take_snapshot(folder/'runtime-after.json', folder/'runtime-before.json')
                            runtime_ok = True
                        except (OutageExpired, RunnerStopped):
                            raise
                        except Exception as error:
                            reasons.append('after_snapshot_failed:'+type(error).__name__)
                    self.wait(15)
                    self.take_export(start, end, self.out/'raw'/cid)
                    complete = True
                    cover = coverage(self.out/'raw'/cid, self.requests(start, end))
                except (OutageExpired, RunnerStopped) as error:
                    reasons.append(type(error).__name__)
                    stopped_reason = self.outages.fatal_reason or 'signal_or_stop_requested'
                    fatal = True
                except Exception as error:
                    # Never persist exception messages/command output.
                    reasons.append('operation_failed:'+type(error).__name__)
                end = end if end > start else self.clock.time()
                sent = self.requests(start, end)
                reasons += qa(sent, start, end, [a.name for a in self.bg.actors], cover,
                              runtime_ok, complete, self.bg.stop.is_set())
                entry = dict(chunk_id=cid, t_start=start, t_end=end,
                             status='invalid' if reasons else 'valid', scenario_mix=MIX,
                             coverage=cover, requests=len(sent),
                             requests_per_hour=dict(Counter(str(int((r['start']-start)//3600)) for r in sent)))
                if reasons:
                    entry['reason'] = sorted(set(reasons))
                append(self.out/'chunks.jsonl', entry)
                self.entries.append(entry)
                with (folder/'summary.json').open('x') as file:
                    json.dump(summary(self.entries), file, indent=2)
                print(json.dumps(dict(chunk_id=cid, status=entry['status'], requests=len(sent))), flush=True)
                consecutive = consecutive+1 if reasons else 0
                if fatal:
                    raise RunnerStopped(stopped_reason)
                if consecutive >= 3:
                    stopped_reason = 'three_consecutive_invalid_chunks'
                    raise RunnerStopped(stopped_reason)
        finally:
            if stopped_reason is None and self.bg.stop.is_set():
                stopped_reason = self.outages.fatal_reason or 'signal_or_stop_requested'
            self.bg.close()
            result = dict(summary(self.entries), stop_reason=stopped_reason,
                          consecutive_invalid_chunks=consecutive)
            with (self.out/'chunks-summary.json').open('x') as file:
                json.dump(result, file, indent=2)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    command = sub.add_parser('merge')
    command.add_argument('--out', type=Path, required=True)
    command.add_argument('inputs', nargs='+', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(merge(args.out, args.inputs), indent=2))
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
