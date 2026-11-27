#!/usr/bin/env python3
"""Chunk QA and read-only export orchestration for campaign v8: one collection that keeps every log a later analysis may need.

Built on campaign_chunks_v7 (left untouched, still frozen for v7). What v8 changes, and why:

 1. Identity is kept at collection time. v7's scrub dropped every credential key, so user identity was lost from the decision log
    (v5/v7: 0 requests attributable) and had to be restored by a post-hoc re-export from Loki, which only works while Loki still holds the
    data. v8 stores an unsigned identity-only stub (alg none, payload = preferred_username) under `x-access-token`, which is where the
    existing parsers look. Real credentials are still never persisted. PDP object results are flattened exactly as
    reexport_identity_v6 does (`result` = boolean, `object_authz_v6` = remaining fields), so no information is lost.
 2. More streams. Core (required, fail closed): envoy-access, opa-decisions, bff-audit. Extra (best effort, never invalidates a chunk,
    credentials redacted, row-capped): kubernetes-pods (application, Keycloak, SPIRE, mailhog ... logs; OPA pods excluded because their
    stdout duplicates opa-decisions), posture-agent, security-healthcheck, system, waf-audit, incident-analyzer.
 3. Runtime snapshot accepts the v6 object-verdict policies (collection_runtime_v8.py) and stores policy bodies + pod inventory per chunk.
 4. Every chunk gets inventory.json (ml/dataset_inventory.py): data dictionary, identity attribution per source, hops per request,
    PDP evidence fields. A chunk whose OPA identity attribution of the requests the campaign sent is below 80% is invalid, because that
    is the failure that made v5/v7 data unusable.
 5. Disk guard: collection waits (outage budget) instead of filling the disk.
"""
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import base64
from collections import Counter
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_chunks_v7 as v7
from campaign_chunks_v7 import (ROOT, MIX, append, iter_rows, rows, coverage, qa, summary, merge, continuation,  # noqa: F401
                                Outages, OutageExpired, RunnerStopped, ServiceUnavailable)
sys.path.insert(0, str(ROOT / 'ml'))
import dataset_inventory
import loki_export_verified as exporter
import object_authz_features_v6 as v6

STAMP = 'x-ztlab-identity-stub'
SOURCES = ('authorization', 'x-access-token')
IDENTITY_MIN_SHARE = 0.80
MIN_FREE_GB = float(os.environ.get('CAMPAIGN_MIN_FREE_GB', '2.0'))
EXTRA_ROW_CAP = int(os.environ.get('CAMPAIGN_EXTRA_ROW_CAP', '1500000'))
EXTRA_STREAMS = {
    'k8s_pods': '{job="kubernetes-pods", app!="opa"}',
    'posture': '{job="posture-agent"}',
    'healthcheck': '{job="security-healthcheck"}',
    'system': '{job="system"}',
    'waf': '{job="waf-audit"}',
    'incident': '{job="incident-analyzer"}',
}
REDACT = [
    (re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*'), '<jwt>'),
    (re.compile(r'(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}'), r'\1 <redacted>'),
    (re.compile(r'''(?i)(password|passwd|secret|token|cookie|authorization|api[_-]?key|session[_-]?id)(["']?\s*[:=]\s*["']?)[^\s"',;&}]{3,}'''),
     r'\1\2<redacted>'),
]


# ---- identity-preserving scrub (core streams) ---------------------------------------------------------------------------
def stub_token(user):
    """Unsigned, identity-only JWT. It authenticates nothing; it only carries the username for offline attribution."""
    enc = lambda obj: base64.urlsafe_b64encode(json.dumps(obj, separators=(',', ':')).encode()).rstrip(b'=').decode()
    return '.'.join((enc({'alg': 'none', 'typ': 'JWT'}), enc({'preferred_username': user}), 'x'))


def _flatten(value):
    if isinstance(value, list):
        return [_flatten(item) for item in value]
    if isinstance(value, dict):
        return v6.flatten_decision({key: _flatten(item) for key, item in value.items()})
    return value


def _stamp(value):
    if isinstance(value, list):
        return [_stamp(item) for item in value]
    if not isinstance(value, dict):
        return value
    out = {key: _stamp(item) for key, item in value.items()}
    for key in SOURCES:
        token = value.get(key)
        user = dataset_inventory.jwt_user(token) if isinstance(token, str) else ''
        if user:
            out[STAMP] = stub_token(user)
            break
    return out


def _rename(value):
    if isinstance(value, list):
        return [_rename(item) for item in value]
    if not isinstance(value, dict):
        return value
    out = {key: _rename(item) for key, item in value.items() if key != STAMP}
    if STAMP in value:
        out['x-access-token'] = value[STAMP]
    return out


def scrub_v8(value, _scrub=v7.scrub):
    return _rename(_scrub(_stamp(_flatten(value))))


# ---- extra streams -------------------------------------------------------------------------------------------------------
def redact_text(text):
    for pattern, replacement in REDACT:
        text = pattern.sub(replacement, text)
    return text


class PgRedactor:
    """Stateful redaction of PostgreSQL statement logs (log_statement=all, log_line_prefix starts with '%m [%p]').

    Object ids (uuid, integer keys) must stay: they show WHICH row a request read, the database-level view of BOLA. Credentials must not.
    Rules, applied per connection (pid) because a statement and its `DETAIL: parameters:` line are separate log lines:
      * a statement that mentions a sensitive word (password, otp, token, secret, credential, salt, hash, ...) has every quoted literal
        masked, and so does the parameter line that follows it;
      * a parameter line whose statement was never seen for that pid (cannot be shown to be harmless) is masked entirely;
      * in any other parameter line, bcrypt hashes, JWTs and values longer than 80 characters are masked;
      * continuation lines (no prefix) of a multi-line statement have their quoted literals masked.
    """
    PREFIX = re.compile(r'\[(\d+)\]')
    STATEMENT = re.compile(r'LOG:\s+(?:statement|execute [^:]*|bind [^:]*):\s*(.*)', re.S)
    SENSITIVE = re.compile(r'(?i)(password|passwd|pwd|otp|token|secret|credential|salt|hash|api_?key|\bpin\b|card|cvv)')
    LITERAL = re.compile(r"'(?:[^']|'')*'")
    BCRYPT = re.compile(r'\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}')
    JWT = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*')
    PARAMS = re.compile(r'(DETAIL:\s+parameters:)(.*)', re.S)

    def __init__(self):
        self.sensitive = {}                         # pid -> was the last statement of this connection sensitive?

    def mask_literals(self, text):
        return self.LITERAL.sub("'<redacted>'", text)

    def mask_values(self, text):
        text = self.JWT.sub('<jwt>', self.BCRYPT.sub('<bcrypt>', text))
        return self.LITERAL.sub(lambda m: "'<redacted>'" if len(m.group(0)) > 80 else m.group(0), text)

    def redact(self, line):
        pid = self.PREFIX.search(line[:80])
        pid = pid.group(1) if pid else None
        params = self.PARAMS.search(line)
        if params:
            if pid is None or self.sensitive.get(pid, True):         # unknown or sensitive statement: fail closed
                return line[:params.start(2)] + ' <redacted: sensitive or unattributed statement>'
            return line[:params.start(2)] + self.mask_values(params.group(2))
        statement = self.STATEMENT.search(line)
        if statement:
            flag = bool(self.SENSITIVE.search(statement.group(1)))
            if pid is not None:
                self.sensitive[pid] = flag
            body = self.mask_literals(statement.group(1)) if flag else self.mask_values(statement.group(1))
            return line[:statement.start(1)] + body
        if pid is None:                                              # continuation line of a multi-line statement
            return self.mask_literals(line)
        return self.mask_values(line)


PG_PODS = ('postgresdb-', 'keycloak-db-')


def extra_line(line):
    """Redact first (real credentials must not survive in any value), then apply the key-based scrub to JSON bodies."""
    text = redact_text(line)
    try:
        return json.dumps(v7.scrub(json.loads(text)))
    except ValueError:
        return text


def export_extra(loki, start, end, out, check=None, streams=None, limit=400, span_seconds=60, cap=None):
    """Best-effort export of the optional streams into <out>/extra/. A failure is recorded, never raised."""
    cap = EXTRA_ROW_CAP if cap is None else cap
    a, b = int(Decimal(str(start)) * 10 ** 9), int(Decimal(str(end)) * 10 ** 9)
    folder = Path(out) / 'extra'
    folder.mkdir(exist_ok=True, mode=0o700)
    audit = {}
    for name, selector in (EXTRA_STREAMS if streams is None else streams).items():
        target, partial = folder / (name + '.jsonl.gz'), folder / (name + '.jsonl.gz.partial')
        count = 0
        pg = PgRedactor()                               # one state per stream: rows arrive in time order
        try:
            def fetch(left, right, page):
                if check:
                    check()
                return exporter.query(loki, selector, left, right, page)
            with gzip.open(partial, 'wt') as file:
                cur = a
                while cur < b and count < cap:
                    stop = min(b, cur + int(span_seconds * 10 ** 9))
                    for row in exporter.interval(fetch, cur, stop, limit):
                        raw = row['line']
                        if (row['labels'] or {}).get('pod', '').startswith(PG_PODS):
                            raw = pg.redact(raw)
                        file.write(json.dumps(dict(ts_ns=row['ts_ns'], labels=v7.scrub(row['labels'] or {}),
                                                   line=extra_line(raw))) + '\n')
                        count += 1
                    cur = stop
            partial.replace(target)
            audit[name] = dict(rows=count, truncated=count >= cap, sha256=hashlib.sha256(target.read_bytes()).hexdigest())
        except Exception as error:                       # optional stream: record, never fail the chunk
            audit[name] = dict(rows=count, error=type(error).__name__)
            if partial.exists():
                partial.unlink()
            if type(error).__name__ in ('RunnerStopped', 'OutageExpired'):
                raise
    (Path(out) / 'export-audit-extra.json').write_text(json.dumps(audit, indent=2))
    return audit


def safe_export_v8(loki, start, end, out, check=None):
    with patch.object(v7, 'scrub', scrub_v8):
        audit = v7.safe_export(loki, start, end, out, check)
    return dict(audit, extra_streams=export_extra(loki, start, end, out, check))


def inventory_reasons(inv):
    share = (inv.get('identity_share_of_sent_requests') or {}).get('opa')
    if share is None or share < IDENTITY_MIN_SHARE:
        return ['opa_identity_attribution_below_80pct']
    return []


class Campaign(v7.Campaign):
    def __init__(self, background, config, out, clock=v7.time, snapshot=None, export=safe_export_v8):
        super().__init__(background, config, out, clock, snapshot, export)

    def runtime(self, target, compare=None):
        cmd = [sys.executable, str(ROOT / 'tests/collection_runtime_v8.py'), '--out', str(target)]
        if compare:
            cmd += ['--compare', str(compare)]
        else:
            cmd += ['--dump-dir', str(Path(target).parent / 'policies')]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if result.returncode:
            if Path(target).exists():
                raise RuntimeError('Runtime snapshot mismatch')
            if any(word in result.stderr for word in ('CalledProcessError', 'TimeoutExpired', 'ConnectionError')):
                raise ServiceUnavailable('kubectl unavailable')
            raise RuntimeError('Runtime snapshot failed')
        if not json.loads(Path(target).read_text())['passed']:
            raise RuntimeError('Runtime snapshot failed')

    def take_export(self, start, end, raw):
        attempt = 0

        def action():
            nonlocal attempt
            attempt += 1
            if shutil.disk_usage(self.out).free < MIN_FREE_GB * 2 ** 30:
                raise ServiceUnavailable('Not enough free disk for another export')
            candidate = raw.with_name(raw.name + f'-attempt-{attempt:04d}')
            if self.export is safe_export_v8:
                audit = self.export(self.config['loki'], start - 180, end, candidate, check=self.tick)
            else:
                audit = self.export(self.config['loki'], start - 180, end, candidate)
            if audit.get('passed') is not True:
                raise ServiceUnavailable('Incomplete Loki export')
            candidate.rename(raw)
            return audit
        return self.outages.run('loki', action)

    def run(self, count, seconds, resumed=None):
        started_bg = False
        first = resumed['next_number'] if resumed else 1
        consecutive = resumed.get('consecutive_invalid', 0) if resumed else 0
        stopped_reason = None
        try:
            with (self.out / 'chunks.jsonl').open('x') as ledger:
                ledger.flush()
                os.fsync(ledger.fileno())
            if hasattr(self.bg, 'start_monitor'):
                self.bg.start_monitor()
            if resumed:
                with (self.out / 'continuation.json').open('x') as file:
                    json.dump(resumed, file, indent=2)
                    file.flush()
                    os.fsync(file.fileno())
                for recovered in resumed['recovered_chunks']:
                    append(self.out / 'chunks.jsonl', recovered)
                    self.entries.append(recovered)
            if consecutive >= 3:
                stopped_reason = 'three_consecutive_invalid_chunks'
                raise RunnerStopped(stopped_reason)
            for number in range(first, first + count):
                self.tick()
                # The suffix stays `-campaign-v7` on purpose: continuation()/merge() (resume after a runner death, which already
                # happened once) recognise chunk folders by this name. The campaign directory and chunks.jsonl identify v8.
                cid = f'c{number:04d}-campaign-v7'
                folder = self.out / cid
                folder.mkdir(mode=0o700)
                start = self.clock.time()
                deadline = self.clock.monotonic() + seconds
                with (folder / 'chunk-start.json').open('x') as file:
                    json.dump(dict(chunk_id=cid, t_start=start, planned_end=start + seconds), file)
                    file.flush()
                    os.fsync(file.fileno())
                if hasattr(self.bg, 'set_chunk'):
                    self.bg.set_chunk(cid)
                end = start
                reasons, cover, inv = [], {}, {}
                runtime_ok = complete = fatal = False
                try:
                    before_ok = False
                    try:
                        self.take_snapshot(folder / 'runtime-before.json')
                        before_ok = True
                    except (OutageExpired, RunnerStopped):
                        raise
                    except Exception as error:
                        reasons.append('before_snapshot_failed:' + type(error).__name__)
                    if not started_bg:
                        self.bg.start()
                        started_bg = True
                    self.wait(max(0, deadline - self.clock.monotonic()))
                    end = self.clock.time()
                    if before_ok:
                        try:
                            self.take_snapshot(folder / 'runtime-after.json', folder / 'runtime-before.json')
                            runtime_ok = True
                        except (OutageExpired, RunnerStopped):
                            raise
                        except Exception as error:
                            reasons.append('after_snapshot_failed:' + type(error).__name__)
                    self.wait(15)
                    self.take_export(start, end, self.out / 'raw' / cid)
                    complete = True
                    window = self.requests(start, end)
                    cover = coverage(self.out / 'raw' / cid, window)
                    try:
                        inv = dataset_inventory.inventory(self.out / 'raw' / cid,
                                                          {r['request_id'] for r in window if r.get('http_code')})
                        (self.out / 'raw' / cid / 'inventory.json').write_text(json.dumps(inv, indent=2))
                        reasons += inventory_reasons(inv)
                    except Exception as error:               # never persist messages; the chunk simply cannot prove its fields
                        reasons.append('inventory_failed:' + type(error).__name__)
                except (OutageExpired, RunnerStopped) as error:
                    reasons.append(type(error).__name__)
                    stopped_reason = self.outages.fatal_reason or 'signal_or_stop_requested'
                    fatal = True
                except Exception as error:
                    reasons.append('operation_failed:' + type(error).__name__)
                end = end if end > start else self.clock.time()
                sent = self.requests(start, end)
                reasons += qa(sent, start, end, [a.name for a in self.bg.actors], cover,
                              runtime_ok, complete, self.bg.stop.is_set())
                entry = dict(chunk_id=cid, t_start=start, t_end=end,
                             status='invalid' if reasons else 'valid', scenario_mix=MIX,
                             coverage=cover, requests=len(sent),
                             identity_share_of_sent_requests=inv.get('identity_share_of_sent_requests', {}),
                             requests_per_hour=dict(Counter(str(int((r['start'] - start) // 3600)) for r in sent)))
                if reasons:
                    entry['reason'] = sorted(set(reasons))
                append(self.out / 'chunks.jsonl', entry)
                self.entries.append(entry)
                with (folder / 'summary.json').open('x') as file:
                    json.dump(summary(self.entries), file, indent=2)
                print(json.dumps(dict(chunk_id=cid, status=entry['status'], requests=len(sent))), flush=True)
                consecutive = consecutive + 1 if reasons else 0
                if fatal:
                    raise RunnerStopped(stopped_reason)
                if consecutive >= 3:
                    stopped_reason = 'three_consecutive_invalid_chunks'
                    raise RunnerStopped(stopped_reason)
        finally:
            if stopped_reason is None and self.bg.stop.is_set():
                stopped_reason = self.outages.fatal_reason or 'signal_or_stop_requested'
            self.bg.close()
            result = dict(summary(self.entries), stop_reason=stopped_reason, consecutive_invalid_chunks=consecutive)
            with (self.out / 'chunks-summary.json').open('x') as file:
                json.dump(result, file, indent=2)
        return result
