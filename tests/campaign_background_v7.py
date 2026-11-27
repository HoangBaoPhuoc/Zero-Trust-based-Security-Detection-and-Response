#!/usr/bin/env python3
"""Continuous ordinary-user background. Live traffic requires the run command."""
import argparse
from collections import Counter, deque
import errno
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import math
import os
from pathlib import Path
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote
from urllib.error import HTTPError, URLError
from urllib.request import urlopen
import uuid

if __name__ == '__main__':
    sys.modules['campaign_background_v7'] = sys.modules[__name__]

ROOT = Path(__file__).resolve().parents[1]
ACTORS = tuple(f'victim{i:02d}' for i in range(1, 13))
MIX = ['load', 'n1_hard_benign', 'n2_noise', 'n3_benign_anomaly']
# n3: the OWNER reads its own vehicle at the pace an attack uses (burst 2 s / slow 60 s). Legitimate, unusual rate:
# measures false positives of rate-based rules. Once per N3_EVERY steps; burst and slow alternate.
N3_EVERY, N3_READS, N3_PACE = 60, 4, {'burst': 2, 'slow': 60}
OWN = '/identity/api/v2/vehicle/vehicles'
POSTS = '/community/api/v2/community/posts'


def append(path, row):
    with Path(path).open('a') as file:
        file.write(json.dumps(row, sort_keys=True) + '\n')
        file.flush()
        os.fsync(file.fileno())


def atomic_json(path, value):
    """Atomic replacement only for mutable operational status (never ledgers)."""
    path = Path(path)
    temporary = path.with_name(path.name+'.tmp')
    with temporary.open('w') as file:
        json.dump(value, file, sort_keys=True)
        file.flush()
        os.fsync(file.fileno())
    temporary.replace(path)


class TemporaryFailure(RuntimeError):
    pass


class ServiceUnavailable(TemporaryFailure):
    def __init__(self, message, service=None):
        super().__init__(message)
        self.service = service


class OutageExpired(RuntimeError):
    pass


class RunnerStopped(RuntimeError):
    pass


def unavailable(error):
    if isinstance(error, HTTPError):
        return error.code in (408, 429, 500, 502, 503, 504)
    if isinstance(error, (ServiceUnavailable, ConnectionError, TimeoutError, URLError, subprocess.TimeoutExpired)):
        return True
    return isinstance(error, OSError) and error.errno in (
        errno.ECONNREFUSED, errno.ECONNRESET, errno.ETIMEDOUT, errno.ENETUNREACH, errno.EHOSTUNREACH)


class Outages:
    """Per-service, monotonic outage budgets shared across all retries."""
    def __init__(self, out, stop, clock=time, wait=None, limit=1800):
        self.out, self.stop, self.clock = Path(out), stop, clock
        self.wait = wait or clock.sleep
        self.limit = limit
        self.active = {}
        self.lock = threading.RLock()
        self.fatal_reason = None

    def note(self, service, error, started=None):
        with self.lock:
            if service not in self.active:
                self.active[service] = self.clock.monotonic() if started is None else started
                append(self.out/'outages.jsonl', dict(event='start', service=service,
                       time=self.clock.time(), reason=type(error).__name__,
                       outage_started=self.clock.time()-(self.clock.monotonic()-self.active[service])))
            self.check()

    def check(self):
        with self.lock:
            if self.fatal_reason:
                raise OutageExpired(self.fatal_reason)
            for service, started in self.active.items():
                if self.clock.monotonic()-started >= self.limit:
                    self.fatal_reason = 'outage_budget_exhausted:'+service
                    append(self.out/'outages.jsonl', dict(event='expired', service=service,
                           time=self.clock.time(), duration_seconds=self.clock.monotonic()-started))
                    self.stop.set()
                    raise OutageExpired(self.fatal_reason)

    def run(self, service, action):
        attempt = 0
        while True:
            self.check()
            if self.stop.is_set():
                raise RunnerStopped('Runner stopping')
            attempted_at = self.clock.monotonic()
            try:
                result = action()
            except Exception as error:
                if not unavailable(error):
                    raise
                attempt += 1
                with self.lock:
                    self.note(service, error, started=attempted_at)
                    remaining = self.limit-(self.clock.monotonic()-self.active[service])
                    delay = min(5*2**min(attempt-1, 4), 60, remaining)
                    append(self.out/'outages.jsonl', dict(event='retry', service=service,
                           time=self.clock.time(), attempt=attempt, delay_seconds=delay,
                           reason=type(error).__name__))
                self.wait(delay)
            else:
                self.check()
                with self.lock:
                    started = self.active.pop(service, None)
                    if started is not None:
                        append(self.out/'outages.jsonl', dict(event='recovered', service=service,
                               time=self.clock.time(), duration_seconds=self.clock.monotonic()-started))
                return result


def positive(value):
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError('Expected finite positive number')
    return value


def own_delay(rng):
    # Rolling deadlines, not one random offset per hour (which permits 2h gaps).
    return rng.uniform(2400, 3000)


def default_config():
    ca = ROOT/'deploy/vendor/device-ca'
    return dict(base=os.environ.get('BFF_URL', 'https://crapi.ztlab.local:18444'),
                resolve=os.environ.get('CRAPI_RESOLVE', 'crapi.ztlab.local:18444:127.0.0.1'),
                ca=os.environ.get('CRAPI_CA_CERT', str(ca/'device-ca.crt')),
                cert=os.environ.get('CRAPI_CLIENT_CERT', str(ca/'issued/test-compliant/device.crt')),
                key=os.environ.get('CRAPI_CLIENT_KEY', str(ca/'issued/test-compliant/device.key')),
                user_agent='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/122.0 Safari/537.36',
                loki=os.environ.get('LOKI_URL', 'http://localhost:13100'))


class Client:
    """Independent transport; no inherited request or isolation checks."""
    def __init__(self, config, private, clock=time):
        self.config = dict(config, jars={a: str(Path(private)/(a+'.cookies')) for a in ACTORS})
        self.clock = clock

    def setup_allowed(self, actor, now):
        # Include bounded login/audit and a full five-minute feature washout.
        for window in self.config.get('measurement_windows', []):
            if window['actor'] == actor and now < window['end'] and now+480 > window['start']:
                return False
        return True

    def login(self, actor):
        from pair_session_collector import PairSessionClient
        from thesis_collection_v5 import verify_login
        started = self.clock.time()
        # Reuse the released login verbatim, without constructing its collector.
        os.environ.setdefault('CRAPI_PILOT_PASSWORD', 'Test1234!')
        try:
            PairSessionClient.login(self, actor)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            raise ServiceUnavailable('Login service unavailable') from error
        try:
            return verify_login(self.config, actor, actor+'@ztlab.local', started)
        except Exception as error:
            if unavailable(error):
                raise ServiceUnavailable('Login audit unavailable', service='loki') from error
            raise

    def probe_loki(self):
        with urlopen(self.config['loki'].rstrip('/')+'/ready', timeout=8) as response:
            if response.status != 200:
                raise ServiceUnavailable('Loki not ready', service='loki')

    def request(self, actor, method, path, payload=None):
        c = self.config
        rid = str(uuid.uuid4())
        row = dict(request_id=rid, actor=actor, method=method, path=path,
                   start=self.clock.time(), verified_label='benign')
        cmd = ['curl', '--silent', '--show-error', '--max-time', '30',
               '--cacert', c['ca'], '--cert', c['cert'], '--key', c['key'],
               '--resolve', c['resolve'], '--cookie', c['jars'][actor],
               '--user-agent', c['user_agent'], '--header', 'x-request-id: '+rid,
               '--header', 'x-correlation-id: '+rid, '--request', method,
               '--write-out', '\n%{http_code}', c['base']+path]
        if payload is not None:
            cmd += ['--header', 'Content-Type: application/json', '--data-binary', '@-']
        try:
            result = subprocess.run(cmd, input=json.dumps(payload) if payload is not None else None,
                                    capture_output=True, text=True, timeout=35)
            raw, _, status = result.stdout.rpartition('\n')
            code = int(status) if status.isdigit() and not result.returncode else 0
            try:
                body = json.loads(raw)
            except ValueError:
                body = None
        except (subprocess.TimeoutExpired, OSError):
            code, body = 0, None
        row.update(end=self.clock.time(), http_code=code)
        return code, body, row


class Actor:
    def __init__(self, name, client, record, rng, clock=time):
        self.name, self.client, self.record, self.rng, self.clock = name, client, record, rng, clock
        self.login_due = self.own_due = 0
        self.posts, self.vehicles, self.fresh = [], [], []
        self.cycle = 0
        self.ready = False
        self.session_setup_started = None

    def call(self, method, path, scenario='load', payload=None, setup=False, allowed=(200,)):
        code, body, row = self.client.request(self.name, method, path, payload)
        row.update(scenario=scenario, phase='setup' if setup else 'background',
                   session_setup_started=self.session_setup_started)
        self.record(row)
        if code not in allowed:
            if code in (0, 502, 503, 504):
                raise ServiceUnavailable(f'HTTP {code}')
            if code == 401 or code >= 500:
                raise TemporaryFailure(f'HTTP {code}')
            raise RuntimeError(f'{self.name}: unexpected HTTP {code}')
        return code, body

    def step(self):
        now = self.clock.monotonic()
        if self.session_setup_started is not None and self.clock.time()-self.session_setup_started > 720:
            raise RuntimeError('No safe relogin slot within session budget')
        setup_allowed = getattr(self.client, 'setup_allowed', lambda actor, now: True)
        if now >= self.login_due and setup_allowed(self.name, self.clock.time()):
            self.session_setup_started = self.clock.time()
            self.client.login(self.name)
            # Reserve 5 minutes for bounded login/audit work, safely under 15m.
            self.login_due = now + 600
        if self.session_setup_started is None:
            raise RuntimeError('Initial login overlaps declared measurement window')
        if self.clock.monotonic() >= self.own_due:
            _, body = self.call('GET', OWN, setup=not self.ready)
            vehicles = body if isinstance(body, list) else body.get('vehicles', []) if isinstance(body, dict) else []
            self.vehicles = [str(v['uuid']) for v in vehicles if isinstance(v, dict) and v.get('uuid')]
            if len(self.vehicles) != 1:
                raise RuntimeError('Expected exactly one owned vehicle')
            self.own_due = self.clock.monotonic() + own_delay(self.rng)
        if not self.ready:
            for attempt in range(3):
                code, body = self.call('GET', POSTS+'/recent?limit=10', setup=True, allowed=(200, 401))
                if code == 200:
                    break
                if attempt == 2:
                    raise TemporaryFailure('Persistent community 401 during setup')
                self.clock.sleep(5)
            self._posts(body)
            self.ready = True
            return
        self.cycle += 1
        slot = self.cycle % 12
        if slot in (1, 5, 9):
            _, body = self.call('GET', POSTS+'/recent?limit=10')
            self._posts(body)
        elif slot in (2, 6, 10):
            self.call('GET', POSTS+'/'+quote(self.rng.choice(self.posts), safe=''))
        elif slot == 3:
            _, body = self.call('POST', POSTS, 'n1_hard_benign',
                                {'title': 'Routine maintenance', 'content': 'Scheduled vehicle maintenance notes'}, allowed=(200, 201))
            pid = body.get('id') if isinstance(body, dict) else None
            if not isinstance(pid, (str, int)) or not str(pid):
                raise RuntimeError('New own post ID missing')
            self.fresh = [str(pid)]
        elif slot == 4:
            if not self.fresh:
                raise RuntimeError('New own object unavailable')
            self.call('GET', POSTS+'/'+quote(self.fresh[0], safe=''), 'n1_hard_benign')
        elif slot == 7:
            self.call('GET', '/identity/api/v2/vehicle/'+quote(self.vehicles[0], safe='')+'/location', 'n1_hard_benign')
        elif slot == 8:
            # Predefined client retry noise on public objects; never probes foreign private IDs.
            path = POSTS+'/'+quote(self.rng.choice(self.posts), safe='')
            for _ in range(self.rng.randint(3, 5)):
                self.call('GET', path, 'n2_noise')
                self.clock.sleep(self.rng.uniform(.5, 2))
        elif slot == 11 and self.cycle % N3_EVERY == 11:
            kind = 'burst' if (self.cycle // N3_EVERY) % 2 == 0 else 'slow'
            path = '/identity/api/v2/vehicle/'+quote(self.vehicles[0], safe='')+'/location'
            for i in range(N3_READS):
                if i:
                    self.clock.sleep(N3_PACE[kind])
                self.call('GET', path, 'n3_benign_anomaly')
        else:
            self.call('GET', '/identity/api/v2/user/dashboard')

    def _posts(self, body):
        posts = body.get('posts', []) if isinstance(body, dict) else []
        self.posts = [str(p['id']) for p in posts if isinstance(p, dict) and isinstance(p.get('id'), (str, int))]
        if not self.posts:
            raise RuntimeError('No public post objects')


class Background:
    def __init__(self, client, out, actors=ACTORS, seed=23520414, clock=time, wait=None):
        self.clock, self.out = clock, Path(out)
        self.stop = threading.Event()
        self.error = None
        self.lock = threading.RLock()
        self.wait = wait or (self.stop.wait if clock is time else clock.sleep)
        self.outages = Outages(out, self.stop, clock, self.wait)
        self.actors = [Actor(a, client, self.record, random.Random(seed+i), clock) for i, a in enumerate(actors)]
        self.pool = None
        self.monitor = None
        self.current_chunk = None
        self.generation = 0
        self.states = {a.name: 'starting' for a in self.actors}
        self.recent_requests = deque()
        self.last_heartbeat = float('-inf')
        self.run_started = clock.time()
        self.hourly_counts = Counter()

    def record(self, row):
        with self.lock:
            append(self.out/'background.jsonl', row)
            self.recent_requests.append(row['start'])
            self.hourly_counts[str(int((row['start']-self.run_started)//3600))] += 1

    def set_chunk(self, chunk):
        with self.lock:
            self.current_chunk = chunk
            self.generation += 1
        self.heartbeat(force=True)

    def heartbeat(self, force=False):
        with self.lock:
            now = self.clock.time()
            if not force and self.clock.monotonic()-self.last_heartbeat < 30:
                return
            # Completion order can differ from request start order across workers.
            self.recent_requests = deque(t for t in self.recent_requests if t >= now-3600)
            atomic_json(self.out/'heartbeat.json', dict(time=now, current_chunk=self.current_chunk,
                        requests_last_hour=len(self.recent_requests), requests_per_hour=dict(self.hourly_counts),
                        workers_alive=sum(s in ('running', 'restarting') for s in self.states.values()),
                        workers=dict(self.states), last_error=self.error,
                        stopping=self.stop.is_set(), fatal_reason=self.outages.fatal_reason))
            self.last_heartbeat = self.clock.monotonic()

    def _monitor(self):
        while not self.stop.is_set():
            self.heartbeat()
            try:
                self.outages.check()
            except OutageExpired:
                break
            self.stop.wait(1)
        self.heartbeat(force=True)

    def _probe(self, actor):
        # Reachability probe is logged like all other API calls, including failures.
        actor.call('GET', '/identity/api/v2/user/dashboard', setup=True,
                   allowed=tuple(code for code in range(100, 600) if code not in (502, 503, 504)))

    def worker(self, actor):
        failures = 0
        paused_generation = None
        with self.lock:
            self.states[actor.name] = 'running'
        try:
            while not self.stop.is_set():
                if paused_generation is not None:
                    if paused_generation == self.generation:
                        self.wait(1)
                        continue
                    paused_generation = None
                    failures = 0
                    with self.lock:
                        append(self.out/'restarts.jsonl', dict(actor=actor.name, time=self.clock.time(),
                               reason='next_chunk_after_pause', attempt=0, chunk_id=self.current_chunk,
                               backoff_seconds=0))
                    actor.login_due = actor.own_due = 0
                    actor.session_setup_started = None
                    actor.ready = False
                try:
                    with self.lock:
                        self.states[actor.name] = 'running'
                    started = self.clock.monotonic()
                    actor.step()
                    if self.clock.monotonic()-started > 180:
                        raise TemporaryFailure('Actor scheduling budget exceeded')
                    failures = 0
                    self.wait(actor.rng.uniform(8, 12))
                except Exception as error:
                    with self.lock:
                        # Exception messages may contain command output or credentials.
                        self.error = dict(actor=actor.name, time=self.clock.time(), reason=type(error).__name__)
                    if self.stop.is_set():
                        break
                    if unavailable(error):
                        service = getattr(error, 'service', None) or 'bff:'+actor.name
                        self.outages.note(service, error, started=started)
                        probe = actor.client.probe_loki if service == 'loki' else lambda: self._probe(actor)
                        self.outages.run(service, probe)
                    transient = isinstance(error, TemporaryFailure) or unavailable(error)
                    if not transient or failures >= 3:
                        paused_generation = self.generation
                        with self.lock:
                            self.states[actor.name] = 'paused_until_next_chunk'
                        continue
                    failures += 1
                    with self.lock:
                        self.states[actor.name] = 'restarting'
                        append(self.out/'restarts.jsonl', dict(actor=actor.name, time=self.clock.time(),
                               reason=type(error).__name__, attempt=failures,
                               chunk_id=self.current_chunk, backoff_seconds=5*2**(failures-1)))
                    self.wait(5*2**(failures-1))
                    # Fresh verified session, own-list and community setup; never replay a POST.
                    actor.login_due = actor.own_due = 0
                    actor.session_setup_started = None
                    actor.ready = False
        except (OutageExpired, RunnerStopped):
            pass
        except Exception as error:
            with self.lock:
                self.error = dict(actor=actor.name, time=self.clock.time(), reason=type(error).__name__)
        finally:
            with self.lock:
                self.states[actor.name] = 'stopped'

    def start_monitor(self):
        if self.monitor is None:
            self.monitor = threading.Thread(target=self._monitor, name='campaign-heartbeat', daemon=True)
            self.monitor.start()

    def start(self):
        self.pool = ThreadPoolExecutor(max_workers=len(self.actors))
        for actor in self.actors:
            self.pool.submit(self.worker, actor)
        self.start_monitor()

    def close(self):
        self.stop.set()
        if self.pool:
            self.pool.shutdown(wait=True)
        if self.monitor:
            self.monitor.join()
        self.heartbeat(force=True)


def plan(hours, chunk_hours, seed=23520414):
    n = math.ceil(hours/chunk_hours)
    # Balanced chunks avoid a final fragment shorter than 6h for full runs.
    duration = hours/n
    if hours >= 6 and not 6 <= duration <= 8:
        raise ValueError('Cannot partition requested hours into 6–8h chunks')
    samples = {}
    for i, actor in enumerate(ACTORS):
        rng = random.Random(seed+i)
        samples[actor] = [round(own_delay(rng), 2) for _ in range(3)]
    return dict(hours=hours, chunks=n, chunk_hours=duration, scenario_mix=MIX,
                own_list_first='setup, then rolling random deadlines',
                own_list_interval_samples_seconds=samples,
                own_list_max_gap_seconds=3600, login_interval_seconds=600,
                request_gap_seconds=[8, 12], seed=seed)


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
    resumed = None
    if a.continue_from:
        from campaign_chunks_v7 import continuation
        resumed = continuation(a.continue_from, time.time())
    if resumed:
        description['continuation'] = resumed
    if a.dry_run:
        print(json.dumps(description, indent=2))
        return
    if a.hours < 6:
        p.error('Production chunks require at least 6h; short smoke uses the Python API after explicit permission')
    if a.out.exists():
        p.error('Preserve previous output')
    if a.continue_from and a.out.resolve().is_relative_to(a.continue_from.resolve()):
        p.error('Continuation output must be outside the old run directory')
    with open('/tmp/ztlab-campaign-bg.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if a.continue_from:
            # Re-read under the singleton lock: the previous process may just have exited.
            resumed = continuation(a.continue_from, time.time())
            description['continuation'] = resumed
        a.out.mkdir(parents=True, mode=0o700)
        (a.out/'plan.json').write_text(json.dumps(description, indent=2))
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
            from campaign_chunks_v7 import Campaign
            Campaign(bg, config, a.out).run(description['chunks'], description['chunk_hours']*3600, resumed=resumed)


if __name__ == '__main__':
    main()
