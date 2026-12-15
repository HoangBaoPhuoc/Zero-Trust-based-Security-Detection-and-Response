#!/usr/bin/env python3
"""v8b hard-benign generator (env2, SUPPLEMENTARY data): legitimate behaviour that looks like BOLA on user-object features.

Runs ALONGSIDE the v8 background runner (separate BFF sessions and cookie jars; same 12 ordinary users). Every request
touches only the caller's OWN objects (own vehicle, reports the caller created itself) or non-object endpoints, so the
expected PDP verdict is `owner` (or `unknown` before the grant reaches the PDP) and never `foreign`.
See docs/CAMPAIGN-V8B-PLAN-DRAFT.md section 2.

  H1 multi_own_reports : read 3-8 distinct own mechanic reports within ~5 minutes
  H2 create_then_read  : create a report (contact_mechanic) then read it (a new user-object pair)
  H3 slow_drip_own     : one own-object read every 5-10 minutes for 1-2 hours
  H4 burst_own_mixed   : 5-15 req/min for 1-3 minutes over own vehicle, own reports and dashboard

  python3 tests/campaign_hardbenign_v8b.py run --out <new dir> [--windows plan.windows.json] [--hours 170]

Ledger: <out>/requests.jsonl (one row per request, verified_label=benign, scenario=H1..H4, episode_id, object),
        <out>/episodes.jsonl, <out>/state.json (own report ids per user), <out>/heartbeat.json.
"""
import argparse
import json
import os
import random
import signal
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_background_v7 as bg7

ACTORS = bg7.ACTORS
OWN_LIST = '/identity/api/v2/vehicle/vehicles'
MECHANICS = '/workshop/api/mechanic/'
CREATE = '/workshop/api/merchant/contact_mechanic'
REPORT = '/workshop/api/mechanic/mechanic_report?report_id=%s'
DASH = '/identity/api/v2/user/dashboard'
MECHANIC_API = 'http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report'
SESSION_SECONDS = 600          # same re-login cadence as the background runner
WINDOW_GUARD = (480, 1200)     # keep clear of an attack unit: [start-480, start+1200] (campaign_plan_v7 windows)
REPORT_CAP = 12


class Stop(Exception):
    pass


class HardBenign:
    def __init__(self, client, out, windows=(), seed=20261129, clock=time):
        self.client, self.out, self.clock = client, Path(out), clock
        self.windows = list(windows)
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.seed = seed
        self.state = {a: dict(vehicle=None, vin=None, reports=[]) for a in ACTORS}
        self.status = {a: 'starting' for a in ACTORS}
        self.counts = {}
        self.last_error = None
        self.login_at = {}
        self.episode_no = 0

    # ---------- bookkeeping ----------
    def _append(self, name, row):
        with self.lock:
            with (self.out / name).open('a') as f:
                f.write(json.dumps(row) + '\n')

    def _save_state(self):
        with self.lock:
            tmp = self.out / 'state.json.tmp'
            tmp.write_text(json.dumps(self.state, indent=2))
            tmp.replace(self.out / 'state.json')

    def heartbeat(self):
        with self.lock:
            tmp = self.out / 'heartbeat.json.tmp'
            tmp.write_text(json.dumps(dict(time=self.clock.time(), workers=self.status, counts=self.counts,
                                           last_error=self.last_error, stopping=self.stop.is_set())))
            tmp.replace(self.out / 'heartbeat.json')

    def sleep(self, seconds):
        if self.stop.wait(max(0.0, seconds)):
            raise Stop()

    def blocked(self, actor, now=None):
        now = self.clock.time() if now is None else now
        return any(w['actor'] == actor and w['start'] - WINDOW_GUARD[0] <= now <= w['start'] + WINDOW_GUARD[1]
                   for w in self.windows)

    # ---------- transport ----------
    def ensure_session(self, actor, force=False):
        if force or self.clock.time() - self.login_at.get(actor, 0) >= SESSION_SECONDS:
            self.client.login(actor)
            self.login_at[actor] = self.clock.time()

    def call(self, actor, method, path, scenario, episode, obj=None, payload=None, phase='hardbenign', allowed=(200,)):
        if self.stop.is_set():
            raise Stop()
        self.ensure_session(actor)
        code, body, row = self.client.request(actor, method, path, payload)
        if code == 401:      # session expired between checks: one fresh login, one retry
            self.ensure_session(actor, force=True)
            code, body, row = self.client.request(actor, method, path, payload)
        row.update(scenario=scenario, episode_id=episode, phase=phase, verified_label='benign',
                   object_kind=obj[0] if obj else None, object_id=obj[1] if obj else None, generator='hardbenign_v8b')
        self._append('requests.jsonl', row)
        with self.lock:
            self.counts[scenario] = self.counts.get(scenario, 0) + 1
        if code not in allowed:
            raise bg7.TemporaryFailure('HTTP %s' % code)
        return body

    # ---------- own objects ----------
    def refresh_own(self, actor, scenario='setup', episode=None):
        body = self.call(actor, 'GET', OWN_LIST, scenario, episode)
        vehicles = body if isinstance(body, list) else body.get('vehicles', []) if isinstance(body, dict) else []
        if len(vehicles) != 1 or not vehicles[0].get('uuid'):
            raise RuntimeError('Expected exactly one owned vehicle')
        st = self.state[actor]
        st['vehicle'], st['vin'] = str(vehicles[0]['uuid']), vehicles[0].get('vin')

    def own_objects(self, actor):
        st = self.state[actor]
        objs = [('vehicle', st['vehicle'])] if st['vehicle'] else []
        return objs + [('report', r) for r in st['reports']]

    def read(self, actor, obj, scenario, episode):
        path = ('/identity/api/v2/vehicle/%s/location' % quote(obj[1], safe='')) if obj[0] == 'vehicle' else REPORT % obj[1]
        return self.call(actor, 'GET', path, scenario, episode, obj=obj)

    def create_report(self, actor, scenario, episode):
        st = self.state[actor]
        mech = self.call(actor, 'GET', MECHANICS, scenario, episode)
        choices = mech.get('mechanics', []) if isinstance(mech, dict) else []
        if not choices or not choices[0].get('mechanic_code') or not st['vin']:
            raise RuntimeError('Mechanic discovery or own VIN unavailable')
        payload = dict(mechanic_code=self.rng(actor).choice(choices)['mechanic_code'], vin=st['vin'],
                       problem_details='Kiem tra bao duong dinh ky', mechanic_api=MECHANIC_API,
                       repeat_request_if_failed=False, number_of_repeats=1)
        body = self.call(actor, 'POST', CREATE, scenario, episode, payload=payload)
        rid = (body.get('response_from_mechanic_api') or {}).get('id') if isinstance(body, dict) else None
        if not isinstance(rid, int) or isinstance(rid, bool) or rid <= 0:
            raise RuntimeError('Created report id missing')
        st['reports'].append(str(rid))
        self._save_state()
        return ('report', str(rid))

    # ---------- behaviours ----------
    def h1(self, actor, ep):
        rng = self.rng(actor)
        reports = self.state[actor]['reports']
        picks = rng.sample(reports, rng.randint(3, min(8, len(reports))))
        for i, rid in enumerate(picks):
            if i:
                self.sleep(rng.uniform(5, 40))
            self.read(actor, ('report', rid), 'H1_multi_own_reports', ep)

    def h2(self, actor, ep):
        rng = self.rng(actor)
        obj = self.create_report(actor, 'H2_create_then_read', ep)
        self.sleep(rng.uniform(2, 10))
        self.read(actor, obj, 'H2_create_then_read', ep)
        if rng.random() < 0.5:
            self.sleep(rng.uniform(20, 90))
            self.read(actor, obj, 'H2_create_then_read', ep)

    def h3(self, actor, ep):
        rng = self.rng(actor)
        end = self.clock.time() + rng.uniform(3600, 7200)
        while self.clock.time() < end:
            if self.blocked(actor):
                return
            self.read(actor, rng.choice(self.own_objects(actor)), 'H3_slow_drip_own', ep)
            self.sleep(rng.uniform(300, 600))

    def h4(self, actor, ep):
        rng = self.rng(actor)
        rate = rng.uniform(5, 15)
        end = self.clock.time() + rng.uniform(60, 180)
        while self.clock.time() < end:
            if rng.random() < 0.2:
                self.call(actor, 'GET', DASH, 'H4_burst_own_mixed', ep)
            else:
                self.read(actor, rng.choice(self.own_objects(actor)), 'H4_burst_own_mixed', ep)
            self.sleep(rng.expovariate(rate / 60.0))

    def choose(self, actor):
        rng = self.rng(actor)
        n = len(self.state[actor]['reports'])
        if n < 3:
            return 'H2'
        weights = dict(H1=0.35, H2=0.20 if n < REPORT_CAP else 0.05, H3=0.12, H4=0.33)
        r, acc = rng.random() * sum(weights.values()), 0.0
        for k, w in weights.items():
            acc += w
            if r <= acc:
                return k
        return 'H4'

    def rng(self, actor):
        return self._rngs[actor]

    # ---------- worker ----------
    def worker(self, actor):
        self.status[actor] = 'running'
        backoff = 60
        ready = False
        try:
            # Stagger start so 12 logins do not land together.
            self.sleep(self.rng(actor).uniform(0, 300))
            while not self.stop.is_set():
                try:
                    if self.blocked(actor):
                        self.status[actor] = 'paused_attack_window'
                        self.sleep(60)
                        continue
                    self.status[actor] = 'running'
                    if not ready:
                        self.refresh_own(actor)
                        ready = True
                    kind = self.choose(actor)
                    with self.lock:
                        self.episode_no += 1
                        ep = 'HB%06d' % self.episode_no
                    started = self.clock.time()
                    getattr(self, kind.lower())(actor, ep)
                    self._append('episodes.jsonl', dict(episode_id=ep, actor=actor, behaviour=kind, start=started,
                                                         end=self.clock.time(), status='completed'))
                    backoff = 60
                    self.sleep(self.rng(actor).uniform(1200, 2400))
                except Stop:
                    raise
                except Exception as error:
                    with self.lock:
                        self.last_error = dict(actor=actor, time=self.clock.time(), reason=type(error).__name__,
                                               detail=str(error)[:120])
                    self._append('errors.jsonl', self.last_error)
                    self.status[actor] = 'backoff'
                    ready = False
                    self.login_at.pop(actor, None)
                    self.sleep(backoff)
                    backoff = min(backoff * 2, 900)
        except Stop:
            pass
        finally:
            self.status[actor] = 'stopped'

    def run(self, hours):
        self._rngs = {a: random.Random(self.seed + i) for i, a in enumerate(ACTORS)}
        state_file = self.out / 'state.json'
        if state_file.exists():
            self.state.update(json.loads(state_file.read_text()))
        threads = [threading.Thread(target=self.worker, args=(a,), name='hb-' + a, daemon=True) for a in ACTORS]
        for t in threads:
            t.start()
        deadline = self.clock.time() + hours * 3600
        while not self.stop.is_set() and self.clock.time() < deadline:
            self.heartbeat()
            self.stop.wait(30)
        self.stop.set()
        for t in threads:
            t.join(timeout=60)
        self.heartbeat()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='command', required=True)
    r = sub.add_parser('run')
    r.add_argument('--out', type=Path, required=True)
    r.add_argument('--windows', type=Path, help='attack measurement windows (campaign_plan_v7 *.windows.json)')
    r.add_argument('--hours', type=float, default=170)
    r.add_argument('--seed', type=int, default=20261129)
    r.add_argument('--resume', action='store_true', help='reuse an existing --out (keeps state.json and appends)')
    a = p.parse_args()
    if a.out.exists() and not a.resume:
        p.error('Preserve previous output (or pass --resume)')
    a.out.mkdir(parents=True, exist_ok=True, mode=0o700)
    windows = json.loads(a.windows.read_text()) if a.windows else []
    os.environ.setdefault('CRAPI_PILOT_PASSWORD', 'Test1234!')
    with tempfile.TemporaryDirectory(prefix='hardbenign-') as private:
        client = bg7.Client(bg7.default_config(), private)
        hb = HardBenign(client, a.out, windows, seed=a.seed)

        def stop(*_):
            hb.stop.set()
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        hb.run(a.hours)


if __name__ == '__main__':
    main()
