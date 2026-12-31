#!/usr/bin/env python3
"""H7 hard-benign generator: H1-H5 (12 ordinary users) PLUS H6_shared_mechanic (real crapi-mechanic user `merchant01`
legitimately reading customer mechanic reports after creation/access).

Proves why hard `rule history` (pair_new & new_obj_popularity >= 1) fails on shared cross-owner access while Pure ML
can distinguish legitimate delegated/mechanic reads from unauthorized BOLA.

  python3 tests/campaign_hardbenign_h7.py run --out <new dir> [--windows plan.windows.json] [--hours 30]
"""
import random
import threading
import time

import campaign_hardbenign_h5 as h5
import campaign_hardbenign_v8b as base

SHARED_ACTOR = 'merchant01'
H6_SHARED = 'H6_shared_mechanic'


class HardBenignH7(h5.DelayedRead):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.status[SHARED_ACTOR] = 'starting'
        self._shared_seen = set()
        # bg7.Client only populates jars for victim01..12; add merchant01 cookie jar next to them.
        jars = self.client.config.setdefault('jars', {})
        if SHARED_ACTOR not in jars and jars:
            jar_dir = base.Path(next(iter(jars.values()))).parent
            jars[SHARED_ACTOR] = str(jar_dir / f'{SHARED_ACTOR}.cookies')

    def ensure_session(self, actor, force=False):
        if actor != SHARED_ACTOR:
            return super().ensure_session(actor, force=force)
        if force or self.clock.time() - self.login_at.get(actor, 0) >= base.SESSION_SECONDS:
            # bg7.Client.login() calls ordinary_login() which rejects crapi-mechanic role.
            # Perform the exact same real OIDC/PKCE BFF login via PairSessionClient and check session cookie.
            import http.cookiejar
            from pair_session_collector import PairSessionClient
            PairSessionClient.login(self.client, actor)
            jar = http.cookiejar.MozillaCookieJar(self.client.config['jars'][actor])
            jar.load(ignore_discard=True, ignore_expires=True)
            if not any(c.name == 'ztlab_bff_session' for c in jar):
                raise RuntimeError('merchant01 login succeeded without ztlab_bff_session cookie')
            self.login_at[actor] = self.clock.time()

    def _customer_reports(self):
        with self.lock:
            out = []
            for a in base.ACTORS:
                for rid in self.state.get(a, {}).get('reports', []):
                    out.append((a, str(rid)))
            return out

    def mechanic_worker(self):
        """Real crapi-mechanic user (`merchant01`) periodically reviews customer reports legitimately."""
        rng = random.Random(self.seed + 777)
        self.status[SHARED_ACTOR] = 'running'
        backoff = 60
        try:
            self.sleep(rng.uniform(120, 300))
            while not self.stop.is_set():
                try:
                    self.status[SHARED_ACTOR] = 'running'
                    # Normal mechanic activity (dashboard + mechanic list)
                    with self.lock:
                        self.episode_no += 1
                        ep = 'HB%06d' % self.episode_no
                    started = self.clock.time()
                    self.call(SHARED_ACTOR, 'GET', base.DASH, H6_SHARED + '_dash', ep)
                    self.call(SHARED_ACTOR, 'GET', base.MECHANICS, H6_SHARED + '_list', ep)

                    # Pick 1-3 customer reports (preferring ones not yet opened by merchant01 -> pair_new=True, pop>=1!)
                    pool = self._customer_reports()
                    unseen = [x for x in pool if x[1] not in self._shared_seen]
                    candidates = unseen if unseen else pool
                    if candidates:
                        picks = rng.sample(candidates, min(len(candidates), rng.randint(1, 3)))
                        for i, (owner, rid) in enumerate(picks):
                            if i:
                                self.sleep(rng.uniform(5, 25))
                            self.read(SHARED_ACTOR, ('report', rid), H6_SHARED, ep)
                            self._shared_seen.add(rid)
                    self._append('episodes.jsonl', dict(
                        episode_id=ep, actor=SHARED_ACTOR, behaviour='H6_shared',
                        start=started, end=self.clock.time(), status='completed',
                    ))
                    backoff = 60
                    self.sleep(rng.uniform(300, 700))
                except base.Stop:
                    raise
                except Exception as error:
                    with self.lock:
                        self.last_error = dict(actor=SHARED_ACTOR, time=self.clock.time(),
                                               reason=type(error).__name__, detail=str(error)[:120])
                    self._append('errors.jsonl', self.last_error)
                    self.status[SHARED_ACTOR] = 'backoff'
                    self.login_at.pop(SHARED_ACTOR, None)
                    self.sleep(backoff)
                    backoff = min(backoff * 2, 900)
        except base.Stop:
            pass
        finally:
            self.status[SHARED_ACTOR] = 'stopped'

    def run(self, hours):
        self._rngs = {a: random.Random(self.seed + i) for i, a in enumerate(base.ACTORS)}
        state_file = self.out / 'state.json'
        if state_file.exists():
            self.state.update(base.json.loads(state_file.read_text()))
        threads = [threading.Thread(target=self.worker, args=(a,), name='hb-' + a, daemon=True) for a in base.ACTORS]
        threads.append(threading.Thread(target=self.mechanic_worker, name='hb-' + SHARED_ACTOR, daemon=True))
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


if __name__ == '__main__':
    base.HardBenign = HardBenignH7
    base.main()
