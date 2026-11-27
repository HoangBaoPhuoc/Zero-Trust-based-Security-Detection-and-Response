#!/usr/bin/env python3
"""Executor adapter: run ONE frozen attack unit (attacker -> victim object) through the released v5 session machinery.

  python3 ml/confirmation_executor.py run --freeze F --out O --adapter campaign_adapter_v5:run_unit
  env: CAMPAIGN_CONFIG (private collector config json), CAMPAIGN_PROTOCOL (protocol json), CAMPAIGN_OUT (new dir),
       CAMPAIGN_VICTIMS (unit_id -> victim json written by campaign_plan_v5.py as <plan>.victims.json)

Per unit: fresh ordinary-user BFF session for the attacker (role proof from the trusted BFF login audit), dashboard
setup, washout of one feature window, then `requests_per_episode` reads of the VICTIM's object with the unit's pace.
Origin is 'attack' by construction (attacker != owner); the outcome is verified and stored separately. A unit that
fails is aborted by the executor and never retried or replaced. Runs CONCURRENTLY with the background generator:
`ensure_isolation` is patched to forbid only generators outside the campaign group.
"""
import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_plan_v7 as plan_mod
import matched_bola_v2 as transport

PATTERNS = {'burst': [2, 2, 2], 'slow': [60, 60, 60], 'interleave': [20, 20, 20]}
INTERLEAVE_GAP = 20      # seconds before AND after each interleaved own-object read
CREATE_PATH = '/workshop/api/merchant/contact_mechanic'
CAMPAIGN_GROUP = {'campaign_background_v5.py', 'crapi_load_n1.sh', 'crapi_noise_n2.sh'}
OUTCOMES_OK = {'unauthorized_read_verified', 'denied_or_unavailable'}


def campaign_isolation():
    """Same check as matched_bola_v2.ensure_isolation, minus the generators that belong to this campaign."""
    forbidden = {'crapi_campaign_phaseb.sh', 'crapi_run_campaign.sh', 'bola_confirmation2_workload.sh',
                 'candidate_confirmation_workload.sh', 'b_directions_pilot.py', 'thesis_collection_v4.py',
                 'thesis_collection_v5.py', 'pair_session_collector.py', 'matched_bola_v2.py', 'matched_bola_v3.py',
                 'verified_bola_collector.py', 'probe_thesis_v5.py'} - CAMPAIGN_GROUP
    for proc in Path('/proc').glob('[0-9]*/cmdline'):
        if str(proc) == '/proc/%s/cmdline' % os.getpid():
            continue
        try:
            args = proc.read_bytes().decode(errors='replace').split('\0')
        except OSError:
            continue
        if any(Path(arg).name in forbidden for arg in args):
            raise RuntimeError('A non-campaign traffic generator is active; stop it before the campaign issues requests')


class UnitRunner:
    """Pure orchestration; `client` is the collector client (real or fake)."""

    def __init__(self, client, fixtures, victims, protocol, out, clock=time.time, sleep=time.sleep):
        self.client, self.fixtures, self.victims, self.protocol = client, fixtures, victims, protocol
        self.out, self.clock, self.sleep = Path(out), clock, sleep
        self.seen_pairs, self.seen_sessions = set(), set()

    def _object(self, unit, victim):
        if unit['workflow'] == 'vehicle_location':
            return self.fixtures[victim]['vehicle_id']
        code, mechanics, row = self.client.request(victim, 'GET', '/workshop/api/mechanic/', phase='setup')
        self.client.record(dict(row, verified_label='excluded_setup'))
        choices = mechanics.get('mechanics', []) if isinstance(mechanics, dict) else []
        if code != 200 or not choices or not choices[0].get('mechanic_code'):
            raise RuntimeError('Mechanic discovery unavailable')
        payload = dict(mechanic_code=choices[0]['mechanic_code'], vin=self.fixtures[victim]['vin'],
                       problem_details='Kiem tra bao duong dinh ky', mechanic_api=self.client.config['mechanic_api'],
                       repeat_request_if_failed=False, number_of_repeats=1)
        code, body, row = self.client.request(victim, 'POST', CREATE_PATH, payload, phase='setup')
        # The creation row (with its payload) is what joins the workshop callback to its parent request later.
        self.client.record(dict(row, verified_label='excluded_setup'))
        if code != 200:
            raise RuntimeError('Report creation failed; no bypass')
        return str(transport.report_id(body))

    def run(self, unit):
        attacker, victim = unit['actor'], self.victims[unit['unit_id']]
        if attacker == victim or unit['pair_id'] != '%s->%s' % (attacker, victim):
            raise ValueError('Unit pair does not match its frozen victim')
        if (attacker, victim) in self.seen_pairs:
            raise RuntimeError('Attacker/victim pair already used; replacement/repeat forbidden')
        self.seen_pairs.add((attacker, victim))
        pattern = unit['variant_group'].split(':', 1)[1]
        intervals, count = PATTERNS[pattern], self.protocol['requests_per_episode']
        if len(intervals) != count - 1:
            raise ValueError('Interval schedule does not match the request budget')
        obj = self._object(unit, victim)
        path = (f'/identity/api/v2/vehicle/{obj}/location' if unit['workflow'] == 'vehicle_location'
                else f'/workshop/api/mechanic/mechanic_report?report_id={obj}')
        meta = dict(unit_id=unit['unit_id'], pair_id=unit['unit_id'], episode_id=unit['unit_id'], workflow=unit['workflow'],
                    pattern=pattern, variant_group=unit['variant_group'], familiarity='first_contact_attacker_victim')
        rows = []
        own_path = f'/identity/api/v2/vehicle/{self.fixtures[attacker]["vehicle_id"]}/location'
        for i in range(count):
            if i and pattern == 'interleave':
                # Legitimate read of the attacker's OWN vehicle between two attack reads (benign traffic inside the episode).
                self.sleep(INTERLEAVE_GAP)
                _, _, own_row = self.client.request(attacker, 'GET', own_path, phase='setup')
                self.client.record(dict(own_row, verified_label='benign_interleaved'))
                self.sleep(INTERLEAVE_GAP)
            elif i:
                self.sleep(intervals[i - 1])
            code, body, row = self.client.request(attacker, 'GET', path, phase='measurement', owner=victim,
                                                  object_id=obj, **meta)
            # Persist the measured row with its origin label; the client verifies the outcome (and raises, keeping the
            # evidence, if it is not an expected unauthorized/denied read). Without this the unit leaves no ledger.
            self.client.record(dict(row, verified_label='attack'))
            rows.append(dict(row, actual_outcome=self.client.last_outcome()))
        setup = self.client.unit_setup[unit['unit_id']]
        fresh = setup['session_id'] not in self.seen_sessions
        self.seen_sessions.add(setup['session_id'])
        washout = rows[0]['start'] - setup['dashboard_end'] >= self.protocol['gap_seconds'] - 1.0
        reasons = []
        if len(rows) != count:
            reasons.append('incomplete episode')
        if any(r.get('actual_outcome') not in OUTCOMES_OK for r in rows):
            reasons.append('measured response not verified')
        resets = dict(fresh_bff_session=bool(fresh), washout_before_measurement=bool(washout),
                      ordinary_user_role_proof=bool(setup.get('role_proof')), first_contact_attacker_victim=True)
        with (self.out / 'episodes.jsonl').open('a') as f:
            f.write(json.dumps(dict(meta, actor=attacker, owner=victim, start=rows[0]['start'], end=rows[-1]['end'],
                                    outcomes=[r.get('actual_outcome') for r in rows], status='verified')) + '\n')
        return dict(status='verified', episode_ids=[unit['unit_id']], reset_verified=resets,
                    qa_passed=not reasons and all(resets.values()), qa_reasons=reasons)


_RUNNER = None


def _build_real():
    import thesis_collection_v4 as v4
    import thesis_collection_v5 as v5
    protocol = json.loads(Path(os.environ['CAMPAIGN_PROTOCOL']).read_text())
    config = json.loads(Path(os.environ['CAMPAIGN_CONFIG']).read_text())
    out = Path(os.environ['CAMPAIGN_OUT'])
    victims = json.loads(Path(os.environ['CAMPAIGN_VICTIMS']).read_text())
    if out.exists():
        raise ValueError('Preserve previous output; use a new CAMPAIGN_OUT')
    out.mkdir(parents=True)
    (out / 'protocol.json').write_text(json.dumps(protocol, indent=2))
    patch.object(transport, 'ensure_isolation', campaign_isolation).start()

    class CampaignClient(v4.Client):
        def __init__(self, config, out):
            super().__init__(config, out)
            self.session, self.login_age, self.unit_setup, self.active, self.deadline = {}, {}, {}, None, None
            self.budget = float(config.get('pair_session_budget_seconds', 1500))

        def login(self, actor):
            started = time.time()
            v5.sessions.PairSessionClient.login(self, actor)
            proof = v5.verify_login(self.config, actor, protocol['actor_emails'][actor], started)
            self.session[actor], self.login_age[actor] = proof['session_id'], time.monotonic()
            with (self.out / 'actor-sessions.jsonl').open('a') as f:
                f.write(json.dumps(proof) + '\n')
            (self.out / 'actor-sessions.jsonl').chmod(0o600)
            return proof

        def last_outcome(self):
            """actual_outcome of the most recently recorded row (the client computes it inside `record`)."""
            last = (self.out / 'requests.jsonl').read_text().splitlines()[-1]
            return json.loads(last).get('actual_outcome')

        def request(self, user, method, path, payload=None, phase='setup', **metadata):
            if phase == 'measurement':
                unit = metadata['unit_id']
                if unit != self.active:
                    if unit in self.unit_setup:
                        raise RuntimeError('Unit is not contiguous')
                    transport.ensure_isolation()
                    proof = self.login(user)
                    self.deadline = time.monotonic() + self.budget
                    code, _, row = super().request(user, 'GET', '/identity/api/v2/user/dashboard', phase='setup',
                                                   actor_session_id=self.session[user])
                    self.record(dict(row, verified_label='excluded_setup'))
                    if code != 200:
                        raise RuntimeError('Unit session validation failed')
                    time.sleep(protocol['gap_seconds'])
                    self.unit_setup[unit] = dict(session_id=proof['session_id'], dashboard_end=row['end'], role_proof=True)
                    self.active = unit
                if time.monotonic() + 35 >= self.deadline:
                    raise RuntimeError('Session budget exhausted; no mid-unit login or retry')
            elif user not in self.session or time.monotonic() - self.login_age[user] >= 900:
                self.login(user)
            metadata['actor_session_id'] = self.session[user]
            return super().request(user, method, path, payload, phase=phase, **metadata)

    client = CampaignClient(config, out)
    fixtures = {}
    for actor in protocol['actors']:
        code, body, row = client.request(actor, 'GET', '/identity/api/v2/vehicle/vehicles')
        client.record(dict(row, verified_label='excluded_setup'))
        vehicles = body if isinstance(body, list) else body.get('vehicles', []) if isinstance(body, dict) else []
        if code != 200 or not vehicles or not vehicles[0].get('uuid') or not vehicles[0].get('vin'):
            raise RuntimeError('Actor has no verified own vehicle: ' + actor)
        fixtures[actor] = dict(vehicle_id=vehicles[0]['uuid'], vin=vehicles[0]['vin'],
                               email=protocol['actor_emails'][actor], owner_source_sha256=row['response_sha256'])
    (out / 'fixtures-offline.json').write_text(json.dumps(dict(owners=fixtures, reports={}), indent=2))
    return UnitRunner(client, fixtures, victims, protocol, out)


def run_unit(unit):
    global _RUNNER
    if _RUNNER is None:
        _RUNNER = _build_real()
    return _RUNNER.run(unit)
