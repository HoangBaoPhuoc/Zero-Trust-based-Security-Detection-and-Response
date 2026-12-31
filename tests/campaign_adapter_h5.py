#!/usr/bin/env python3
"""Attack adapter for the supplementary H5 campaign: v7 adapter plus (1) variant `scan`: one read of FOUR different
victims' objects, and (2) for a random half of (unit, victim) pairs the victim opens their own report before the attack,
so that attacked reports are a mix of "already read by owner" and "never read". Everything else is v7 unchanged."""
import hashlib
import json

import campaign_adapter_v7 as v7

SCAN_GAP = 20


class Runner(v7.UnitRunner):
    def _object(self, unit, victim):
        obj = super()._object(unit, victim)
        if unit['workflow'] != 'vehicle_location' and owner_reads_first(unit['unit_id'], victim):
            _, _, row = self.client.request(victim, 'GET', f'/workshop/api/mechanic/mechanic_report?report_id={obj}',
                                            phase='setup')
            self.client.record(dict(row, verified_label='excluded_setup'))
        return obj

    def run(self, unit):
        if unit['variant_group'] != 'holdout:scan':
            return super().run(unit)
        attacker, uid = unit['actor'], unit['unit_id']
        victims = self.victims[uid]
        if len(set(victims)) != 4 or attacker in victims:
            raise ValueError('A scan unit needs four distinct victims other than the attacker')
        targets = [(v, self._object(unit, v)) for v in victims]
        meta = dict(unit_id=uid, pair_id=uid, episode_id=uid, workflow=unit['workflow'], pattern='scan',
                    variant_group=unit['variant_group'], familiarity='first_contact_attacker_victim')
        rows = []
        for i, (victim, obj) in enumerate(targets):
            if i:
                self.sleep(SCAN_GAP)
            path = (f'/identity/api/v2/vehicle/{obj}/location' if unit['workflow'] == 'vehicle_location'
                    else f'/workshop/api/mechanic/mechanic_report?report_id={obj}')
            _, _, row = self.client.request(attacker, 'GET', path, phase='measurement', owner=victim, object_id=obj, **meta)
            self.client.record(dict(row, verified_label='attack'))
            rows.append(dict(row, actual_outcome=self.client.last_outcome()))
        setup = self.client.unit_setup[uid]
        fresh = setup['session_id'] not in self.seen_sessions
        self.seen_sessions.add(setup['session_id'])
        washout = rows[0]['start'] - setup['dashboard_end'] >= self.protocol['gap_seconds'] - 1.0
        ok = all(r.get('actual_outcome') in v7.OUTCOMES_OK for r in rows)
        resets = dict(fresh_bff_session=bool(fresh), washout_before_measurement=bool(washout),
                      ordinary_user_role_proof=bool(setup.get('role_proof')), first_contact_attacker_victim=True)
        with (self.out / 'episodes.jsonl').open('a') as f:
            f.write(json.dumps(dict(meta, actor=attacker, owners=victims, start=rows[0]['start'], end=rows[-1]['end'],
                                    outcomes=[r.get('actual_outcome') for r in rows], status='verified')) + '\n')
        return dict(status='verified', episode_ids=[uid], reset_verified=resets, qa_passed=ok and all(resets.values()),
                    qa_reasons=[] if ok else ['measured response not verified'])


def owner_reads_first(unit_id, victim):
    return hashlib.sha256(f'{unit_id}:{victim}'.encode()).digest()[0] % 2 == 0


_RUNNER = None


def run_unit(unit):
    global _RUNNER
    if _RUNNER is None:
        _RUNNER = v7._build_real()
        _RUNNER.__class__ = Runner
    return _RUNNER.run(unit)
