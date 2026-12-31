#!/usr/bin/env python3
"""Attack adapter for H7: extends H5 adapter (`burst`, `slow`, `interleave`, `scan`) with TWO new BOLA variants:
  - `single`   : single-shot BOLA (1 unauthorized read only, breaking the 4-read `obj_req_ratio` shortcut)
  - `repeated` : repeated/post-revocation BOLA (re-reads a victim object previously accessed by the same attacker,
                 so `pair_new == False` — directly testing the blind spot of the hard `self.new` gate).
"""
import json

import campaign_adapter_h5 as h5
import campaign_adapter_v7 as v7


class Runner(h5.Runner):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.used_objects = {}   # (actor, victim, workflow) -> obj_id from earlier unit

    def run(self, unit):
        pattern = unit['variant_group'].split(':', 1)[1]
        if pattern not in ('single', 'repeated'):
            # Standard H5/v7 variants: record the attacked object so a later `repeated` unit can target it
            orig_obj = self._object
            captured = {}

            def wrap_obj(u, v):
                o = orig_obj(u, v)
                captured[(u['actor'], v, u['workflow'])] = o
                return o

            self._object = wrap_obj
            try:
                res = super().run(unit)
            finally:
                self._object = orig_obj
            self.used_objects.update(captured)
            return res

        attacker, uid = unit['actor'], unit['unit_id']
        victim = self.victims[uid]
        if attacker == victim or unit['pair_id'] != f'{attacker}->{victim}':
            raise ValueError('Unit pair does not match its frozen victim')

        wf = unit['workflow']
        if pattern == 'single':
            if (attacker, victim) in self.seen_pairs:
                raise RuntimeError('Attacker/victim pair already used for single unit')
            self.seen_pairs.add((attacker, victim))
            obj = self._object(unit, victim)
            self.used_objects[(attacker, victim, wf)] = obj
            count, intervals, fam = 1, [], 'first_contact_attacker_victim'
        else:
            # `repeated`: target the SAME object already read by this attacker in an earlier unit (pair_new=False)
            key = (attacker, victim, wf)
            if key in self.used_objects:
                obj = self.used_objects[key]
            elif wf == 'vehicle_location':
                obj = self.fixtures[victim]['vehicle_id']
            else:
                # Fallback if earlier unit aborted: create & prime once in setup so measurement has pair_new=False
                obj = self._object(unit, victim)
                prime_path = f'/workshop/api/mechanic/mechanic_report?report_id={obj}'
                _, _, prow = self.client.request(attacker, 'GET', prime_path, phase='setup', owner=victim, object_id=obj)
                self.client.record(dict(prow, verified_label='excluded_setup'))
            count, intervals, fam = 3, [20, 20], 'repeat_contact_same_object'

        path = (f'/identity/api/v2/vehicle/{obj}/location' if wf == 'vehicle_location'
                else f'/workshop/api/mechanic/mechanic_report?report_id={obj}')
        meta = dict(unit_id=uid, pair_id=uid, episode_id=uid, workflow=wf,
                    pattern=pattern, variant_group=unit['variant_group'], familiarity=fam)
        rows = []
        for i in range(count):
            if i:
                self.sleep(intervals[i - 1])
            _, _, row = self.client.request(attacker, 'GET', path, phase='measurement', owner=victim,
                                            object_id=obj, **meta)
            self.client.record(dict(row, verified_label='attack'))
            rows.append(dict(row, actual_outcome=self.client.last_outcome()))

        setup = self.client.unit_setup[uid]
        fresh = setup['session_id'] not in self.seen_sessions
        self.seen_sessions.add(setup['session_id'])
        washout = rows[0]['start'] - setup['dashboard_end'] >= self.protocol['gap_seconds'] - 1.0
        ok = all(r.get('actual_outcome') in v7.OUTCOMES_OK for r in rows)
        resets = dict(fresh_bff_session=bool(fresh), washout_before_measurement=bool(washout),
                      ordinary_user_role_proof=bool(setup.get('role_proof')),
                      first_contact_attacker_victim=(pattern != 'repeated'))
        with (self.out / 'episodes.jsonl').open('a') as f:
            f.write(json.dumps(dict(meta, actor=attacker, owner=victim, start=rows[0]['start'], end=rows[-1]['end'],
                                    outcomes=[r.get('actual_outcome') for r in rows], status='verified')) + '\n')
        return dict(status='verified', episode_ids=[uid], reset_verified=resets,
                    qa_passed=ok and fresh and washout,
                    qa_reasons=[] if ok else ['measured response not verified'])


_RUNNER = None


def run_unit(unit):
    global _RUNNER
    if _RUNNER is None:
        _RUNNER = v7._build_real()
        _RUNNER.__class__ = Runner
        _RUNNER.used_objects = {}
    return _RUNNER.run(unit)
