#!/usr/bin/env python3
"""H5c attack adapter = the H5 adapter, except that the victim's report is created EARLY (prepare_unit) and attacked only after
the BFF ownership grant has expired (OBJECT_GRANT_TTL_SECONDS=1800), so the PDP sees verdict `unknown` for the attacked object.
H5/H5b created the report right before the attack, when the grant was still fresh (verdict `foreign`).
A report that is too young at attack time is refused: no late creation, no bypass. vehicle_location units are the CONTROL
(vehicle grants are relearned on every vehicle list, so evidence stays present)."""
import campaign_adapter_h5 as h5
import campaign_adapter_v7 as v7

TTL = 1800
MIN_AGE = TTL + 120          # object must be at least this old when the attack session starts


class Runner(h5.Runner):
    prepared = None

    def victims_of(self, unit):
        v = self.victims[unit['unit_id']]
        return list(v) if isinstance(v, (list, tuple)) else [v]

    def prepare(self, unit):
        """Create the victim reports of a mechanic_report unit now. Returns [(victim, report_id)]."""
        if unit['workflow'] != 'mechanic_report':
            return []
        made = []
        for victim in self.victims_of(unit):
            key = (unit['unit_id'], victim)
            if key not in self.prepared:
                self.prepared[key] = (v7.UnitRunner._object(self, unit, victim), self.clock())
                made.append((victim, self.prepared[key][0]))
        return made

    def _object(self, unit, victim):
        if unit['workflow'] != 'mechanic_report':
            return v7.UnitRunner._object(self, unit, victim)         # vehicle id: static fixture
        obj, made_at = self.prepared.pop((unit['unit_id'], victim))  # KeyError = not prepared -> unit aborts
        age = self.clock() - made_at
        if age < MIN_AGE:
            raise RuntimeError('Prepared report too young (%ds < %ds); no bypass' % (age, MIN_AGE))
        self.ages.setdefault(unit['unit_id'], []).append(int(age))
        if h5.owner_reads_first(unit['unit_id'], victim):
            _, _, row = self.client.request(victim, 'GET', f'/workshop/api/mechanic/mechanic_report?report_id={obj}',
                                            phase='setup')
            self.client.record(dict(row, verified_label='excluded_setup'))
        return obj


_RUNNER = None


def _runner():
    global _RUNNER
    if _RUNNER is None:
        _RUNNER = v7._build_real()
        _RUNNER.__class__ = Runner
        _RUNNER.prepared, _RUNNER.ages = {}, {}
    return _RUNNER


def prepare_unit(unit):
    return _runner().prepare(unit)


def run_unit(unit):
    r = _runner()
    result = r.run(unit)
    result['object_age_s'] = r.ages.pop(unit['unit_id'], [])
    return result
