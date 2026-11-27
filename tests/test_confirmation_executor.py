"""Executor + acceptance: the executed schedule must match the preregistration, with no retries."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'ml')]
import confirmation_executor as ex
import confirmation_plan as freeze
import bola_experiment as exp

START = 10000
MIX = ['legitimate_reads', 'multi_object']


class Clock:
    def __init__(self, t): self.t = t
    def __call__(self): return self.t
    def sleep(self, seconds): self.t += seconds


def make_plan():
    return dict(version=1, role='prospective_confirmation', start=START, end=START+1000000,
        background_intervals=[dict(start=START, end=START+540000, scenario_mix=MIX)],
        attack_units=[dict(unit_id=str(i), pair_id='p%d' % i, actor='actor', workflow='vehicle_location',
            variant_group='holdout:manual' if i % 2 else 'train:burst', start=START+i*8000, end=START+i*8000+60,
            partition='confirmation', reset_requirements=['new session', 'verify objects']) for i in range(100)],
        buffer_seconds=7500, target_fpr=.01, minimum_bola_units=100, minimum_background_hours=150,
        seed=1, stopping_rule='fixed_schedule_no_optional_stopping')


def good(unit, clock=None):
    if clock: clock.t += 30
    return dict(status='verified', episode_ids=['e%s-a' % unit['unit_id'], 'e%s-b' % unit['unit_id']],
                reset_verified={'new session': True, 'verify objects': True}, qa_passed=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name)
        self.model = self.root/'model'; self.model.write_text('frozen model')
        self.source = self.root/'source'; self.source.write_text('v1')
        freeze.freeze(make_plan(), self.model, [self.source], self.root/'freeze', now=START-1)
        self.chunks = self.root/'chunks.jsonl'
        self.write_chunks([dict(chunk_id='c1', status='valid', t_start=START, t_end=START+540000, scenario_mix=MIX)])

    def tearDown(self): self.tmp.cleanup()

    def write_chunks(self, chunks):
        self.chunks.write_text(''.join(json.dumps(c)+'\n' for c in chunks))

    def execute(self, adapter=None, begin=START-5, name='run'):
        clock = Clock(begin)
        executor = ex.Executor(self.root/'freeze', self.root/name, clock=clock, sleep=clock.sleep)
        executor.run(adapter or (lambda unit: good(unit, clock)))
        return self.root/name/ex.LEDGER

    def accept(self, ledger, name='acc'):
        return ex.accept(self.root/'freeze', ledger, self.chunks, self.root/name)


class ExecutorTests(Base):
    def test_full_schedule_is_accepted(self):
        result = self.accept(self.execute())
        self.assertTrue(result['passed'], result['problems'])
        self.assertEqual((result['verified_units'], result['not_run_units']), (100, []))
        self.assertAlmostEqual(result['valid_background_hours'], 150)
        self.assertFalse(result['statistical_independence_established'])

    def test_failures_are_never_replaced_and_minimum_is_then_missed(self):
        clock = Clock(START-5)
        def adapter(unit):
            n = int(unit['unit_id'])
            if n == 3: raise RuntimeError('login failed')
            if n == 4: return dict(good(unit, clock), status='failed')
            if n == 5: clock.t += 500                                     # overruns its 60s window
            return good(unit, clock)
        executor = ex.Executor(self.root/'freeze', self.root/'r', clock=clock, sleep=clock.sleep); executor.run(adapter)
        result = self.accept(self.root/'r'/ex.LEDGER)
        self.assertFalse(result['passed'])
        self.assertEqual({k: result['unit_status'][k] for k in ('aborted', 'failed', 'overrun')}, {'aborted': 1, 'failed': 1, 'overrun': 1})
        self.assertTrue(any('below preregistered minimum' in p for p in result['problems']))

    def test_late_start_misses_units_instead_of_catching_up(self):
        result = self.accept(self.execute(begin=START+8000*10+120, name='late'))
        self.assertEqual(result['unit_status']['missed'], 11)
        self.assertFalse(result['passed'])

    def test_invalid_reset_qa_or_episode_reuse_does_not_count(self):
        def adapter(unit):
            result = good(unit)
            n = int(unit['unit_id'])
            if n == 1: result['reset_verified']['new session'] = False
            if n == 2: result['qa_passed'] = False
            if n == 3: result['episode_ids'] = ['e0-a']                   # reuses unit 0's episode
            return result
        clock = Clock(START-5)
        ex.Executor(self.root/'freeze', self.root/'r', clock=clock, sleep=clock.sleep).run(lambda u: (setattr(clock, 't', clock.t+30), adapter(u))[1])
        result = self.accept(self.root/'r'/ex.LEDGER)
        invalid = [s for s in result['unit_status'] if s.startswith('invalid')]
        self.assertEqual(sum(result['unit_status'][s] for s in invalid), 3)
        self.assertEqual(result['verified_units'], 97)

    def test_ledger_edit_duplicate_record_and_foreign_unit_are_detected(self):
        ledger = self.execute()
        lines = ledger.read_text().splitlines()
        edited = self.root/'edited.jsonl'
        edited.write_text('\n'.join(l.replace('"verified"', '"failed"', 1) for l in lines)+'\n')
        with self.assertRaisesRegex(ValueError, 'tampered'): self.accept(edited, 'a1')
        retry = ex.Ledger(ledger); retry.append(START+999999, event='unit', unit_id='7', status='verified')
        self.assertTrue(any('retry/replacement' in p for p in self.accept(ledger, 'a2')['problems']))
        ex.Ledger(ledger).append(START+999999, event='unit', unit_id='nope', status='verified')
        self.assertTrue(any('not in frozen plan' in p for p in self.accept(ledger, 'a3')['problems']))

    def test_background_must_attest_mix_and_is_a_union(self):
        ledger = self.execute()
        self.write_chunks([dict(chunk_id='a', status='valid', t_start=START, t_end=START+270000, scenario_mix=MIX),
                           dict(chunk_id='dup', status='valid', t_start=START, t_end=START+270000, scenario_mix=MIX)])
        self.assertAlmostEqual(self.accept(ledger, 'u')['valid_background_hours'], 75)
        self.write_chunks([dict(chunk_id='x', status='valid', t_start=START, t_end=START+540000, scenario_mix=['other']),
                           dict(chunk_id='y', status='invalid', t_start=START, t_end=START+540000, scenario_mix=MIX),
                           dict(chunk_id='z', status='valid', t_start=START, t_end=START+540000)])
        result = self.accept(ledger, 'm')
        self.assertEqual((result['valid_background_hours'], sorted(result['rejected_background_chunks'])), (0, ['x', 'y', 'z']))
        self.assertFalse(result['passed'])

    def test_changed_frozen_source_blocks_execution_and_acceptance(self):
        ledger = self.execute()
        self.source.write_text('v2')
        with self.assertRaisesRegex(ValueError, 'Frozen implementation'): self.accept(ledger)
        with self.assertRaisesRegex(ValueError, 'Frozen implementation'): ex.Executor(self.root/'freeze', self.root/'again')


class ConfirmGateTests(Base):
    def frame(self, run_ids, pair_ids):
        return pd.DataFrame(dict(run_id=run_ids, pair_id=pair_ids))

    def run_confirm(self, acceptance, frame):
        def fake_confirm(bundle, datasets, out):
            Path(out).mkdir(parents=True); (Path(out)/'report.json').write_text('{}')
            return dict(confirmation_sampling_preregistered=False, proposal_acceptance_established=False, outstanding=['old'])
        with patch.object(exp, 'load_partition', return_value=(frame, {}, [])), patch.object(exp, 'confirm', fake_confirm):
            return ex.confirm(self.model, ['ds'], acceptance, self.root/('conf-'+str(len(list(self.root.iterdir())))))

    def test_confirmation_requires_a_passed_untampered_acceptance_and_matching_data(self):
        ledger = self.execute(); self.accept(ledger)
        report = self.run_confirm(self.root/'acc', self.frame(['e0-a', 'e0-b', ''], ['p0', 'p0', '']))
        self.assertTrue(report['confirmation_sampling_preregistered'])
        self.assertFalse(report['proposal_acceptance_established'])
        self.assertEqual(report['sampling_acceptance']['verified_units_absent_from_dataset'], 198)
        with self.assertRaisesRegex(ValueError, 'did not verify'):
            self.run_confirm(self.root/'acc', self.frame(['stray'], ['p0']))
        with self.assertRaisesRegex(ValueError, 'outside the verified'):
            self.run_confirm(self.root/'acc', self.frame(['e0-a'], ['other-pair']))
        other_model = self.root/'other'; other_model.write_text('different model')
        with self.assertRaisesRegex(ValueError, 'not the one frozen'):
            with patch.object(exp, 'load_partition', return_value=(self.frame(['e0-a'], ['p0']), {}, [])):
                ex.confirm(other_model, ['ds'], self.root/'acc', self.root/'c-other')
        self.chunks.write_text('')                                        # evidence changed after acceptance
        with self.assertRaisesRegex(ValueError, 'changed after acceptance'):
            self.run_confirm(self.root/'acc', self.frame(['e0-a'], ['p0']))

    def test_failed_acceptance_cannot_unlock_confirmation(self):
        self.write_chunks([])
        self.accept(self.execute())
        with self.assertRaisesRegex(ValueError, 'did not pass'):
            self.run_confirm(self.root/'acc', self.frame(['e0-a'], ['p0']))


if __name__ == '__main__':
    unittest.main()
