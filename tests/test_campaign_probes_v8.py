import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_probes_v8 as pr

START = 1_800_000_000


class Clock:
    def __init__(self, t): self.t = t
    def time(self): return self.t
    def sleep(self, s): self.t += s


class FakeStop(threading.Event):
    """wait() advances the fake clock instead of sleeping."""
    def __init__(self, clock): super().__init__(); self.clock = clock
    def wait(self, timeout=None): self.clock.t += timeout or 0; return self.is_set()


class Schedule(unittest.TestCase):
    def test_deterministic_and_counts(self):
        a, b = pr.schedule(START, 48, 4), pr.schedule(START, 48, 4)
        self.assertEqual(a, b)
        self.assertEqual(len(a['probes']), 4 * 2 * 4)                         # 4 families x 2 days x 4 per day
        self.assertEqual({p['family'] for p in a['probes']}, {'bfla', 'lateral_movement', 'sqli_waf', 'step_up'})
        self.assertEqual({p['variant'] for p in a['probes']}, {0, 1})         # the holdout variant is used

    def test_min_gap_and_busy_windows(self):
        windows = [dict(start=START + 3600 * h, end=START + 3600 * h + 1800) for h in range(2, 160, 4)]
        plan = pr.schedule(START, 168, 4, windows)
        times = [p['t'] for p in plan['probes']]
        self.assertTrue(all(b - a >= pr.MIN_GAP for a, b in zip(times, times[1:])))
        for p in plan['probes']:
            for w in windows:
                self.assertFalse(w['start'] - pr.GUARD <= p['t'] < w['end'] + pr.GUARD)
        self.assertTrue(all(START < t < START + 168 * 3600 for t in times))

    def test_impossible_schedule_is_refused(self):
        with self.assertRaises(ValueError):
            pr.schedule(START, 24, 4, [dict(start=START, end=START + 24 * 3600)])


class Run(unittest.TestCase):
    def runner(self, rc=0, text='attempt 1 → HTTP 403\nattempt 2 → HTTP 403\nPASS'):
        calls = []
        def fake(cmd, **kw):
            calls.append((cmd, kw['env']))
            return SimpleNamespace(returncode=rc, stdout=text, stderr='')
        return fake, calls

    def test_ledger_records_codes_hash_and_no_secret(self):
        plan = dict(probes=[dict(probe_id='P001', family='lateral_movement', t=START, variant=1)])
        clock = Clock(START)
        fake, calls = self.runner(text='token eyJabcdefgh.eyJabcdefgh.sig attempt 1 → HTTP 403\nPASS')
        with tempfile.TemporaryDirectory() as tmp:
            pr.run(plan, Path(tmp) / 'o', runner=fake, clock=clock, stop=FakeStop(clock))
            row = json.loads((Path(tmp) / 'o' / 'probes.jsonl').read_text())
        self.assertEqual(row['status'], 'ran')
        self.assertEqual(row['http_codes'], ['403'])
        self.assertNotIn('eyJabcdefgh', json.dumps(row))
        self.assertEqual(calls[0][1]['VP_SOURCE_PRINCIPAL'], 'crapi-web')     # holdout variant is the one executed
        self.assertEqual(calls[0][0][1].split('/')[-1], 'crapi_lateral_movement.sh')

    def test_late_probe_is_skipped_never_run_late(self):
        plan = dict(probes=[dict(probe_id='P001', family='bfla', t=START, variant=0)])
        clock = Clock(START + pr.LATE_LIMIT + 5)
        fake, calls = self.runner()
        with tempfile.TemporaryDirectory() as tmp:
            pr.run(plan, Path(tmp) / 'o', runner=fake, clock=clock, stop=FakeStop(clock))
            row = json.loads((Path(tmp) / 'o' / 'probes.jsonl').read_text())
        self.assertEqual(row['status'], 'skipped_late')
        self.assertEqual(calls, [])

    def test_stop_event_ends_cleanly_and_is_recorded(self):
        plan = dict(probes=[dict(probe_id='P001', family='bfla', t=START + 10 ** 6, variant=0)])
        clock = Clock(START)
        stop = FakeStop(clock); stop.set()
        fake, calls = self.runner()
        with tempfile.TemporaryDirectory() as tmp:
            pr.run(plan, Path(tmp) / 'o', runner=fake, clock=clock, stop=stop)
            row = json.loads((Path(tmp) / 'o' / 'probes.jsonl').read_text())
        self.assertEqual(row['status'], 'stopped')
        self.assertEqual(calls, [])

    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileExistsError):
                pr.run(dict(probes=[]), Path(tmp), clock=Clock(START))


if __name__ == '__main__':
    unittest.main()
