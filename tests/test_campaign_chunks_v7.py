import gzip
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_chunks_v7 as chunks
from test_campaign_background_v7 import Clock
from campaign_background_v7 import MIX, OWN


def sent(start=0, end=7200):
    return [dict(actor='victim01', start=t, end=t, path=OWN if (t-start) % 2400 == 0 else '/public',
                 scenario=MIX[(t//60) % len(MIX)], request_id=str(t), http_code=200, phase='background', session_setup_started=t)
            for t in range(start, end, 60)]


def write_logs(folder, records, missing=()):
    folder.mkdir(parents=True)
    for stream in ('envoy', 'opa'):
        with gzip.open(folder/(stream+'.jsonl.gz'), 'wt') as file:
            for r in records:
                if r['request_id'] in missing: continue
                body = ({'trace_id': r['request_id']} if stream == 'envoy' else
                        {'input': {'attributes': {'request': {'http': {'headers': {'x-request-id': r['request_id']}}}}}})
                line = json.dumps(dict(line=json.dumps(body)))+'\n'
                file.write(line)
                file.write(line)  # Duplicate mesh hops cannot inflate coverage.


class ChunkTests(unittest.TestCase):
    def test_qa_valid_and_each_failure(self):
        records = sent()
        def check(**kw):
            args = dict(sent=records, start=0, end=7200, actors=['victim01'],
                        cover={'envoy': 1, 'opa': 1}, runtime_ok=True, complete=True, stopped=False)
            args.update(kw)
            return chunks.qa(**args)
        self.assertEqual(check(), [])
        for kw in (dict(runtime_ok=False), dict(complete=False), dict(stopped=True),
                   dict(cover={'envoy': .94, 'opa': 1}), dict(sent=records[10:])):
            self.assertTrue(check(**kw))
        self.assertTrue(check(sent=[r for r in records if r['path'] != OWN]))

    def test_coverage_matches_ids_and_not_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)/'raw'; records = sent()
            write_logs(folder, records, [r['request_id'] for r in records[:12]])
            self.assertEqual(chunks.coverage(folder, records), {'envoy': .9, 'opa': .9})

    def test_union_summary(self):
        records = [dict(chunk_id=str(i), t_start=a, t_end=b, status=s, scenario_mix=MIX)
                   for i, (a, b, s) in enumerate([(0, 7200, 'valid'), (3600, 10800, 'valid'), (10800, 20000, 'invalid')])]
        self.assertEqual(chunks.summary(records)['valid_background_hours'], 3)
        self.assertEqual(chunks.summary(records)['invalid_chunks'], 1)

    def test_invalid_chunks_do_not_stop_before_three(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); stop = threading.Event(); closed = []
            bg = SimpleNamespace(stop=stop, error=None, actors=[SimpleNamespace(name='victim01')],
                                 close=lambda: closed.append(True), start=lambda: None, lock=threading.Lock())
            def fail(*args): raise RuntimeError('sensitive output must not be persisted')
            campaign = chunks.Campaign(bg, {'loki': 'unused'}, Path(tmp), clock, snapshot=fail)
            campaign.run(2, 7200)
            records = chunks.rows(Path(tmp)/'chunks.jsonl')
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0]['status'], 'invalid')
            self.assertNotIn('sensitive', json.dumps(records))
            self.assertTrue(closed)
            self.assertEqual(json.loads((Path(tmp)/'chunks-summary.json').read_text())['invalid_chunks'], 2)

    def test_successful_chunk_with_fake_clock(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); clock = Clock(); start = clock.time(); records = sent(int(start), int(start+7200))
            # Place an own-list at the first request for this fake run.
            records[0]['path'] = OWN
            (out/'background.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in records))
            bg = SimpleNamespace(stop=threading.Event(), error=None, actors=[SimpleNamespace(name='victim01')],
                                 close=lambda: None, start=lambda: None, lock=threading.Lock())
            def snapshot(target, compare=None): target.write_text('{"passed":true}')
            def export(loki, a, b, target):
                self.assertEqual(a, start-180); self.assertEqual(b, start+7200)
                write_logs(target, records)
                return {'passed': True}
            campaign = chunks.Campaign(bg, {'loki': 'unused'}, out, clock, snapshot=snapshot, export=export)
            campaign.run(1, 7200)
            self.assertEqual(chunks.rows(out/'chunks.jsonl')[0]['status'], 'valid')
            self.assertEqual(chunks.summary(campaign.entries)['valid_background_hours'], 2)

    def test_secrets_redacted_before_export(self):
        body = {'input': {'headers': {'cookie': 'SECRET', 'authorization': 'SECRET', 'x-request-id': 'ok'}},
                'access_token': 'SECRET', 'sid': 'SECRET'}
        def query(*args): return [dict(stream={'job': 'envoy-access'}, values=[['1', json.dumps(body)]])]
        def export(*args):
            result = chunks.exporter.query('unused')
            self.assertNotIn('SECRET', json.dumps(result))
            self.assertIn('ok', json.dumps(result))
            return {'passed': True}
        with patch.object(chunks.exporter, 'query', query), patch.object(chunks.exporter, 'export', export):
            self.assertTrue(chunks.safe_export('unused', 0, 1, 'unused')['passed'])


class ResilientChunkTests(unittest.TestCase):
    def fake_campaign(self, out, clock, bad_snapshots=(), missing_exports=(), outage_attempts=0):
        bg = SimpleNamespace(stop=threading.Event(), error={'reason': 'past_error'},
                             actors=[SimpleNamespace(name='victim01')], close=lambda: None,
                             start=lambda: None, lock=threading.Lock())
        calls = []
        def snapshot(target, compare=None):
            number = int(target.parent.name.split('-')[0][1:])
            if number in bad_snapshots: raise RuntimeError('policy mismatch')
            target.write_text('{"passed": true}')
        def export(loki, a, b, target):
            calls.append(target)
            if len(calls) <= outage_attempts:
                target.mkdir(parents=True)
                (target/'failed.txt').write_text('previous failed attempt')
                raise ConnectionError('private response must never be copied to reason')
            start = int(a+180)
            records = sent(start, int(b))
            with (out/'background.jsonl').open('a') as file:
                for r in records: file.write(json.dumps(r)+'\n')
            number = int(target.name.split('-')[0][1:])
            missing = [r['request_id'] for r in records[:10]] if number in missing_exports else []
            write_logs(target, records, missing)
            return {'passed': True}
        return chunks.Campaign(bg, {'loki': 'unused'}, out, clock, snapshot=snapshot, export=export), calls

    def test_invalid_then_valid_still_runs_and_only_valid_hours_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); clock = Clock()
            campaign, _ = self.fake_campaign(out, clock, bad_snapshots=(1,))
            result = campaign.run(2, 7200)
            self.assertEqual([c['status'] for c in campaign.entries], ['invalid', 'valid'])
            self.assertEqual(result['valid_background_hours'], 2)
            self.assertEqual(result['consecutive_invalid_chunks'], 0)
            self.assertIsNone(result['stop_reason'])

    def test_three_consecutive_invalid_stops_without_fourth_chunk(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); clock = Clock()
            campaign, _ = self.fake_campaign(out, clock, bad_snapshots=(1, 2, 3, 4))
            with self.assertRaisesRegex(chunks.RunnerStopped, 'three_consecutive'):
                campaign.run(4, 7200)
            self.assertEqual(len(campaign.entries), 3)
            self.assertFalse((out/'c0004-campaign-v7').exists())
            result = json.loads((out/'chunks-summary.json').read_text())
            self.assertEqual(result['invalid_chunks'], 3)
            self.assertEqual(result['valid_background_hours'], 0)
            self.assertEqual(result['stop_reason'], 'three_consecutive_invalid_chunks')

    def test_valid_chunk_resets_invalid_streak(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); clock = Clock()
            campaign, _ = self.fake_campaign(out, clock, bad_snapshots=(1, 2, 4, 5))
            result = campaign.run(5, 7200)
            self.assertEqual([c['status'] for c in campaign.entries], ['invalid', 'invalid', 'valid', 'invalid', 'invalid'])
            self.assertEqual(result['consecutive_invalid_chunks'], 2)
            self.assertEqual(result['valid_background_hours'], 2)

    def test_coverage_threshold_remains_95_percent(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); clock = Clock()
            campaign, _ = self.fake_campaign(out, clock, missing_exports=(1,))
            campaign.run(2, 7200)
            self.assertEqual([c['status'] for c in campaign.entries], ['invalid', 'valid'])
            self.assertIn('http_or_opa_coverage_below_95pct', campaign.entries[0]['reason'])

    def test_short_loki_outage_retries_in_new_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); clock = Clock()
            campaign, calls = self.fake_campaign(out, clock, outage_attempts=2)
            campaign.run(1, 7200)
            self.assertEqual(campaign.entries[0]['status'], 'valid')
            self.assertEqual(len(set(calls)), 3)
            self.assertTrue((calls[0]/'failed.txt').exists())
            self.assertTrue((calls[1]/'failed.txt').exists())
            self.assertTrue((out/'raw/c0001-campaign-v7').is_dir())
            self.assertFalse(calls[2].exists())
            self.assertEqual(chunks.rows(out/'outages.jsonl')[-1]['event'], 'recovered')

    def test_long_kubectl_outage_stops_and_marks_current_chunk_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); clock = Clock()
            campaign, _ = self.fake_campaign(out, clock)
            def unreachable(*args): raise ConnectionError('credentials')
            campaign.snapshot = unreachable
            with self.assertRaises(chunks.RunnerStopped): campaign.run(28, 21600)
            self.assertEqual(len(campaign.entries), 1)
            self.assertEqual(campaign.entries[0]['status'], 'invalid')
            self.assertEqual(clock.time(), 11800)
            self.assertNotIn('credentials', (out/'outages.jsonl').read_text())
            self.assertIn('outage_budget_exhausted:kubectl', (out/'chunks-summary.json').read_text())

    def test_sigterm_or_sigint_stops_and_records_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); clock = Clock()
            campaign, _ = self.fake_campaign(out, clock)
            original = clock.sleep
            def sleep(seconds):
                original(seconds)
                if clock.time() >= 10020: campaign.bg.stop.set()
            clock.sleep = sleep
            with self.assertRaises(chunks.RunnerStopped): campaign.run(28, 21600)
            self.assertEqual(len(campaign.entries), 1)
            self.assertEqual(campaign.entries[0]['status'], 'invalid')
            self.assertEqual(campaign.entries[0]['t_end'], 10020)

    def test_168_hours_default_dry_run_no_output_created(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)/'new'
            result = subprocess.run([sys.executable, str(chunks.ROOT/'tests/campaign_background_v7.py'),
                                     'run', '--out', str(target), '--dry-run'],
                                    check=True, capture_output=True, text=True)
            plan = json.loads(result.stdout)
            self.assertEqual(plan['hours'], 168)
            self.assertEqual(plan['chunks'], 28)
            self.assertEqual(plan['chunk_hours'], 6)
            self.assertFalse(target.exists())


class ResumeAndMergeTests(unittest.TestCase):
    def entry(self, number, start, end, status='valid'):
        return dict(chunk_id=f'c{number:04d}-campaign-v7', t_start=start, t_end=end,
                    status=status, scenario_mix=MIX)

    def ledger(self, path, entries):
        path.write_text(''.join(json.dumps(e)+'\n' for e in entries))

    def test_resume_does_not_modify_source_and_numbers_continue(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp)/'old'; new = Path(tmp)/'new'; old.mkdir(); new.mkdir()
            completed = self.entry(1, 1000, 8200)
            self.ledger(old/'chunks.jsonl', [completed])
            unfinished = old/'c0002-campaign-v7'; unfinished.mkdir()
            marker = dict(chunk_id=unfinished.name, t_start=8215, planned_end=15415)
            (unfinished/'chunk-start.json').write_text(json.dumps(marker))
            before = {str(p.relative_to(old)): p.read_bytes() for p in old.rglob('*') if p.is_file()}
            recovery = chunks.continuation(old, 10000)
            self.assertEqual(recovery['next_number'], 3)
            self.assertEqual(recovery['recovered_chunks'][0]['status'], 'invalid')
            self.assertEqual(recovery['recovered_chunks'][0]['t_end'], 10000)
            clock = Clock()
            campaign, _ = ResilientChunkTests().fake_campaign(new, clock)
            campaign.run(1, 7200, resumed=recovery)
            entries = chunks.rows(new/'chunks.jsonl')
            self.assertEqual([e['chunk_id'] for e in entries], ['c0002-campaign-v7', 'c0003-campaign-v7'])
            self.assertEqual([e['status'] for e in entries], ['invalid', 'valid'])
            after = {str(p.relative_to(old)): p.read_bytes() for p in old.rglob('*') if p.is_file()}
            self.assertEqual(before, after)
            merged = Path(tmp)/'merged.jsonl'
            result = chunks.merge(merged, [old/'chunks.jsonl', new/'chunks.jsonl'])
            self.assertEqual(result['valid_background_hours'], 4)
            self.assertEqual(result['invalid_chunks'], 1)

    def test_unknown_or_partial_checkpoint_is_never_credited(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); folder = out/'c0009-campaign-v7'; folder.mkdir()
            (folder/'chunk-start.json').write_text('{"chunk_id":')
            recovery = chunks.continuation(out, 10000)
            self.assertEqual(recovery['next_number'], 10)
            entry = recovery['recovered_chunks'][0]
            self.assertEqual(entry['status'], 'invalid')
            self.assertTrue(entry['interval_unknown'])
            self.assertEqual(chunks.summary([entry])['valid_background_hours'], 0)

    def test_torn_last_append_is_not_counted_as_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.ledger(out/'chunks.jsonl', [self.entry(1, 0, 7200)])
            with (out/'chunks.jsonl').open('a') as file:
                file.write('{"chunk_id":"c0002-campaign-v7","status":"valid"')
            folder = out/'c0002-campaign-v7'; folder.mkdir()
            (folder/'chunk-start.json').write_text(json.dumps(dict(chunk_id=folder.name, t_start=7215, planned_end=14415)))
            recovery = chunks.continuation(out, 10000)
            self.assertEqual(recovery['next_number'], 3)
            self.assertEqual(len(recovery['recovered_chunks']), 1)
            merged = out/'merged.jsonl'
            chunks.merge(merged, [out/'chunks.jsonl'])
            self.assertEqual(len(chunks.rows(merged)), 1)
            self.assertEqual(chunks.summary(chunks.rows(merged))['valid_background_hours'], 2)

    def test_merge_refuses_duplicates_overlaps_even_invalid_and_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); a = out/'a.jsonl'; b = out/'b.jsonl'; target = out/'merged.jsonl'
            self.ledger(a, [self.entry(1, 0, 7200)])
            for entry in (self.entry(1, 7200, 14400), self.entry(2, 7100, 14400),
                          self.entry(2, 7100, 14400, 'invalid')):
                self.ledger(b, [entry])
                with self.assertRaises(ValueError): chunks.merge(target, [a, b])
                self.assertFalse(target.exists())
            self.ledger(b, [self.entry(2, 7200, 14400)])
            self.assertEqual(chunks.merge(target, [a, b])['valid_background_hours'], 4)
            original = target.read_bytes()
            with self.assertRaises(ValueError): chunks.merge(target, [a, b])
            self.assertEqual(original, target.read_bytes())

    def test_malformed_committed_line_is_not_silently_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'chunks.jsonl'; path.write_text('{broken}\n')
            with self.assertRaises(ValueError): chunks.continuation(tmp, 10000)

    def test_completed_last_chunk_is_not_marked_invalid_and_streak_is_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.ledger(out/'chunks.jsonl', [self.entry(1, 0, 100, 'invalid'), self.entry(2, 100, 200, 'invalid')])
            (out/'c0002-campaign-v7').mkdir()
            recovery = chunks.continuation(out, 10000)
            self.assertEqual(recovery['recovered_chunks'], [])
            self.assertEqual(recovery['consecutive_invalid'], 2)
            self.assertEqual(recovery['next_number'], 3)

    def test_repeated_resume_preserves_existing_invalid_streak(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out/'chunks.jsonl').write_text('')
            (out/'continuation.json').write_text(json.dumps(dict(consecutive_invalid=3, recovered_chunks=[], next_number=9)))
            state = chunks.continuation(out, 10000)
            self.assertEqual(state['consecutive_invalid'], 3)
            self.assertEqual(state['next_number'], 9)

    def test_merge_cli_creates_acceptance_ledger_without_modifying_sources(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp); a = out/'a.jsonl'; b = out/'b.jsonl'; target = out/'merged.jsonl'
            self.ledger(a, [self.entry(1, 0, 7200)])
            self.ledger(b, [self.entry(2, 7200, 14400)])
            result = subprocess.run([sys.executable, str(chunks.ROOT/'tests/campaign_chunks_v7.py'), 'merge',
                                     '--out', str(target), str(a), str(b)],
                                    capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(result.stdout)['valid_background_hours'], 4)
            self.assertEqual(len(chunks.rows(target)), 2)


class CoverageNullInputTest(unittest.TestCase):
    def test_opa_row_with_null_input_does_not_break_coverage(self):
        import gzip, json, tempfile
        from pathlib import Path
        import campaign_chunks_v7 as m
        with tempfile.TemporaryDirectory() as d:
            ok = {'input': {'attributes': {'request': {'http': {'headers': {'x-request-id': 'r1'}}}}}}
            bad = {'decision_id': 'x', 'error': 'invalid semicolon separator in query', 'input': None}
            for stream, rows in (('envoy', [{'trace_id': 'r1'}]), ('opa', [ok, bad])):
                with gzip.open(Path(d) / (stream + '.jsonl.gz'), 'wt') as f:
                    for r in rows:
                        f.write(json.dumps({'line': json.dumps(r)}) + '\n')
            self.assertEqual(m.coverage(d, [{'request_id': 'r1'}]), {'envoy': 1.0, 'opa': 1.0})
