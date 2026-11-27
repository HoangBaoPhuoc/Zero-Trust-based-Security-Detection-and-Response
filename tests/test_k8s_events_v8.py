import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k8s_events_v8 as ev


def event(uid, count=1, last='2026-11-19T10:00:00Z', message='Back-off restarting failed container'):
    return dict(metadata=dict(namespace='crapi', uid=uid), involvedObject=dict(kind='Pod', name='bff-1'), type='Warning',
                reason='BackOff', message=message, count=count, firstTimestamp='2026-11-19T09:00:00Z', lastTimestamp=last,
                source=dict(component='kubelet'))


class Events(unittest.TestCase):
    def test_each_distinct_state_is_written_once(self):
        calls = iter([{'ctx-aws': [event('u1')], 'ctx-openstack': [event('u2')]},
                      {'ctx-aws': [event('u1'), event('u1', count=2, last='2026-11-19T10:05:00Z')], 'ctx-openstack': [event('u2')]}])
        state = {}
        def fetcher(ctx):
            if ctx == 'ctx-aws':
                state['round'] = next(calls)
            return state['round'][ctx]
        with tempfile.TemporaryDirectory() as tmp:
            seen = set()
            self.assertEqual(ev.collect_once(tmp, seen, fetcher)[0], 2)
            self.assertEqual(ev.collect_once(tmp, seen, fetcher)[0], 1)            # only the updated count of u1 is new
            rows = [json.loads(l) for l in (Path(tmp) / 'events.jsonl').read_text().splitlines()]
        self.assertEqual(len(rows), 3)
        self.assertEqual({r['ctx'] for r in rows}, {'ctx-aws', 'ctx-openstack'})

    def test_one_unreachable_cluster_does_not_stop_the_other(self):
        def fetcher(ctx):
            if ctx == 'ctx-aws':
                raise TimeoutError('no answer')
            return [event('u9')]
        with tempfile.TemporaryDirectory() as tmp:
            new, errors = ev.collect_once(tmp, set(), fetcher)
            self.assertEqual(new, 1)
            self.assertEqual(errors, [('ctx-aws', 'TimeoutError')])
            self.assertTrue((Path(tmp) / 'errors.jsonl').exists())

    def test_secret_in_message_is_redacted(self):
        def fetcher(ctx):
            return [event('u3', message='failed with password=hunter2222 for x')] if ctx == 'ctx-aws' else []
        with tempfile.TemporaryDirectory() as tmp:
            ev.collect_once(tmp, set(), fetcher)
            self.assertNotIn('hunter2222', (Path(tmp) / 'events.jsonl').read_text())


if __name__ == '__main__':
    unittest.main()
