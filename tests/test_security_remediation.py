"""Security and measurement regressions from the November 16 audit."""
import ast
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'ml'), str(ROOT/'tests')]
import pandas as pd
import score
from audit_thesis_dataset import union_seconds


def functions(path, names, namespace=None):
    tree = ast.parse((ROOT/path).read_text())
    selected = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in names
                or isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in n.targets)]
    env = dict(namespace or {})
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), 'exec'), env)
    return env


class RemediationTests(unittest.TestCase):
    def test_admin_read_write_and_ordinary_bola_boundaries(self):
        rbac = functions(Path('services/bff/main.py'),
            {'_rbac_ok', '_ADMIN_PREFIXES', '_MECHANIC_PREFIXES', '_WRITE_METHODS'})['_rbac_ok']
        for prefix in ['/workshop/api/management/users/all?limit=1', '/identity/api/v2/admin/videos/1']:
            for method in ['GET', 'HEAD', 'OPTIONS', 'POST', 'DELETE']:
                for role in ['crapi-user', 'crapi-mechanic', 'soc-analyst']:
                    self.assertFalse(rbac([role], method, prefix), (role, method, prefix))
                self.assertTrue(rbac(['crapi-admin'], method, prefix))
        for path in ['/identity/api/v2/vehicle/foreign/location', '/workshop/api/mechanic/mechanic_report?report_id=1']:
            self.assertTrue(rbac(['crapi-user'], 'GET', path))
        self.assertFalse(rbac([], 'GET', '/identity/api/v2/user/dashboard'))
        self.assertFalse(rbac(['crapi-mechanic'], 'TRACE', '/workshop/api/mechanic/mechanic_report'))

    def test_elapsed_exposure_removes_overlap(self):
        self.assertEqual(union_seconds([(0, 100), (50, 150), (200, 250)]), 200)
        with self.assertRaises(ValueError): union_seconds([(100, 0)])

    def test_duplicate_shadow_window_is_not_reposted_after_restart(self):
        rows = pd.DataFrame([dict(entity='victim01', window_start=0., window_end=300.,
                                  risk=.9, alert=True)])
        bundle = dict(scope='user', model_id='model-A', feature_cols=['n_req'], threshold=.5)
        with tempfile.TemporaryDirectory() as out, patch.object(score, '_post_alert') as post:
            self.assertEqual(score.emit(rows, bundle, out, True, 'unused'), 1)
            self.assertEqual(score.emit(rows, bundle, out, True, 'unused'), 0)
            self.assertEqual(post.call_count, 1)
            self.assertEqual(score.emit(rows, dict(bundle, model_id='model-B'), out, False, 'unused'), 1)

    def test_incident_passes_scored_interval_before_bundle_creation(self):
        record = dict(entity='victim01', window_start=10., window_end=310., ts='2026-11-16T10:00:00Z',
                      risk=.9, threshold=.5, model_scope='user', score_id='one')
        with patch.object(score, '_post_json', return_value={'evidence_id':'x'}) as post:
            score._post_alert('http://unused', record)
        alert = post.call_args_list[0].args[1]
        self.assertEqual((alert['window_start'], alert['window_end']), (10.,310.))
        self.assertEqual(alert['entity'], 'victim01')

    def test_loki_failure_is_partial_and_scored_interval_used(self):
        async def query(q, start, end, limit):
            self.assertEqual((start, end), (10_000_000_000, 310_000_000_000))
            if 'opa' in q: raise TimeoutError('unavailable')
            return []
        env = functions(Path('services/incident-analyzer/main.py'), {'_evidence_interval','_collect_bundle'},
            dict(GenericAlert=SimpleNamespace, EVIDENCE_JOBS=['opa-decisions','envoy-access'],
                 EVIDENCE_LIMIT_PER_JOB=100, _EXACT_QUERY={}, _loki_range=query))
        alert = SimpleNamespace(window_start=10., window_end=310., source_ip=None, attack_type='bola')
        bundle, queries, errors, start, end = asyncio.run(env['_collect_bundle'](alert))
        self.assertEqual(errors, {'opa-decisions':'TimeoutError'})
        self.assertEqual(bundle['envoy-access'], [])
        self.assertEqual((start,end), (10.,310.))


class ProspectiveTests(unittest.TestCase):
    def test_common_deadline_and_restart_preserve_first_observation(self):
        import online_shadow_v4 as online
        from test_collection_code_fix import event
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'state.sqlite3'
            store=online.Store(path, {'model':'frozen'})
            store.observe([event(900)], 950)
            store.observe([event(901,stream='opa',decision=True,code=None)], 1001)
            store.observe([event(900)], 1100)
            groups, observed=store.as_of(1000, 1000)
            self.assertEqual(len(groups['u']), 1)
            self.assertEqual(observed['u'], 950)
            store.db.close()
            store=online.Store(path, {'model':'frozen'})
            groups, observed=store.as_of(1000, 1000)
            self.assertEqual(len(groups['u']), 1)
            self.assertEqual(observed['u'], 950)
            with self.assertRaises(ValueError): online.Store(path, {'model':'different'})
            with self.assertRaises(ValueError): store.observe([dict(event(900),label='attack')], 1100)

    def test_prospective_features_match_offline_contract_and_gate_history(self):
        import online_shadow_v4 as online
        import feature_contract as fc
        import ab_features as ab
        from test_collection_code_fix import event
        events=[event(100),event(9800,rid='x'),event(9800.1,stream='opa',rid='x',code=None,decision=True)]
        with tempfile.TemporaryDirectory() as tmp:
            store=online.Store(Path(tmp)/'s.sqlite3', {'model':'frozen'})
            store.observe(events[:1], 100)
            store.observe(events[1:], 9850)
            row=online.rows_as_of(store, 9960, 9990)[0]
            timeline=ab.Timeline('u',events,ab.History())
            expected=fc.window_features(timeline,timeline.window(9660,9960),9660,9960)
            self.assertEqual({c:row[c] for c in fc.A_COLS+fc.B_COLS},
                             {c:expected[c] for c in fc.A_COLS+fc.B_COLS})
            self.assertFalse(row['ineligible_reasons'])
            cold=online.Store(Path(tmp)/'cold.sqlite3', {'model':'frozen'})
            cold.observe(events, 9850)
            self.assertIn('prospective_history_warmup',online.rows_as_of(cold,9960,9990)[0]['ineligible_reasons'])

    def test_v4_blocked_attack_keeps_origin_independent_from_outcome(self):
        import thesis_collection_v4 as v4
        fixture=dict(vehicle_id='one',email='owner@lab',vin='v')
        self.assertEqual(v4.outcome('vehicle_location','attacker','owner',fixture,403,{}),'denied_or_unavailable')
        protocol=json.loads((ROOT/'docs/THESIS-COLLECTION-V4.example.json').read_text())
        plan=v4.make_plan(protocol)
        self.assertEqual({e['workflow'] for e in plan},{'vehicle_location','mechanic_report'})
        for pair in {e['pair_id'] for e in plan}:
            arms=[e for e in plan if e['pair_id']==pair]
            self.assertEqual({e['label'] for e in arms},{'benign','attack'})


class OriginAndFreezeTests(unittest.TestCase):
    def test_blocked_bola_is_positive_and_passes_origin_quality(self):
        import collection_quality
        from test_collection_code_fix import QualityTests,event
        from request_origin_labels import RequestLabels
        rows,plan=QualityTests().fixture()
        for row in rows:
            row.update(label_contract='request-origin-v4',origin_label=row['verified_label'],
                       actual_outcome='denied_or_unavailable' if row['verified_label']=='attack' else 'own_read_verified')
            if row['verified_label']=='attack':row['http_code']=403
        self.assertTrue(collection_quality.validate(rows,plan)['passed'])
        attack=next(r for r in rows if r['origin_label']=='attack')
        observed=event(attack['start'],rid=attack['request_id'],path=attack['path'],code='403')
        observed['entity']=attack['entity']
        extra=event(attack['start']+.1,rid='unknown',path='/context')
        extra['entity']=attack['entity']
        labels=RequestLabels(rows)
        result,run=labels.label(attack['entity'],0,1,[observed,extra],None)
        self.assertEqual(result,'attack')
        self.assertEqual(run['run_id'],attack['episode_id'])
        self.assertEqual(labels.label(attack['entity'],0,1,[extra],None),('attack_idle',None))
        attack['actual_outcome']='authentication_failed'
        self.assertFalse(collection_quality.validate(rows,plan)['passed'])

    def test_plan_freeze_rejects_retroactive_or_changed_source(self):
        import confirmation_plan as freeze
        start=10000
        plan=dict(version=1,role='prospective_confirmation',start=start,end=start+1000000,
            background_intervals=[dict(start=start,end=start+540000,scenario_mix=['legitimate_reads','multi_object'])],
            attack_units=[dict(unit_id=str(i),pair_id=str(i),actor='actor',workflow='vehicle_location',
                variant_group='holdout:manual' if i%2 else 'train:burst',start=start+i*8000,
                end=start+i*8000+60,partition='confirmation',reset_requirements=['new session','verify objects']) for i in range(100)],
            buffer_seconds=7500,target_fpr=.01,minimum_bola_units=100,minimum_background_hours=150,
            seed=1,stopping_rule='fixed_schedule_no_optional_stopping')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);model=root/'model';model.write_text('frozen model')
            source=root/'source';source.write_text('v1')
            with self.assertRaises(ValueError):freeze.freeze(plan,model,[source],root/'past',now=start+1)
            freeze.freeze(plan,model,[source],root/'freeze',now=start-1)
            self.assertEqual(freeze.verify(root/'freeze',start)['summary']['planned_bola_units'],100)
            source.write_text('v2')
            with self.assertRaises(ValueError):freeze.verify(root/'freeze',start)


if __name__ == '__main__': unittest.main()
