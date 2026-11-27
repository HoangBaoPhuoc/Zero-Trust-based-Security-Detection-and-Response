import copy
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'ml'),str(ROOT/'tests')]
import ab_features as ab
import feature_contract as fc
import http_experiment_data as data
import bola_experiment as exp
import test_collection_code_fix as codefix
event=codefix.event


def protocol():
    return dict(role='development_only',partitions={'fit':['fit'],'calibration':['cal'],'selection':['sel']},
        minimum_history_seconds=7200,buffer_seconds=7500,target_fpr=.01,
        bootstrap_block_seconds=7500,bootstrap_repeats=100,seed=23520414,
        xgboost_params=dict(exp.PARAMS,n_estimators=5))


def frame(start=30000,prefix='p',blocks=6):
    rows=[]
    for i in range(blocks):
        base=start+i*15000
        for label in ('benign','attack'):
            for j in range(2):
                y=int(label=='attack');end=base+300+j*60+(600 if y else 0)
                row={c:float(1+y) for c in data.RECIPES['A_strong+B']}
                row.update(chunk_id=prefix,entity='actor'+str(i%2),window_start=end-300,window_end=end,
                    label=label,scenario='bola' if y else '',variant_group='train:burst',
                    run_id=prefix+str(i)+label,pair_id=prefix+str(i),hist_sec=10000,qa_n_http=2,
                    qa_decision_coverage=1.,qa_principal_coverage=1.,qa_cloud_coverage=1.)
                rows.append(row)
    return pd.DataFrame(rows)


def write_prepared(root,name,f):
    p=root/name;p.mkdir();f.to_csv(p/'features.csv.gz',index=False)
    schema=dict(data.semantic_schema(),role='fixture_only',availability_verified=False,
                background_hours_verified=False,input_sha256={},table_sha256=ab.sha256(p/'features.csv.gz'))
    (p/'schema.json').write_text(json.dumps(schema));return p


class HTTPControlsTests(unittest.TestCase):
    def test_current_request_does_not_make_own_object_familiar(self):
        e=event(10000,path='/vehicles/123')
        r=data.controls([e],9900,10200)
        self.assertEqual(r['hc_objects_unseen_30m'],1)
        self.assertEqual(r['hc_objects_prior_30m'],0)
    def test_half_open_boundaries_and_future(self):
        e=event(9900,path='/vehicles/123')
        a=data.controls([e],9900,10200)
        b=data.controls([e,event(10200,rid='future',path='/vehicles/999')],9900,10200)
        self.assertEqual(a,b)
        old=event(9899,rid='old',path='/vehicles/123')
        self.assertEqual(data.controls([old,e],9900,10200)['hc_objects_unseen_30m'],0)
    def test_OPA_and_metadata_cannot_change_HTTP_control(self):
        e=event(10000)
        self.assertEqual(data.controls([e],9900,10200),data.controls([e,dict(e,stream='opa',decision=False,label='attack',owner='victim')],9900,10200))
    def test_route_identity_not_just_entropy(self):
        a=data.controls([event(10000,path='/identity/api/v2/vehicle/123/location')],9900,10200)
        b=data.controls([event(10000,path='/community/api/v2/community/posts/123')],9900,10200)
        self.assertEqual(a['hc_n_route'],b['hc_n_route'])
        self.assertNotEqual(a['hc_identity_fraction'],b['hc_identity_fraction'])
    def test_prepare_rechecks_provenance_and_writes_loadable_schema(self):
        rows,plan=codefix.QualityTests().fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);traffic=root/'traffic';traffic.mkdir();base=root/'dataset';base.mkdir()
            (traffic/'plan.json').write_text(json.dumps(plan))
            ledger=traffic/'requests.jsonl';ledger.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            (base/'feature-schema.json').write_text(json.dumps(dict(format=fc.SCHEMA,A=fc.A_COLS,
                B_original=fc.B_COLS,source_sha256={str(ROOT/'ml/features.py'):ab.sha256(ROOT/'ml/features.py')})))
            (base/'collection-quality.json').write_text(json.dumps({'passed':True}))
            (base/'dataset-audit.json').write_text(json.dumps(dict(trace_quality={'passed':True},request_ledger_sha256=ab.sha256(ledger))))
            f=frame(blocks=1)
            ep=plan[0];f=f.iloc[:1].copy();f.loc[:,'entity']=ep['actor'];f.loc[:,'run_id']=ep['episode_id'];f.loc[:,'label']=ep['label']
            (base/'features').mkdir();f.to_csv(base/'features/c0001.csv.gz',index=False)
            cache=base/'events';cache.mkdir();p=cache/'c0001.jsonl.gz'
            e=event(float(f.iloc[0].window_start)+10);e['entity']=ep['actor']
            with gzip.open(p,'wt') as file:file.write(json.dumps([list(e[k]) if k=='objs' else e.get(k) for k in ab.CACHE_FIELDS])+'\n')
            (cache/'c0001.meta.json').write_text(json.dumps({'cache_sha256':ab.sha256(p)}))
            result=data.prepare(base,root/'prepared');out,schema=data.load(root/'prepared')
            self.assertEqual(result['rows'],1);self.assertEqual(out.iloc[0].hc_objects_unseen_30m,1)
            self.assertNotEqual(out.iloc[0].pair_id,ep['pair_id'])
            with p.open('ab') as file:file.write(b'changed')
            with self.assertRaisesRegex(ValueError,'provenance'):data.load(root/'prepared')


class GuardTests(unittest.TestCase):
    def test_protocol_cannot_include_confirmation(self):
        p=protocol();p['partitions']['confirmation']=['future']
        with self.assertRaisesRegex(ValueError,'fit/calibration'):exp.validate_protocol(p)
    def test_same_dataset_in_partitions_rejected(self):
        p=protocol();p['partitions']['calibration']=['fit']
        with self.assertRaisesRegex(ValueError,'reused'):exp.validate_protocol(p)
    def test_missing_history_and_buffer_rejected(self):
        p=protocol();p['minimum_history_seconds']=1800
        with self.assertRaises(ValueError):exp.validate_protocol(p)
    def test_nonfinite_protocol_cannot_disable_buffer(self):
        p=protocol();p['buffer_seconds']=float('nan')
        with self.assertRaisesRegex(ValueError,'finite'):exp.validate_protocol(p)
    def test_temporal_overlap_rejected(self):
        with self.assertRaisesRegex(ValueError,'buffer'):exp.check_splits({'fit':frame(),'calibration':frame(30060,'q')},7500)
    def test_pair_split_rejected(self):
        a=frame(blocks=1);b=frame(60000,blocks=1)
        with self.assertRaisesRegex(ValueError,'pair crosses'):exp.check_splits({'fit':a,'calibration':b},7500)
    def test_non_BOLA_positive_rejected(self):
        f=frame();f.loc[f.label.eq('attack'),'scenario']='bfla'
        with self.assertRaisesRegex(ValueError,'Only BOLA'):exp.validate_rows(f)
    def test_same_variant_cannot_be_train_and_holdout(self):
        f=frame();f.loc[f.pair_id.eq('p0'),'variant_group']='holdout:burst'
        with self.assertRaisesRegex(ValueError,'both train and holdout'):
            exp.check_variant_separation({'fit':f})

    def test_variant_overlap_across_partitions_is_rejected(self):
        a=frame();b=frame(150000,'cal');b['variant_group']='holdout:burst'
        with self.assertRaisesRegex(ValueError,'both train and holdout'):
            exp.check_variant_separation({'fit':a,'calibration':b})

    def test_holdout_pairs_removed_from_entire_development(self):
        f=frame();pair=f.pair_id.iloc[0];f.loc[f.pair_id.eq(pair),'variant_group']='holdout:slow'
        result,audit=exp.eligible(f,7200,True)
        self.assertNotIn(pair,set(result.pair_id));self.assertEqual(audit['heldout_windows_excluded'],4)
    def test_incomplete_pair_after_history_filter_fails(self):
        f=frame();f.loc[(f.pair_id=='p0') & f.label.eq('benign'),'hist_sec']=1800
        with self.assertRaisesRegex(ValueError,'Incomplete'):exp.eligible(f,7200,True)
    def test_threshold_ties_do_not_inflate_FPR(self):
        scores=np.ones(100,dtype=np.float32)*.5;cut=exp.threshold(scores,.01)
        self.assertFalse((scores.astype(np.float64)>=cut).any())
    def test_feature_allowlist_rejects_owner_or_label(self):
        with self.assertRaisesRegex(ValueError,'Unregistered'):exp.fit(frame(),fc.A_COLS+['owner'],exp.PARAMS,0)
    def test_pair_joins_neighboring_bootstrap_blocks(self):
        f=frame(blocks=1);f.loc[f.label.eq('attack'),'window_start']+=7500
        self.assertEqual(len(set(exp.clusters(f,7500))),1)
    def test_too_few_blocks_never_produces_significant_CI(self):
        f=frame(blocks=1);f['y']=f.label.eq('attack').astype(int)
        r=exp.difference_ci(f,f.y.to_numpy(),1-f.y.to_numpy(),protocol())
        self.assertIsNone(r['CI95'])
    def test_modified_table_and_schema_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=write_prepared(Path(tmp),'fit',frame())
            s=json.loads((p/'schema.json').read_text());s['A']+=['owner'];(p/'schema.json').write_text(json.dumps(s))
            with self.assertRaisesRegex(ValueError,'schema'):data.load(p)


class EndToEndTests(unittest.TestCase):
    def test_train_frozen_score_and_confirmation_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=protocol()
            for name,t in [('fit',30000),('cal',150000),('sel',270000)]:write_prepared(root,name,frame(t,name))
            cfg=root/'protocol.json';cfg.write_text(json.dumps(p));out=root/'experiment'
            report=exp.develop(cfg,out)
            self.assertEqual(set(report['metrics']),set(data.RECIPES)|set(exp.BASELINES))
            self.assertFalse(report['deployment_ready']);self.assertEqual(report['partition_sizes']['fit']['positive_windows'],12)
            bundle=exp.load_bundle(out/'bundle.joblib')
            with patch.object(exp,'runtime_versions',return_value={}):
                with self.assertRaisesRegex(ValueError,'dependency versions'):exp.load_bundle(out/'bundle.joblib')
            batch=exp.score(out/'bundle.joblib',root/'sel',root/'scores');self.assertEqual(batch['rows'],24)
            selection=pd.read_csv(out/'selection-predictions.csv.gz');scores=pd.read_csv(root/'scores/scores.csv.gz')
            for name in data.RECIPES:np.testing.assert_allclose(selection[name],scores[name])
            with self.assertRaisesRegex(ValueError,'after model freeze'):
                exp.confirm(out/'bundle.joblib',[root/'sel'],root/'bad-confirm')
            # Confirmation uses fixed models/cutoffs; its labels never trigger fitting/calibration.
            future=int(bundle['created_at']//60)*60+30000
            future_frame=frame(future,'future')
            future_frame.loc[future_frame.pair_id.eq('future0'),'variant_group']='holdout:slow'
            future_data=write_prepared(root,'future',future_frame)
            with patch.object(exp,'fit',side_effect=AssertionError('Must not fit on confirmation')),patch.object(exp,'threshold',side_effect=AssertionError('Must not calibrate on confirmation')):
                confirmation=exp.confirm(out/'bundle.joblib',[future_data],root/'confirmation')
            self.assertFalse(confirmation['thresholds_refit']);self.assertFalse(confirmation['proposal_acceptance_established'])
            self.assertEqual(confirmation['unseen_variants']['A+B']['positive_windows'],2)
            self.assertEqual(set(report['explanations']['A+B']['mean_absolute_tree_SHAP']),set(data.RECIPES['A+B']))
            invalid_unseen=frame(future,'seen-family');invalid_unseen['variant_group']='holdout:burst'
            invalid_data=write_prepared(root,'invalid-unseen',invalid_unseen)
            with self.assertRaisesRegex(ValueError,'already used in development'):
                exp.confirm(out/'bundle.joblib',[invalid_data],root/'bad-unseen-confirmation')
            repeated=write_prepared(root,'repeated-pair',frame(future,'fit'))
            with self.assertRaisesRegex(ValueError,'pair reused'):
                exp.confirm(out/'bundle.joblib',[repeated],root/'bad-pair-confirmation')
            # Batch scorer does not require labels, owner or pair metadata.
            plain=frame(270000,'sel').drop(columns=['label','scenario','variant_group','run_id','pair_id'])
            unlabeled=write_prepared(root,'unlabeled',plain)
            exp.score(out/'bundle.joblib',unlabeled,root/'unlabeled-scores')
            with (out/'bundle.joblib').open('ab') as file:file.write(b'changed')
            with self.assertRaisesRegex(ValueError,'digest'):exp.load_bundle(out/'bundle.joblib')

if __name__=='__main__':unittest.main()
