"""Unsupervised / novelty detection of BOLA on user-object-permission window features (active windows only).
Labels used ONLY for scoring. Training: benign windows of the training folds (novelty) or all windows (fully unsupervised).
Folds: 5 interleaved chunk folds. Positives: BOLA attack windows, reported separately for burst (train:*) and slow-drip (holdout:*).
Negatives: benign / benign_noise active windows. Other attack types are excluded from negatives and reported as 'other-attack alarm rate'."""
import sys, warnings; warnings.filterwarnings('ignore')
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler, QuantileTransformer
from sklearn.metrics import average_precision_score, roc_auc_score
S = Path(__file__).parent
R = Path('/home/usr_23520414_gm_uit_edu_vn/KLTN/Zero-Trust-based-Security-Detection-and-Response/results')
K = ['chunk_id', 'entity', 'window_start']
base = pd.read_csv(R/'b-directions-20261114/features/features.csv.gz', low_memory=False)
uo = pd.read_csv(S/'uo_all.csv.gz').rename(columns={'n_req':'uo_n_req','gap_mean':'uo_gap_mean'})
zo = pd.read_csv(S/'zo_all.csv.gz') if False else None
d = base.merge(uo.drop(columns=[], errors='ignore'), on=K, how='left')
d = d[d.uo_active == 1].copy()
vg = d.variant_group.fillna('')
d['cls'] = np.select([d.label.isin(['benign', 'benign_noise']),
                      (d.scenario == 'bola') & (d.label == 'attack') & vg.str.startswith('train'),
                      (d.scenario == 'bola') & (d.label == 'attack') & vg.str.startswith('holdout')],
                     ['neg', 'burst', 'slow'], default='other')   # attack_idle + other attack types -> 'other'
d['other_attack'] = (d.label == 'attack') & (d.scenario != 'bola')
d.loc[(d.label == 'attack_idle'), 'cls'] = 'idle'
print(d.cls.value_counts().to_dict(), '| other-attack windows', int(d.other_attack.sum()))
chunks = sorted(d.chunk_id.unique()); folds = [chunks[i::5] for i in range(5)]

SUP = ['unique_object_count', 'resp_bytes_sum', 'resp_bytes_mean', 'new_user_owner_pair_count', 'cross_owner_object_count']
EXTRA = ['uo_n_req', 'obj_req_ratio', 'new_user_object_pair_count', 'cross_owner_req_share', 'cross_owner_ok_count', 'cross_owner_bytes',
         'n_distinct_owners', 'err_rate', 'n_403_404', 'pdp_deny_count', 'gap_min', 'uo_gap_mean', 'obj_per_min', 'bytes_per_obj',
         'uniq_obj_30m', 'uniq_obj_2h', 'cross_obj_30m', 'cross_obj_2h', 'new_pair_30m', 'new_pair_2h', 'cross_owner_ok_2h',
         'uniq_obj_vs_base', 'max_obj_popularity']
SETS = {
  'B_CORE (hiện tại: SPIFFE/PDP)': [c for c in d.columns if c.startswith('b_')],
  'Chị gợi ý (5 feature)':          SUP,
  'Chị gợi ý + AI mở rộng':         SUP + EXTRA,
}
# earlier OPA-only graph features (D1 session) for reference
try:
    zg = pd.read_csv(S.parent/'..'/'b399d508-1500-4695-8d3b-4dba30dc99cc/scratchpad/zo_all.csv.gz'); 
except Exception: zg = None

def rate(s, y, fpr):
    return float((s[y == 1] > np.quantile(s[y == 0], 1 - fpr)).mean())

def models(X):
    return {
     'IsolationForest': IsolationForest(n_estimators=300, max_samples=256, random_state=0, n_jobs=2),
     'LOF': LocalOutlierFactor(n_neighbors=35, novelty=True),
     'OneClassSVM': OneClassSVM(nu=0.02, gamma='scale'),
    }

def run(cols, mode):
    out = {}
    X = d[cols].astype(float).fillna(0.0).to_numpy()
    for name in ['IsolationForest', 'LOF', 'OneClassSVM']:
        sc = np.full(len(d), np.nan)
        for fo in folds:
            te = d.chunk_id.isin(fo).to_numpy()
            tr = ~te if mode == 'unsup' else (~te & (d.cls == 'neg').to_numpy())
            qt = QuantileTransformer(n_quantiles=200, output_distribution='normal', random_state=0).fit(X[tr])
            m = models(X)[name].fit(qt.transform(X[tr]))
            sc[te] = -m.score_samples(qt.transform(X[te]))
        out[name] = sc
    return out

res = []
for sname, cols in SETS.items():
    for mode in ['novelty', 'unsup']:
        scs = run(cols, mode)
        for mname, s in scs.items():
            for pos in ['burst', 'slow']:
                m = d.cls.isin(['neg', pos]).to_numpy(); y = (d.cls[m] == pos).astype(int).to_numpy()
                ss = s[m]; neg_s = s[(d.cls == 'neg').to_numpy()]; thr = np.quantile(neg_s, .99)
                oth = (s[d.other_attack.to_numpy()] > thr).mean()
                res.append(dict(features=sname, train=mode, model=mname, target=pos, pos=int(y.sum()), neg=int((y == 0).sum()),
                                ROC=roc_auc_score(y, ss), PRAUC=average_precision_score(y, ss), R_at_1=rate(ss, y, .01), R_at_5=rate(ss, y, .05),
                                other_attack_alarm=oth))
r = pd.DataFrame(res)
pd.set_option('display.width', 250); pd.set_option('display.max_rows', 500)
r.round(3).to_csv(S/'eval_uo_results.csv', index=False)
print(r.round(3).to_string(index=False))
