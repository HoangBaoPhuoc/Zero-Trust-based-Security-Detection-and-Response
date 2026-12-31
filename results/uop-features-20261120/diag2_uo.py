import sys, warnings; warnings.filterwarnings('ignore')
exec(open(sys.argv[0].replace('diag2_uo.py','eval_uo.py')).read().split("res = []")[0])
neg = d[d.cls == 'neg']
x = neg[neg.cross_owner_object_count > 0]
print('benign cross>0 by entity:', x.entity.value_counts().head(8).to_dict(), '| label:', x.label.value_counts().to_dict())
print('benign cross>0 windows: cross objs median', x.cross_owner_object_count.median(), 'uniq_obj_30m', x.uniq_obj_30m.median())
cols = ['unique_object_count', 'resp_bytes_mean', 'bytes_per_obj', 'uo_n_req', 'gap_min', 'uniq_obj_30m', 'uniq_obj_2h', 'cross_obj_2h', 'obj_req_ratio']
print(d.groupby('cls')[cols].median().round(2).to_string())
print(d.groupby('cls')[cols].quantile(.99).round(2).to_string())
print('windows/entity by class (top):'); print(d.groupby(['cls', 'entity']).size().unstack(0).fillna(0).astype(int).sort_values('neg', ascending=False).head(8).to_string())
G = {'short(window)': ['unique_object_count', 'uo_n_req', 'obj_req_ratio', 'obj_per_min'],
     'long(30m/2h)': ['uniq_obj_30m', 'uniq_obj_2h', 'new_pair_30m', 'new_pair_2h'],
     'bytes': ['resp_bytes_sum', 'resp_bytes_mean', 'bytes_per_obj'],
     'timing': ['gap_min', 'uo_gap_mean'],
     'permission/owner': ['cross_owner_object_count', 'new_user_owner_pair_count', 'cross_owner_req_share', 'cross_owner_ok_count', 'cross_owner_bytes', 'n_distinct_owners', 'cross_obj_30m', 'cross_obj_2h', 'cross_owner_ok_2h', 'max_obj_popularity', 'new_user_object_pair_count'],
     'status': ['err_rate', 'n_403_404', 'pdp_deny_count']}
ALL = [c for g in G.values() for c in g] + ['uniq_obj_vs_base']
from sklearn.metrics import roc_auc_score
def ev(cols, model):
    scs = run(cols, 'novelty'); s = scs[model]; o = []
    for pos in ['burst', 'slow']:
        m = d.cls.isin(['neg', pos]).to_numpy(); y = (d.cls[m] == pos).astype(int).to_numpy(); ss = s[m]
        o += [roc_auc_score(y, ss), rate(ss, y, .01), rate(ss, y, .05)]
    return o
rows = []
for model in ['IsolationForest', 'OneClassSVM']:
    rows.append(['ALL', model] + ev(ALL, model))
    for g, c in G.items():
        rows.append(['only ' + g, model] + ev(c, model))
        rows.append(['ALL minus ' + g, model] + ev([k for k in ALL if k not in c], model))
print(pd.DataFrame(rows, columns=['features', 'model', 'burstROC', 'burstR@1', 'burstR@5', 'slowROC', 'slowR@1', 'slowR@5']).round(3).to_string(index=False))
