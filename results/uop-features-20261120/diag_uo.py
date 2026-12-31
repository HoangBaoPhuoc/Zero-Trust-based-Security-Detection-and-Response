import sys, warnings; warnings.filterwarnings('ignore')
exec(open(sys.argv[0].replace('diag_uo.py','eval_uo.py')).read().split("res = []")[0])
from sklearn.metrics import roc_auc_score
neg = d.cls == 'neg'
print('\n== benign windows with cross_owner_object_count>0:', int((d[neg].cross_owner_object_count > 0).sum()), 'of', int(neg.sum()))
for pos in ['burst', 'slow']:
    p = d.cls == pos
    print(pos, 'positives with cross>0 (rule recall):', round((d[p].cross_owner_object_count > 0).mean(), 3),
          '| with cross_owner_ok>0:', round((d[p].cross_owner_ok_count > 0).mean(), 3), '| new_user_owner_pair>0:', round((d[p].new_user_owner_pair_count > 0).mean(), 3))
print('\n== single-feature AUC (high=anomalous) / recall@FPR1% / benign FPR at threshold >0 ; burst | slow')
rows = []
for c in SUP + EXTRA:
    x = d[c].astype(float).fillna(0)
    row = dict(feature=c)
    for pos in ['burst', 'slow']:
        m = d.cls.isin(['neg', pos]); y = (d.cls[m] == pos).astype(int)
        row[pos + '_AUC'] = roc_auc_score(y, x[m]); 
        s = x[m].to_numpy(); yy = y.to_numpy()
        thr = np.quantile(s[yy == 0], .99)
        row[pos + '_R@1%'] = (s[yy == 1] > thr).mean()
    rows.append(row)
print(pd.DataFrame(rows).round(3).to_string(index=False))
OWNER = {'cross_owner_object_count', 'new_user_owner_pair_count', 'cross_owner_req_share', 'cross_owner_ok_count', 'cross_owner_bytes',
         'n_distinct_owners', 'cross_obj_30m', 'cross_obj_2h', 'cross_owner_ok_2h', 'max_obj_popularity'}
ABL = {'SUP without owner features': [c for c in SUP if c not in OWNER],
       'ALL without ANY owner/graph feature': [c for c in SUP + EXTRA if c not in OWNER]}
print('\n== ablation: remove owner/graph (cross-owner) features; novelty mode')
out = []
for sname, cols in ABL.items():
    scs = run(cols, 'novelty')
    for mname, s in scs.items():
        for pos in ['burst', 'slow']:
            m = d.cls.isin(['neg', pos]).to_numpy(); y = (d.cls[m] == pos).astype(int).to_numpy(); ss = s[m]
            out.append(dict(features=sname, model=mname, target=pos, ROC=roc_auc_score(y, ss), PRAUC=average_precision_score(y, ss), R_at_1=rate(ss, y, .01), R_at_5=rate(ss, y, .05)))
print(pd.DataFrame(out).round(3).to_string(index=False))
