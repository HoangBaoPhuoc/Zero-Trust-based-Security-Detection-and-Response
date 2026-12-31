cd /home/usr_23521231_gm_uit_edu_vn/Zero-Trust-based-Security-Detection-and-Response; export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
printf '%s\n' base mechanic share repeat | xargs -P4 -I{} sh -c 'nice -n 19 /home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python -u ml/posthoc_h6_rule_vs_ml_20261222.py build results/rule-vs-ml-20261222 {} > results/rule-vs-ml-20261222/build-{}.log 2>&1' || exit 1
echo built $(date +%T)
for s in 0 1 2 3 4; do for m in XGBoost ExtraTrees; do for d in plain mech; do echo $s $d $m; done; done; done | xargs -P4 -L1 sh -c 'nice -n 19 /home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python -u ml/posthoc_h6_rule_vs_ml_20261222.py train results/rule-vs-ml-20261222 $0 $1 $2 > results/rule-vs-ml-20261222/log-$0-$1-$2.log 2>&1; echo done $0 $1 $2 $? $(date +%T)'
echo FINISHED
