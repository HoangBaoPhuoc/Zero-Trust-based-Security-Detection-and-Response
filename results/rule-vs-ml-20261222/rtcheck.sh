printf '%s\n' '0 plain ExtraTrees quarter' '0 plain ExtraTrees full' '1 plain ExtraTrees quarter' '0 plain XGBoost quarter' '1 plain XGBoost quarter' | xargs -P4 -L1 sh -c 'nice -n 19 /home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python -u results/rule-vs-ml-20261222/rtcheck.py train results/rule-vs-ml-20261222 $0 $1 $2 $3 > results/rule-vs-ml-20261222/log-rt-$0-$1-$2-$3.log 2>&1' 
echo FINISHED
