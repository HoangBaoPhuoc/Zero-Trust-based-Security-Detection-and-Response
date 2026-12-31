cd "$(dirname "$0")/.."
for pair in "env1 env2" "H5 H5b"; do
  for t in $pair; do mkdir -p train/rolling/$t/results; ~/ml-venv/bin/python -u train/rolling.py $t > train/rolling/$t/results/run.log 2>&1 & done
  wait
done
for t in env1 env2 H5 H5b; do echo "== test $t"; [ -s train/rolling/$t/results/test.csv ] || { tail -5 train/rolling/$t/results/run.log; continue; }
python3 -I - train/rolling/$t/results/test.csv <<'P'
import csv,sys
for r in csv.DictReader(open(sys.argv[1])):
    if r['mode'] in ('rule','rule+ML'):
        print(f"{r['model']:16s} {r['caught']}/{r['units']} recovered {r['ml_recovered']}/{r['rule_missed']} alerts {float(r['alerts_day']):.2f}")
P
grep 'attack units' train/rolling/$t/results/run.log | head -1
done
