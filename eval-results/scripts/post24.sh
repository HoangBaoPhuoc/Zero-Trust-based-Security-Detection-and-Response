#!/usr/bin/env bash
# after 24 valid hours. usage: post24.sh <T0> <T1>.  The two frozen models are scored ONCE: refuses if a G3 score already exists.
set -euo pipefail; E="$(cd "$(dirname "$0")/.." && pwd)"; R=$E/runs-raw; T0=$1; T1=$2; PYV=~/eval-venv/bin/python; PYM=~/ml-venv/bin/python; cd "$E/scripts"
[ ! -e $E/evidence/G3/ml-final-xgb.json ] || { echo "da cham G3 roi, khong cham lai"; exit 1; }
last=$(python3 -c "import datetime as d,sys;print(d.datetime.fromtimestamp((int($T1)+1799)//1800*1800,d.UTC).strftime('%Y%m%dT%H%MZ'))")
until grep -q "logs-khoi4 .* $last done" $R/export.log; do sleep 20; done; echo "nhat ky da xuat toi $last"
nohup $PYV l3.py du $E/evidence/L3/sampler.jsonl > $R/l3-du-cuoi.log 2>&1 &
rm -rf $R/g3-hist; mkdir -p $R/g3-hist; for d in d7-score logs-23-24 logs-sau-sua logs-khoi4; do mkdir -p $R/g3-hist/$d; cp -al $R/$d/gaps $R/g3-hist/$d/; done
find $R/g3-hist -name opa.jsonl.gz | sort | xargs sha256sum | sed "s#$R/##" > $E/evidence/G3/dau-vao-mo-hinh.sha256; wc -l < $E/evidence/G3/dau-vao-mo-hinh.sha256
echo "$(date -u +%FT%TZ) cham mot lan, T0=$T0 T1=$T1" >> $E/evidence/G3/lan-cham.txt
$PYM ml_score.py $E/evidence/G3 $R/g3-hist --from $T0 --to $T1 2>&1 | grep -v "requests with" | tee $R/g3-score.log
wait; $PYV g3.py report $T0 $T1; $PYV l3.py report $E/evidence/L3/sampler.jsonl $T0 $T1
