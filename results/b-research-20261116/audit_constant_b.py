"""Describe B_CORE on scored pilot episodes; no fitting or label-derived features."""
import hashlib
import json
from pathlib import Path
import sys
import pandas as pd
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'ml'))
import ab_features as ab
pilot = ROOT / 'results/pair-session-pilot-20261116b'
tables = list((pilot / 'dataset/features').glob('*.csv.gz'))
assert len(tables) == 1
plan_path = pilot / 'traffic/plan.json'
plan = json.loads(plan_path.read_text())
frame = pd.read_csv(tables[0])
ids = {episode['episode_id'] for episode in plan}
cohort = frame[(frame.hist_sec >= 1800) & frame.label.isin(['benign', 'attack']) & frame.run_id.isin(ids)]
assert not cohort.empty
columns = {c: dict(unique_including_missing=int(cohort[c].nunique(dropna=False)),
                   missing=int(cohort[c].isna().sum())) for c in ab.B_CORE}
result = dict(role='descriptive_development_audit_not_model_confirmation',
              selection='planned episode IDs; hist_sec >=1800; verified benign/attack window labels',
              rows=len(cohort), labels=cohort.label.value_counts().to_dict(),
              episodes=int(cohort.run_id.nunique()), columns=columns,
              B_vectors=cohort[ab.B_CORE].drop_duplicates().to_dict(orient='records'),
              all_B_columns_constant=all(v['unique_including_missing'] == 1 for v in columns.values()),
              limits='Constant B supplies no sample-varying information on this selected cohort. This does not establish constancy on future data or exclude value from other telemetry. Warmup/unassigned windows excluded explicitly; no model was trained.',
              input_sha256={str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in [tables[0], plan_path, Path(__file__)]})
Path(__file__).with_name('constant-b-audit.json').write_text(json.dumps(result, indent=2))
print(json.dumps(result, indent=2))
