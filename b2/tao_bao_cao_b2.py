"""24 ordinary customers' reports (2 per user), created by their owners through the normal API and left unopened. usage: tao_bao_cao_b2.py <out dir>   (CAMPAIGN_* and CRAPI_PILOT_PASSWORD as in bg_start.sh)"""
import json, random, sys, tempfile, time
from pathlib import Path
sys.dont_write_bytecode = True; sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
import campaign_background_v7 as bg7, campaign_hardbenign_v8b as v8
out = Path(sys.argv[1]); out.mkdir(parents=True); rng = random.Random(20261226); order = list(v8.ACTORS)*2; rng.shuffle(order); new = {}
with tempfile.TemporaryDirectory(prefix='b2-tao-') as p:
    hb = v8.HardBenign(bg7.Client(bg7.default_config(), p), out, [], seed=20261226); hb._rngs = {a: random.Random(i) for i, a in enumerate(v8.ACTORS)}
    for i, a in enumerate(order):
        if not hb.state[a].get('vin'): hb.refresh_own(a)
        k = hb.create_report(a, 'H5_delayed_first_read_create', 'B2T%03d' % i)[1]; new[k] = dict(owner=a, created=time.time()); (out/'moi.json').write_text(json.dumps(new, indent=1)); time.sleep(rng.uniform(5, 20))
print(len(new), 'reports', min(map(int, new)), '-', max(map(int, new)))
