"""Export given windows with the unchanged project exporter into another directory. usage: reexport.py <campaign dir> <start epoch> <end epoch> [<start> <end> ...]"""
import os, sys, re, time; from pathlib import Path
R = Path(os.environ.get('EV_REPO') or Path(__file__).resolve().parents[2]); sys.path[:0] = [str(R/'tests')]
import export_gaps_v8 as gaps
gaps.CAMPAIGN = Path(sys.argv[1]).resolve(); gaps.CAMPAIGN.mkdir(parents=True, exist_ok=True)
gaps.v7.PROXY_OPERATIONAL = re.compile(gaps.v7.PROXY_OPERATIONAL.pattern + r'|^app URL path = /health$')
v = [float(x) for x in sys.argv[2:]]
for s, e in zip(v[::2], v[1::2]):
    for i in range(3):
        try: print(time.strftime('%H:%M:%S'), gaps.stamp(s), gaps.stamp(e), gaps.export_piece('http://localhost:13100', s, e), flush=True); break
        except Exception as x: print('error', type(x).__name__, str(x)[:200], flush=True); time.sleep(60)
