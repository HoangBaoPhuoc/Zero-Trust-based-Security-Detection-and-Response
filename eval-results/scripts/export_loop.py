"""Exports 30-minute pieces for block 4, one at a time: live pieces first (from the start of the traffic), then the older span still missing for the models' history. Stops when runs-raw/export-stop exists.
usage: export_loop.py <live start epoch>    (run with ~/ml-venv, EV_REPO = fix worktree)"""
import subprocess, sys, time, os
from pathlib import Path
S = Path(__file__).resolve().parent; RAW = S.parent/'runs-raw'; live = float(sys.argv[1]); STOP = RAW/'export-stop'
# D7 pieces already reach 16:07; 16:12-16:36 UTC 23/12 is excluded (Loki incident); 24/12 07:00-12:11 held only load tests without background traffic
OLD = [(1798041600+i*1800, min(1798041600+(i+1)*1800, 1798084800)) for i in range(24)]      # 23/12 16:00 .. 24/12 04:00
def cut(a, b): return [(x, y) for x, y in ((max(a, 1798042020), min(b, 1798042320)), (max(a, 1798043760), b)) if y-x >= 300]
old = [p for a, b in OLD for p in cut(a, b)]; nxt = live
def run(d, a, b):
    t = time.time(); r = subprocess.run([sys.executable, str(S/'reexport.py'), str(RAW/d), str(a), str(b)], capture_output=True, text=True); print(time.strftime('%d/%m %H:%M:%S', time.gmtime()), d, round(time.time()-t), 's', r.stdout.strip().replace('\n', ' | ')[-300:], r.stderr.strip()[-200:], flush=True); return r.stdout.rstrip().endswith(('done','True')) or 'done' in r.stdout
while not STOP.exists():
    e = nxt + 1800 - nxt % 1800
    if time.time() > e + 180:
        if run('logs-khoi4', nxt, e): nxt = e
        else: time.sleep(120)
    elif old: run('logs-23-24', *old.pop(0)); time.sleep(20)
    else: time.sleep(30)
