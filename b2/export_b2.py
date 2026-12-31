"""Exports 30-minute log pieces to runs-raw/logs-b2 while B2 runs; stops when runs-raw/b2/export-stop exists. usage: export_b2.py <start epoch>   (same exporter as block 4)"""
import subprocess, sys, time
from pathlib import Path
E = Path(__file__).resolve().parents[1]/'eval-results'; RAW = E/'runs-raw'; nxt = float(sys.argv[1])
def run(a, b):
    t = time.time(); r = subprocess.run([sys.executable, str(E/'scripts/reexport.py'), str(RAW/'logs-b2'), str(a), str(b)], capture_output=True, text=True)
    print(time.strftime('%d/%m %H:%M:%S', time.gmtime()), 'logs-b2', round(time.time()-t), 's', r.stdout.strip().replace('\n', ' | ')[-300:], r.stderr.strip()[-200:], flush=True); return 'done' in r.stdout
run(1798266600, 1798268400)      # 06:30-07:00 UTC 26/12: the last minutes of the B1 traffic
while not (RAW/'b2/export-stop').exists():
    e = nxt + 1800 - nxt % 1800
    if time.time() > e + 180:
        if run(nxt, e): nxt = e
        else: time.sleep(120)
    else: time.sleep(30)
