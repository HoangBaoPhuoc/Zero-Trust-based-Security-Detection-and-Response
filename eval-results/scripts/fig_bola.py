"""kb4-canhbao-bola: the 20 BOLA rounds of D7 as scored once by the frozen main model (read from ml-final-xgb.json)."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from figs import *
import datetime
d = json.load(open(EV/'D7/ml-final-xgb.json')); hm = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%H:%M'); K = {'burst': 'don dap', 'slow': 'cham', 'interleave': 'xen ke', 'scan': 'quet'}
o = [f"# D7, 23/12/2026: mo hinh final-xgb-20261223, nguong {d['thr']:.6f}, can {d['k']} cua so lien tiep; gio UTC", f"{'dot':8}{'kieu':10}{'tai khoan':12}{'bat dau':10}{'canh bao':11}{'sau (phut)':12}{'diem cao nhat':15}{'phat hien'}"]
for u in sorted(d['per_unit'], key=lambda u: u['start']): o.append(f"{u['unit']:8}{K[u['kind'].split(':')[-1]]:10}{u['actor']:12}{hm(u['start']):10}{hm(u['first_flag_end']) if u['detected'] else '-':11}{(u['first_flag_end']-u['start'])/60 if u['detected'] else 0:<12.0f}{u['max_score']:<15.4f}{'CO' if u['detected'] else 'KHONG'}")
o.append(f"# phat hien {d['units_detected']}/{d['units']} dot; canh bao gia {d['false_alerts']} trong {d['hours']} gio; cham theo lo tren may quan tri"); (EV/'D7/bang-canh-bao.txt').write_text('\n'.join(o)+'\n'); term('kb4-canhbao-bola', '\n'.join(o))
