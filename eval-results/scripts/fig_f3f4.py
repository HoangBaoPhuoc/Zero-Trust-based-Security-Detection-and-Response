"""kb4-chamdiem (F3: exported window scores of one D7 unit and its actor's benign windows) and kb4-thu (F4: top of a real evidence mail)."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from figs import *
import csv, gzip
m = json.load(open(EV/'D7/ml-final-xgb.json')); w = list(csv.DictReader(gzip.open(EV/'D7/windows-final-xgb.csv.gz', 'rt'))); u = next(x for x in m['per_unit'] if x['unit'] == 'D7U010'); a = sorted((x for x in w if x['user'] == u['actor']), key=lambda x: float(x['end']))
i = next(n for n, x in enumerate(a) if x['unit'] == 'D7U010'); s = a[max(0, i-5):i+11]
b = [f"# Cham theo lo tren may quan tri, khong phai dich vu chay lien tuc", f"# Mo hinh final-xgb-20261223, nguong {m['thr']:.6f}, k = {m['k']}", f"# {len(w)} cua so cua {len({x['user'] for x in w})} nguoi dung trong {m['hours']} gio; trich {len(s)} cua so cua {u['actor']} quanh dot D7U010", f"{'cua so ket thuc (UTC)':<22}{'nguoi dung':<12}{'so yeu cau':>11}{'doi tuong moi':>15}{'diem':>10}  {'vuot nguong':<13}{'canh bao (k=2)':<16}dot"]
b += [f"{time.strftime('%d/%m %H:%M', time.gmtime(float(r['end']))):<22}{r['user']:<12}{int(float(r['A_n_req'])):>11}{int(float(r['A_n_obj_new'])):>15}{float(r['score']):>10.4f}  {'co' if float(r['score']) > m['thr'] else '-':<13}{'CO' if r['flag'] == 'True' else '-':<16}{r['unit'] or 'nen'}" for r in s]
ev('F3'); (EV/'F3/cua-so.txt').write_text('\n'.join(b)); cw = csv.DictWriter(open(EV/'F3/cua-so.csv', 'w'), s[0].keys()); cw.writeheader(); cw.writerows(s); term('kb4-chamdiem', '\n'.join(b))
k = next(p for p in sorted((EV/'F4').glob('thu-mau-*.txt')) if 'BFLA' in p.read_text()[:200]).with_suffix('.png'); im = Image.open(k); im.crop((390, 0, im.width-390, 1695)).save(E/'figures/kb4-thu.png'); print('\n'.join(b))
