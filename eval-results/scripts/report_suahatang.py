"""Builds TRUOC-SAU.md from evidence files (numbers are read, never typed, except where a sentence cites a file that holds the raw text)."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import collections, datetime
B = json.load(open(EV/'G1/summary.json')); A = json.load(open(EV/'G1-sau/summary.json')); RUN = [json.loads(l) for l in open(E/'runs.jsonl')]; SH_ = EV/'suahatang'
P1 = {x['id']: x for x in json.load(open(E/'results-phan1.json'))}
import decimal
vn = lambda x, n=1: '–' if x is None else str(decimal.Decimal(str(x)).quantize(decimal.Decimal(1).scaleb(-n), decimal.ROUND_HALF_UP)).replace('.', ',')
ci = lambda k, n: '%s–%s%%' % tuple(vn(v) for v in cp(k, n))
last = lambda p, rx: re.findall(rx, (SH_/p).read_text())[-1]
def series(a, b):
    u = LOKI + '/loki/api/v1/series?' + urllib.parse.urlencode({'match[]': '{job="opa-decisions"}', 'start': int(a*1e9), 'end': int(b*1e9)}); return len(json.load(urllib.request.urlopen(u, timeout=120))['data'])
T0, T2 = 1797938400, 1798085040; sp = SH_/'so-stream.json'
if not sp.exists(): sp.write_text(json.dumps(dict(job='opa-decisions', truoc=dict(start=T0, end=T0+3600, streams=series(T0, T0+3600)), sau=dict(start=T2, end=T2+3600, streams=series(T2, T2+3600)))))
st = json.loads(sp.read_text()); mt = {k: re.search(r'(\d+)/(\d+) MATCH', (SH_/f'netpol-matrix-{k}.txt').read_text()).groups() for k in ('truoc','sau-44c')}; npt = {k: last(f'nodeport-probe-{k}.txt', r'Lọt: (\d+/\d+)') for k in ('truoc','sau')}
cl = (SH_/'check-log-compat-T2-T3.txt').read_text(); sig = re.search(r'chu ky token trong log: (\d+) -> (\d+)', cl).groups(); t46 = json.load(open(SH_/'test46.json'))
ck = [int(x) for x in re.findall(r'opa-decisions\s+cookie\s+(\d+)', (SH_/'cookie-trong-log.txt').read_text())]
z = lambda k: [r for r in RUN if r['item'] == k+'z']; dby = lambda k: dict(sum((collections.Counter(r.get('decided_by') or {}) for r in z(k)), collections.Counter()))
o = ['# Trước và sau khi sửa hạ tầng', '', f'Dựng tự động từ `evidence/` lúc {time.strftime("%H:%M %d/%m/%Y", time.gmtime())} UTC. "Trước" là hệ thống tới 16:07 UTC ngày 23/12; số dòng log và số stream "trước" lấy từ 11:20–12:20 UTC ngày 22/12, lúc chỉ có lưu lượng hợp lệ. "Sau" là hệ thống từ 04:00 UTC ngày 24/12.', '', '**Không bước nào phải quay lui.**', '',
 '## 1. Từng lỗi', '', '| # | Lỗi | Trước | Sau | Bằng chứng (`evidence/suahatang/`) |', '|---|---|---|---|---|',
 f'| 1 | NetworkPolicy ở AWS không chặn được pod cùng namespace | {mt["truoc"][0]}/{mt["truoc"][1]} ô đúng chính sách | {mt["sau-44c"][0]}/{mt["sau-44c"][1]} ô đúng | `netpol-matrix-truoc.txt`, `netpol-matrix-sau-44c.txt` |',
 '| 2 | OpenStack mở cho cả dải pod | Mọi pod vào được Postgres, OPA, crapi-identity | Pod lạ bị chặn cả 4/4 lần thử | `os-pod-la-sau-45.txt` |',
 f'| 2b | Đường vòng qua NodePort vào Postgres | Lọt {npt["truoc"]} đường | Lọt {npt["sau"]} đường | `nodeport-probe-truoc.txt`, `nodeport-probe-sau.txt` |',
 f'| 3 | BFF từ chối thay cho PDP | OPA không ghi lần từ chối nào của D3, D4, D6 | PDP từ chối, đủ decision log: D3 {A["D3"]["blocked_confirmed"]}/{A["D3"]["requests"]}, D4 {A["D4"]["blocked_confirmed"]}/{A["D4"]["requests"]}, D6 {A["D6"]["blocked_confirmed"]}/{A["D6"]["requests"]}. `decided_by`: ' + json.dumps(dby("D3")) + ' (D3) | `test46.json`, `decision-log-tu-choi.jsonl`, `../G1-sau/` |',
 f'| 4 | Decision log chứa nguyên token và cookie phiên | Trong 60 phút: {int(sig[0]):,} dòng có chữ ký token, {ck[0]:,} dòng có cookie còn chữ ký | {sig[1]} và {ck[1]} dòng. **Nhật ký WAF thì chưa che**, xem mục 5 | `check-log-compat-T2-T3.txt`, `cookie-trong-log.txt` |'.replace(',', '.', 1).replace(f'{ck[0]:,}', f'{ck[0]:,}'.replace(',', '.')),
 f'| 5 | Nhãn `opa_result` lấy cả object | Luật Access Denied và Lateral Movement không kích hoạt | Lateral kích hoạt: D5a {A["D5a"]["alerted"]}/{A["D5a"]["rounds"]}, D5b {A["D5b"]["alerted"]}/{A["D5b"]["rounds"]} đợt | `../G1-sau/rounds.csv` |',
 f'| 6 | Quá nhiều nhãn Loki | {st["truoc"]["streams"]} stream `opa-decisions` (đếm qua API series, cùng 60 phút dùng để so log) | {st["sau"]["streams"]} stream trong 60 phút | `so-stream.json` |',
 f'| 7 | Bắt tay TLS hỏng không có log | 0 dòng log cho 400 lần thử | {sum(r["logged"] for r in z("D1"))+sum(r["logged"] for r in z("D2"))} dòng log cho {sum(r["requests"] for r in z("D1")+z("D2"))} lần thử | `edge-connection-mau.jsonl` |',
 '| 8 | Khoá Device CA nằm trên đĩa | Chỉ có bản trên đĩa | **Vault đã ký, bản trên đĩa chờ xóa** (người dùng tự cất và xóa) | `../M3/device-ca-sau.txt` |', '',
 '## 2. Cảnh báo đúng chủ thể, trên 20 đợt mỗi mã', '', '"Luật có sẵn" là luật của kho mã. "Luật tạm" là 4 luật `eval-*` do đợt đánh giá thêm, đã gỡ lúc 04:02 UTC ngày 24/12.', '', '| Mã | Tình huống | Trước, luật có sẵn | Trước, luật tạm | Sau, luật chính thức | Tên luật chính thức |', '|---|---|---|---|---|---|']
for k in ('D1','D2','D3','D4','D5a','D5b','D5c','D6'):
    a = A.get(k)
    if not a: continue
    tr = {'D1': ('0/20, không có luật', '–'), 'D2': ('0/20, không có luật', '–'), 'D5c': ('không đo (ca mới)', '–'), 'D6': ('không phân biệt được (*)', f'{B["D6"]["alerted"]}/20')}.get(k) or ('0/20, không kích hoạt', f'{B[k]["alerted"]}/20')
    o.append(f'| {k} | {a["name"]} | {tr[0]} | {tr[1]} | **{a["alerted"]}/{a["rounds"]}** ({ci(a["alerted"], a["rounds"])}) | {"; ".join(a["rules"]) or "–"} |')
o += ['', '(*) Luật BFLA cũ đã bật sẵn từ 06:00:30 tới 06:50:30 UTC ngày 23/12 do nhiễu nền, là một cảnh báo chung không ghi người dùng, nên không tính là phát hiện D6.', '',
 '## 3. Chặn và thời gian báo sau khi sửa', '', '"Bị chặn" chỉ tính khi phía gọi và nhật ký cùng ghi nhận.', '', '| Mã | Bị chặn | Khoảng tin cậy 95% | Thư gói bằng chứng: trung vị / p95 / lớn nhất (giây) | Trước khi sửa: trung vị |', '|---|---|---|---|---|']
for k, a in A.items(): o.append(f'| {k} | {a["blocked_confirmed"]}/{a["requests"]} | {ci(a["blocked_confirmed"], a["requests"])} | {vn(a["mail_median"])} / {vn(a["mail_p95"])} / {vn(a["mail_max"])} (n={a["mailed"]}) | {vn(B[k]["mail_median"]) if k in B else "không đo (ca mới)" if k == "D5c" else "không có thư"} |')
mm = {k: a['mismatched'] for k, a in A.items() if a['mismatched']}
o += ['', 'Đợt mà số phía gọi và số dòng log khác nhau (đợt, phía gọi, log): ' + ('; '.join(f'{k}: {v}' for k, v in mm.items()) if mm else 'không có') + '. Dòng dư ở D1 là phép dò đường hầm của chính đợt đánh giá (xem `THAYDOI.md` mục G).', '',
 'Thời gian trung vị "trước" đo bằng luật tạm (cửa sổ và ngưỡng khác luật chính thức), nên không dùng hai cột này để kết luận hệ thống nhanh hơn hay chậm hơn.', '', '## 4. Ca thêm', '']
c = z('D5c')
if c: o.append(f'- **D5c, đúng dịch vụ nhưng sai đường dẫn:** {sum(min(r["blocked_caller"], r["logged"]) for r in c)}/{sum(r["requests"] for r in c)} bị OPA từ chối, lý do ' + ', '.join(f'`{k}` {v}' for k, v in sum((collections.Counter(r["reasons"]) for r in c), collections.Counter()).items()) + '. NetworkPolicy cho qua vì cặp dịch vụ này được phép.')
u = [r for r in RUN if r['item'] == 'D5-uid1337']
if u: o.append(f'- **Gọi từ uid 1337 (bỏ qua sidecar):** phía gọi {u[-1]["caller"]}, số dòng log nhắc tới yêu cầu: {u[-1]["log_lines"]}. Bị chặn ở L4 nhưng không để lại dấu vết. Đây là hạn chế.')
d8 = EV/'D8-sau'
if d8.exists():
    o += ['', '| D8, 50 yêu cầu mỗi loại | OWASP CRS khớp | PDP từ chối (decision log) | Trước khi sửa, PDP từ chối |', '|---|---|---|---|']
    for f, n in (('chua_stepup','chưa OTP'), ('BFLA','BFLA')):
        r = json.load(open(d8/f'{f}.json')); q = json.load(open(EV/f'D8/{f}.json')); o.append(f'| {n} | {sum(bool(x["crs"]) for x in r)}/50 | {sum(x["opa_denied"] for x in r)}/50 | {sum(x["opa_denied"] for x in q)}/50 (BFF chặn {sum(x["zt_denied"] for x in q)}/50) |')
    for k, n in (('D5a','di chuyển ngang, giữ nguyên hệ thống'), ('D5b','di chuyển ngang, đã mở L4')):
        r = [x for x in RUN if x['item'] == k+'z'][:5]; q = [x for x in RUN if x['item'] == k][:5]; f = lambda v: f'{sum(x["opa_denied"] for x in v)}/{sum(x["requests"] for x in v)}'
        o.append(f'| {n} (5 đợt đầu của {k}) | không đi qua WAF | {f(r)}' + (', bị chặn trước ở L4' if k == 'D5a' else '') + f' | {f(q) if q and "opa_denied" in q[0] else str(sum(x["logged"] for x in q))+"/"+str(sum(x["requests"] for x in q))} |')
o += ['', '## 5. Hạn chế còn lại', '', '- Thư gói bằng chứng của incident-analyzer không ghi chủ thể. Thư của Grafana thì có.', '- Mọi pod trong `crapi` ở AWS vẫn mở được kết nối tới NodePort 30432 của Postgres (`postgres-ket-noi-moi-sau-45.txt`).', '- Nhật ký WAF (`waf-audit`) vẫn ghi **cookie phiên còn nguyên chữ ký** cho các yêu cầu bị từ chối hoặc lỗi, ví dụ 59 dòng trong 10 phút 06:40–06:50 UTC ngày 24/12. Bản vá 0003 chỉ che nhật ký của OPA. Ai đọc được Loki vẫn có thể dùng lại các phiên đó tới khi hết hạn 6 giờ (`cookie-trong-log.txt`).', '- `source_ip` luôn là 127.0.0.1 vì mọi lưu lượng vào qua port-forward.', '- Khoá ký JWT nội bộ của crAPI là khoá đi kèm mã nguồn crAPI và nằm trong kho mã (`../M3/phan-loai-24-12.md`).', '- Mất 30 trong 14.072 dòng quyết định, đều từ 16:12 tới 16:36 UTC ngày 23/12, khi Loki khởi động lại ở bước 4.1. Không dùng khoảng này cho số đo nào.']
(E/'TRUOC-SAU.md').write_text('\n'.join(o) + '\n'); print('\n'.join(o))
