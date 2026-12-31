"""How many log lines still carry a usable (signed) session cookie or a signed JWT, by source, before and after the fix. Prints counts only, never a value."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import collections
SC = r'ztlab_bff_session=[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]{16,}'; JW = r'eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{40,}'
def c(job, rx, a): return sum(int(x['value'][1]) for k in range(6) for x in json.load(urllib.request.urlopen(LOKI+'/loki/api/v1/query?'+urllib.parse.urlencode(dict(query='sum(count_over_time({job="%s"} |~ "%s" [10m]))' % (job, rx), time=a+600*(k+1))), timeout=120))['data']['result'])
out = ['Số dòng log trong 60 phút còn cookie phiên có chữ ký / JWT có chữ ký (chỉ đếm, không in giá trị)']
for n, a in (('trước, 22/12 11:20-12:20 UTC', 1797938400), ('sau, 24/12 04:04-05:04 UTC', 1798085040)):
    for j in ('opa-decisions', 'waf-audit', 'envoy-access', 'bff-audit'): out.append(f'{n:32s} {j:15s} cookie {c(j, SC, a):6d}   jwt {c(j, JW, a):6d}')
import datetime; b = 1798094400; st = collections.Counter(); keys = collections.Counter()
for _, l, _ in loki('{job="waf-audit"} |~ "%s"' % SC, b, b+600, limit=400):
    m = re.search(r'"http_code":\s*(\d+)', l) or re.search(r'HTTP/1\.1 (\d{3})', l); st[m[1] if m else '?'] += 1; keys[l.lstrip()[:1]] += 1
out.append(f'mã HTTP của các dòng waf-audit có cookie, 06:40-06:50 UTC 24/12: {dict(st)}')
ev('suahatang').joinpath('cookie-trong-log.txt').write_text('\n'.join(out)+'\n'); print('\n'.join(out))
