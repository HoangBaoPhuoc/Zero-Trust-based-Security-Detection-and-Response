"""F4: does each evidence mail carry summary, priority, ATT&CK technique and evidence? Renders one per rule. usage: f4_mail.py <since epoch>"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import email, email.header, email.policy, collections, datetime
since = float(sys.argv[1]); O = ev('F4'); rows, keep, start = [], {}, 0
iso = lambda s: datetime.datetime.fromisoformat(re.sub(r'(\.\d{6})\d*', r'\1', s).replace('Z','+00:00')).timestamp()
while True:
    d = json.load(urllib.request.urlopen(f'http://127.0.0.1:8026/api/v2/messages?limit=50&start={start}', timeout=120)); stop = not d['items']
    for m in d['items']:
        if iso(m['Created']) < since: stop = True; break
        h = m['Content']['Headers']
        if 'soc@ztlab.local' not in ''.join(h.get('To', [])): continue
        raw = ''.join(f'{k}: {v}\r\n' for k, vs in h.items() for v in vs) + '\r\n' + m['Content']['Body']; e = email.message_from_string(raw, policy=email.policy.default)
        parts = {p.get_content_type(): p.get_content() for p in e.walk() if not p.is_multipart()}; t = parts.get('text/plain', '') + re.sub(r'<[^>]+>', ' ', parts.get('text/html', '')); s = str(e['Subject'])
        rows.append(dict(t=m['Created'][:19], subject=s, tom_tat=bool(re.search(r'T[óo]m t[ắa]t|Summary|Mô tả', t, re.I)), uu_tien=bool(re.search(r'\bP\d+\b', s + t)), mitre=bool(re.search(r'\bT1\d{3}\b', t)), goi_bang_chung=bool(re.search(r'evidence|bằng chứng|bundle', t, re.I)), lines=dict((a, int(b)) for a, b in re.findall(r'([a-z][a-z-]+)\s+\((\d+) lines?\)', t))))
        k = re.sub(r'^\[[^\]]*\]\s*', '', s)[:40]
        if k not in keep: keep[k] = parts; (O/f'thu-mau-{len(keep)}.txt').write_text(s + '\n\n' + mask(parts.get('text/plain') or re.sub(r'\s*\n\s*', '\n', re.sub(r'<[^>]+>', ' ', parts.get('text/html', '')))))
    if stop: break
    start += 50
g = collections.defaultdict(list); [g[re.sub(r'^\[[^\]]*\]\s*', '', r['subject'])].append(r) for r in rows]
out = {k: dict(n=len(v), **{f: sum(r[f] for r in v) for f in ('tom_tat','uu_tien','mitre','goi_bang_chung')}, thu_co_dong_log=sum(any(r['lines'].values()) for r in v), dong_log_trung_vi={s_: sorted(r['lines'].get(s_, 0) for r in v)[len(v)//2] for s_ in sorted({x for r in v for x in r['lines']})}) for k, v in g.items()}; print(json.dumps(out, ensure_ascii=False, indent=1)); (O/'thu.json').write_text(json.dumps(out, ensure_ascii=False, indent=1))
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(); c = b.new_context(viewport=dict(width=1000, height=900), device_scale_factor=3, color_scheme='light')
    for i, (k, parts) in enumerate(keep.items(), 1): pg = c.new_page(); pg.set_content(mask(parts.get('text/html') or '<pre>'+parts.get('text/plain','')+'</pre>')); pg.wait_for_timeout(800); pg.screenshot(path=str(O/f'thu-mau-{i}.png'), full_page=False); print(i, k)
    b.close()
