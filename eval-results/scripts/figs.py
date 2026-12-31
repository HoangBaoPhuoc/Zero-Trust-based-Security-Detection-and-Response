"""Terminal figures from evidence text (never retyped) and matplotlib defaults."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
from PIL import Image, ImageDraw, ImageFont
TTF = Path(matplotlib.get_data_path())/'fonts/ttf'
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 9, 'axes.grid': True, 'grid.alpha': .3, 'axes.spines.top': False, 'axes.spines.right': False, 'pdf.fonttype': 42})
def scrub(s):
    s = mask(s); s = re.sub(r'\b(?!10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0)(?:\d{1,3}\.){3}\d{1,3}\b', '****', s)
    s = re.sub(r'\b\d{12}\b', '****', s); return re.sub(r'(session_code|code|session_state|state|code_challenge)=[\w.%-]+', r'\1=****', s)
def term(name, text, cols=110, rows=25):
    """PNG of a terminal excerpt: white background, max `rows` lines and `cols` columns; cut lines end with …"""
    ls = scrub(text).rstrip('\n').expandtabs(4).split('\n'); assert len(ls) <= rows, f'{name}: {len(ls)} lines'
    ls = [l if len(l) <= cols else l[:cols-1] + '…' for l in ls]; f = ImageFont.truetype(str(TTF/'DejaVuSansMono.ttf'), 26); b = ImageFont.truetype(str(TTF/'DejaVuSansMono-Bold.ttf'), 26)
    w = max(1600, int(f.getlength('M')*max(map(len, ls))) + 60); im = Image.new('RGB', (w, 36*len(ls) + 50), 'white'); d = ImageDraw.Draw(im); d.rectangle((0, 0, w-1, im.height-1), outline='#999', width=2)
    for i, l in enumerate(ls): d.text((30, 24 + 36*i), l, font=b if l.startswith(('$', '#', '[')) else f, fill='#0b3d91' if l.startswith('$') else '#222')
    (E/'figures').mkdir(exist_ok=True); im.save(E/'figures'/f'{name}.png')
def save(fig, name): fig.tight_layout(); fig.savefig(E/'figures'/f'{name}.pdf'); fig.savefig(E/'figures'/f'{name}.png', dpi=220); plt.close(fig)
def rd(p): return (EV/p).read_text()
