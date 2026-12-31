# Figure for results/shap-final-xgb-20261223/shap_final_xgb.csv (mean |SHAP| on attack windows). Run with ~/eval-venv/bin/python.
import csv, matplotlib, matplotlib.ticker; matplotlib.use('Agg'); import matplotlib.pyplot as plt
from matplotlib.patches import Patch
O = 'results/shap-final-xgb-20261223/'; R = sorted(csv.DictReader(open(O + 'shap_final_xgb.csv')), key=lambda r: float(r['attack windows']))
idx = [r[''] for r in R]; val = [float(r['attack windows']) for r in R]; grp = [r['group'] for r in R]
C = {'user-object relation': '#257de0', 'activity': '#e0721f'}; INK, INK2, GRID = '#191919', '#666666', '#e6e6e6'
fig, ax = plt.subplots(figsize=(7.2, 5.4), dpi=200)
ax.barh(idx, val, height=0.6, color=[C[g] for g in grp], edgecolor='white', linewidth=1)
for i, v in enumerate(val):
    if v >= 1: ax.text(v + 0.03, i, f'{v:.2f}'.replace('.', ','), va='center', fontsize=8, color=INK)
ax.set_xlabel('Trung bình |SHAP| trên cửa sổ tấn công', color=INK2, fontsize=9)
ax.tick_params(colors=INK2, labelsize=8, length=0); ax.set_yticks(range(len(idx))); ax.set_yticklabels(idx, color=INK, fontsize=8)
for s in ('top', 'right', 'left'): ax.spines[s].set_visible(False)
ax.spines['bottom'].set_color(GRID); ax.xaxis.grid(True, color=GRID, linewidth=0.8); ax.set_axisbelow(True)
ax.legend(handles=[Patch(color=C[k], label=l) for k, l in (('user-object relation', 'Quan hệ người dùng–đối tượng'), ('activity', 'Hoạt động'))],
          loc='lower right', frameon=False, fontsize=8, labelcolor=INK)
ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda x, _: f'{x:.1f}'.replace('.', ',')))
fig.tight_layout(); fig.savefig(O + 'shap_final_xgb.png', facecolor='white'); print('saved')
