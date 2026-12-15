#!/usr/bin/env python3
"""Sensitivity of the log-derived ownership recovery (ml/uop_v8.py, amendment 04/12) to how long evidence is remembered.

Recovery with memory TTL tau: an `unknown` read of object X by user U becomes owner (U is the last user seen with verdict
`owner` on X) or foreign (someone else) only if that `owner` line is at most tau seconds old. tau = 0 -> no recovery (raw
BFF verdicts, BFF grant TTL 24 h); tau = inf -> recovery as used in uop_v8.py. Only raw `owner` verdicts (observed by the
BFF) refresh the memory, as in uop_v8.recover_verdicts.

Train/val only (build(final=False) never builds test rows); hyper-parameters from selection.json; no test data is read.

usage: ~/ml-venv/bin/python3 ml/ttl_sensitivity_v8.py   -> results/uop-v8-analysis/ttl/{ttl_val.csv,summary.md}
"""
import json, sys, warnings
from pathlib import Path
import numpy as np, pandas as pd
warnings.filterwarnings('ignore')
sys.path.insert(0, str(Path(__file__).resolve().parent))
import uop_v8 as u  # noqa: E402

TTLS = [('0 (không khôi phục)', 0), ('1h', 3600), ('6h', 6 * 3600), ('24h', 24 * 3600), ('72h', 72 * 3600), ('∞', np.inf)]
OUT = u.OUT / 'ttl'


def recover_ttl(tau):
    def rec(df):
        mem, out = {}, []
        for r in df.itertuples():
            key = (r.kind, r.obj)
            v = r.verdict if r.verdict in ('owner', 'foreign') else None
            if v is None and key in mem and r.ts - mem[key][1] <= tau:
                v = 'owner' if mem[key][0] == r.user else 'foreign'
            out.append(v if v is not None else 'unknown')
            if r.verdict == 'owner':
                mem[key] = (r.user, r.ts)
        return out
    return rec


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    sel = json.load(open(u.OUT / 'selection.json'))
    models = [sel['primary_unsupervised'], sel['primary_model']]
    rows = []
    for name, tau in TTLS:
        u.recover_verdicts = recover_ttl(tau)
        wd, meta, _ = u.build(final=False)
        assert not (wd.part == 'test').any()
        tr = wd[wd.part == 'train'].reset_index(drop=True); va = wd[wd.part == 'val'].reset_index(drop=True)
        vb = meta['verdict_rec_benign']; nb = sum(vb.values())
        own = meta['own_report_reads_unknown_raw_vs_rec']
        own_n = sum(x['n'] for x in own.values()); own_unk = sum(x['n'] * x['unknown_rec'] for x in own.values())
        row = dict(ttl=name, benign_unknown_share=vb.get('unknown', 0) / nb, own_report_unknown_share=own_unk / own_n,
                   attack_foreign_share=meta['verdict_rec_attack'].get('foreign', 0) / sum(meta['verdict_rec_attack'].values()),
                   val_windows_missing_evidence=float((va[va.y == 0].evidence_rec != 'complete').mean()))
        for rn in ('pdp_foreign_rec', 'pdp_foreign_or_unknown_rec'):
            m = u.metrics2(u.RULES[rn](va), va, None)
            row[f'{rn}|unit_recall'], row[f'{rn}|alerts_day'] = m['unit_recall'], m['false_alerts_per_day']
        for k, (s, s_fit) in u.cascades(tr, va, sel['hp'], models).items():
            if k.startswith('CASCADE_rec'):
                m = u.metrics2(s, va, s_fit)
                row[f'{k}|unit_recall'], row[f'{k}|alerts_day'] = m['unit_recall'], m['false_alerts_per_day']
        rows.append(row)
        u.log('ttl', name, json.dumps({k: (round(v, 4) if isinstance(v, float) else v) for k, v in row.items()}))
    r = pd.DataFrame(rows)
    r.to_csv(OUT / 'ttl_val.csv', index=False)
    (OUT / 'summary.md').write_text('# TTL sensitivity of log-derived ownership recovery (train/val only)\n\n```\n'
                                    + r.round(4).to_string(index=False) + '\n```\n')
    print(r.round(4).to_string(index=False))


if __name__ == '__main__':
    main()
