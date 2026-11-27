#!/usr/bin/env python3
"""Window eligibility for the unpaired campaign design (mixed background + independent attack units).

`bola_experiment.eligible` was written for matched benign/attack pairs and rejects any `pair_id` group that lacks one class. In the
campaign each attack unit stands alone (its benign comparison comes from the continuous background), so that check cannot apply. This
helper keeps every other rule of `eligible` (labels, history, HTTP coverage, two classes) and keeps `pair_id`/`unit` integrity enforced
elsewhere (`bola_experiment.check_splits`: a unit's windows never cross partitions; temporal order and buffer; no duplicate windows;
`check_variant_separation`). It does NOT relax any leakage guard.
"""


def eligible_unpaired(frame, minimum_history):
    keep = frame.label.isin(['benign', 'attack']) & (frame.hist_sec >= minimum_history) & (frame.qa_n_http > 0)
    out = frame[keep].copy()
    if out.empty or out.label.nunique() != 2:
        raise ValueError('Insufficient eligible classes; collect more development data')
    out['y'] = out.label.eq('attack').astype(int)
    return out.reset_index(drop=True), dict(input_windows=len(frame), eligible_windows=len(out),
                                            excluded_windows=int((~keep).sum()), pairing='unpaired_campaign_design')
