#!/usr/bin/env python3
"""Proposal-aligned, source-separated A/B repair; preserves frozen experiments.

The proposal specifies feature families, not an exact number of columns.
Pair novelty is defined per entity, before window start, and reported explicitly.
Zero/constant graph columns are reported, never removed to improve scores.
"""
import argparse
import json
from pathlib import Path
import time

import ab_features as ab
import evaluate_ab as evaluator

CONFIGS = {
    'A': list(ab.A_COLS),
    'A+B_proposal': list(ab.A_COLS) + list(ab.B_CORE),
    'A+B_context_secondary': list(ab.A_COLS) + list(ab.B_CORE) + list(ab.B_CONTEXT),
}


def validate_sources(frame):
    """Fail closed on impossible source/denominator values before training."""
    required = set(ab.A_COLS + ab.B_CORE + ab.QA_COLS)
    missing = required - set(frame.columns)
    if missing:
        raise ValueError(f'Missing source-separated columns: {sorted(missing)}')
    if not (frame.n_req == frame.qa_n_http).all():
        raise ValueError('HTTP request count must equal canonical HTTP population')
    for column in ['b_pdp_deny_rate', 'b_xcloud_ratio']:
        if not frame[column].dropna().between(0, 1).all():
            raise ValueError(f'Invalid probability: {column}')
    decisions = frame.qa_n_opa * frame.qa_decision_coverage
    known = decisions > 0
    if not (frame.b_pdp_deny_count <= decisions + 1e-6).all():
        raise ValueError('Deny count exceeds explicit OPA decision population')
    if not frame.loc[~known, 'b_pdp_deny_rate'].isna().all():
        raise ValueError('Unknown PDP decision population must remain NaN')
    if ((frame.loc[known, 'b_pdp_deny_rate'] * decisions[known]
         - frame.loc[known, 'b_pdp_deny_count']).abs() > 1e-6).any():
        raise ValueError('PDP rate denominator is not explicit OPA decisions')
    return {'windows': len(frame), 'B': {
        c: {'unique': int(frame[c].nunique()), 'missing_fraction': float(frame[c].isna().mean()),
            'zero_fraction': float((frame[c] == 0).mean())} for c in ab.B_CORE},
        'QA_excluded_from_models': True}


def develop(features, protocol_path, out):
    if out.exists():
        raise ValueError('Use a new output directory; preserve previous artifacts')
    protocol = json.loads(protocol_path.read_text())
    if protocol['primary_AB_recipe'] != 'A+B_proposal':
        raise ValueError('Primary recipe must be A+B_proposal')
    frame, paths = evaluator.load_tables(features, protocol['max_development_chunk'])
    audit = validate_sources(frame)
    params = json.loads(Path(protocol['hyperparameters_file']).read_text())
    out.mkdir(parents=True)
    (out / 'protocol.json').write_text(json.dumps(protocol, indent=2, ensure_ascii=False))
    evaluator.CONFIGS = CONFIGS
    result = {'role': 'repair_development_only', 'confirmation_complete': False,
              'protocol': protocol, 'source_audit': audit, 'scopes': {}}
    for scope in ['same-user', 'user']:
        result['scopes'][scope] = evaluator.run_scope(frame, scope, protocol, params, out / scope)
    sources = paths + [Path(__file__), protocol_path, Path('ml/ab_features.py'),
        Path('ml/evaluate_ab.py'), Path('ml/features_v2.py'), Path('ml/develop_candidate.py'),
        Path('ml/evaluate.py'), Path('ml/confirm_ab.py'), Path('tests/phaseb_gate.py'),
        Path(protocol['hyperparameters_file'])]
    result['sha256'] = {str(p): ab.sha256(p) for p in sources}
    (out / 'development.json').write_text(json.dumps(result, indent=2, ensure_ascii=False))
    artifacts = [out / scope / name for scope in ['same-user', 'user']
                 for name in ['experiment.joblib', 'primary_candidate.joblib']]
    manifest = {'frozen_at_epoch': time.time(), 'primary_scope': 'same-user',
                'primary_recipe': 'A+B_proposal', 'historical_test_is_not_confirmation': True,
                'no_refit_no_recalibration': True,
                'sha256': {str(p): ab.sha256(p) for p in sources + artifacts + [out / 'development.json']}}
    (out / 'ab-freeze.json').write_text(json.dumps(manifest, indent=2))
    lines = ['# Kiểm tra A/B theo đề cương — bản sửa riêng', '',
        'Development trên dữ liệu cũ; chưa phải xác nhận độc lập. Không đổi mô hình đang chạy.', '',
        'A: HTTP và user–object từ Envoy. B chính: danh tính/cặp workload, PDP deny và cross-cloud từ OPA.',
        'Cặp mới tính theo entity trước đầu cửa sổ; đây là lựa chọn hiện thực hóa được khai báo, không phải định nghĩa duy nhất của PDF.',
        'B_context là bổ sung. B_workload_object không thuộc cấu hình chính.', '']
    for scope, r in result['scopes'].items():
        lines += [f'## {scope}', '', '| Cấu hình | PR-AUC | Recall | FPR | CI95 ΔPR-AUC so với A |',
                  '|---|---:|---:|---:|---|']
        for name, m in r.get('results', {}).items():
            lines.append(f"| {name} | {m['pr_auc']:.4f} | {m['recall']:.4f} | {m['fpr']:.4%} | {m.get('ci_pr_auc_minus_A', '')} |")
        lines += ['', f"Gates: {r.get('gates', r.get('status'))}", '']
    lines += ['Không suy luận sửa code bảo đảm B thắng A. Chỉ dùng dữ liệu bắt đầu sau freeze để xác nhận bản sửa.',
              'Chưa nghiệm thu đủ lượt độc lập, biến thể, shadow và phạm vi hạ tầng chỉ từ bảng này.']
    (out / 'report.md').write_text('\n'.join(lines))
    print('\n'.join(lines), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--features', required=True)
    parser.add_argument('--protocol', default='docs/PROPOSAL-AB-REPAIR-2026-11-15.json', type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    develop(args.features, args.protocol, args.out)
