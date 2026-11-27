#!/usr/bin/env python3
"""Fixed-schedule executor and sampling acceptance for prospective confirmation.

`confirmation_plan` freezes what WILL be collected. This module closes the loop:

  run     executes the frozen attack units at their declared times through a caller-supplied
          adapter, writing a hash-chained, append-only ledger. A unit that fails, aborts,
          overruns or is missed is recorded and is NEVER retried or replaced.
  accept  reconciles the ledger and the background chunk ledger against the frozen plan and
          writes `sampling-acceptance.json` (passed or not, with every problem listed).
  confirm runs the frozen-model confirmation only when that acceptance passed and the dataset
          contains nothing the schedule did not produce.

Passing acceptance proves the executed schedule matches the preregistration. It does not
prove statistical independence beyond the declared resets, arrival-time availability, or
that A+B beats A; `proposal_acceptance_established` stays False.
"""
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
import confirmation_plan as plan_mod
from audit_thesis_dataset import union_seconds

LEDGER = 'executor-ledger.jsonl'
ACCEPTANCE = 'sampling-acceptance.json'
FORMAT = 'confirmation-sampling-acceptance-v1'


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _digest(record):
    body = {k: v for k, v in record.items() if k != 'sha256'}
    return hashlib.sha256(json.dumps(body, sort_keys=True, allow_nan=False).encode()).hexdigest()


class Ledger:
    """Append-only JSONL; each record commits to its predecessor, so edits/deletions are detected."""

    def __init__(self, path):
        self.path = Path(path)

    def records(self):
        if not self.path.exists():
            return []
        records, previous = [], '0'*64
        for number, line in enumerate(self.path.read_text().splitlines()):
            record = json.loads(line)
            if record.get('seq') != number or record.get('prev') != previous or record.get('sha256') != _digest(record):
                raise ValueError('Executor ledger tampered or truncated at record %d' % number)
            records.append(record); previous = record['sha256']
        return records

    def append(self, now, **event):
        prior = self.records()
        record = dict(seq=len(prior), t=now, prev=prior[-1]['sha256'] if prior else '0'*64, **event)
        record['sha256'] = _digest(record)
        with self.path.open('a') as file:
            file.write(json.dumps(record, sort_keys=True, allow_nan=False)+'\n')
            file.flush(); os.fsync(file.fileno())
        return record


def _load_freeze(folder):
    folder = Path(folder)
    record = json.loads((folder/'sampling-freeze.json').read_text())
    plan_mod.verify(folder, record['plan']['start'])     # digest + frozen sources/model unchanged
    return record


class Executor:
    def __init__(self, freeze_folder, out, clock=time.time, sleep=time.sleep):
        self.clock, self.sleep, self.freeze_folder = clock, sleep, Path(freeze_folder)
        self.record = _load_freeze(freeze_folder)
        if clock() >= self.record['plan']['end']:
            raise ValueError('Prospective schedule already ended')
        out = Path(out)
        if out.exists():
            raise ValueError('Preserve previous executor run; start a new output directory')
        out.mkdir(parents=True)
        self.ledger = Ledger(out/LEDGER)
        self.ledger.append(clock(), event='start', freeze_sha256=_sha(self.freeze_folder/'sampling-freeze.json'))

    def run(self, run_unit):
        """`run_unit(unit) -> {status, episode_ids, reset_verified, qa_passed, qa_reasons}`.

        The adapter must perform exactly the unit's frozen workflow/actor/variant. An exception
        or a non-'verified' status is recorded as is; the schedule then moves on.
        """
        for unit in sorted(self.record['plan']['attack_units'], key=lambda u: (u['start'], u['unit_id'])):
            now = self.clock()
            if now >= unit['end']:
                self.ledger.append(now, event='unit', unit_id=unit['unit_id'], status='missed', reason='scheduled window passed')
                continue
            if now < unit['start']:
                self.sleep(unit['start']-now)
            started = self.clock()
            self.ledger.append(started, event='unit_start', unit_id=unit['unit_id'])
            try:
                result = run_unit(dict(unit))
            except Exception as error:          # recorded, never retried
                self.ledger.append(self.clock(), event='unit', unit_id=unit['unit_id'], status='aborted',
                                   reason=type(error).__name__)
                continue
            ended = self.clock()
            status = 'verified' if result.get('status') == 'verified' else 'failed'
            if ended > unit['end']:
                status = 'overrun'
            self.ledger.append(ended, event='unit', unit_id=unit['unit_id'], status=status, started=started, ended=ended,
                               episode_ids=list(result.get('episode_ids', [])),
                               reset_verified=dict(result.get('reset_verified', {})),
                               qa_passed=bool(result.get('qa_passed')), qa_reasons=list(result.get('qa_reasons', [])))
        self.ledger.append(self.clock(), event='end')


def _required_resets(unit):
    value = unit['reset_requirements']
    return sorted(value) if isinstance(value, (list, tuple, dict)) else [str(value)]


def background_hours(plan, chunks):
    """Union of QA-valid chunk time inside planned intervals whose scenario mix the chunk attests."""
    clipped, rejected = [], []
    for chunk in chunks:
        ok = (chunk.get('status') == 'valid' and all(isinstance(chunk.get(k), (int, float)) for k in ('t_start', 't_end'))
              and chunk['t_end'] > chunk['t_start'])
        pieces = []
        if ok:
            for interval in plan['background_intervals']:
                if sorted(chunk.get('scenario_mix') or []) != sorted(interval['scenario_mix']):
                    continue
                lo, hi = max(chunk['t_start'], interval['start']), min(chunk['t_end'], interval['end'])
                if hi > lo:
                    pieces.append((lo, hi))
        if pieces:
            clipped += pieces
        else:
            rejected.append(str(chunk.get('chunk_id')))
    return (union_seconds(clipped)/3600 if clipped else 0.), rejected


def accept(freeze_folder, ledger_path, chunks_path, out):
    freeze_folder, out = Path(freeze_folder), Path(out)
    if out.exists():
        raise ValueError('Preserve previous acceptance')
    record = _load_freeze(freeze_folder)
    plan = record['plan']
    entries = Ledger(ledger_path).records()
    chunks = [json.loads(line) for line in Path(chunks_path).read_text().splitlines() if line.strip()]
    freeze_sha = _sha(freeze_folder/'sampling-freeze.json')
    units = {u['unit_id']: u for u in plan['attack_units']}
    problems = []
    if not entries or entries[0].get('event') != 'start' or entries[0].get('freeze_sha256') != freeze_sha:
        problems.append('ledger does not begin with this frozen plan')
    starts, terminals = {}, {}
    for entry in entries:
        unit_id = entry.get('unit_id')
        if entry.get('event') in ('unit_start', 'unit'):
            if unit_id not in units:
                problems.append('ledger unit not in frozen plan: %s' % unit_id); continue
            bucket = starts if entry['event'] == 'unit_start' else terminals
            if unit_id in bucket:
                problems.append('unit recorded twice (retry/replacement forbidden): %s' % unit_id)
            bucket[unit_id] = entry
    problems += ['unit started without a terminal record: %s' % u for u in starts if u not in terminals]
    verified, statuses, seen_episodes = [], {}, set()
    for unit_id, entry in terminals.items():
        unit, status = units[unit_id], entry['status']
        if status == 'verified':
            needed = _required_resets(unit)
            reasons = []
            if not (unit['start'] <= entry.get('started', -1) and entry.get('ended', float('inf')) <= unit['end']):
                reasons.append('outside frozen window')
            if entry.get('qa_passed') is not True:
                reasons.append('QA not passed')
            if not entry.get('episode_ids') or seen_episodes & set(entry['episode_ids']):
                reasons.append('missing or reused episode IDs')
            if any(entry.get('reset_verified', {}).get(name) is not True for name in needed):
                reasons.append('declared reset not verified')
            if reasons:
                status = 'invalid: ' + '; '.join(reasons)
            else:
                seen_episodes |= set(entry['episode_ids']); verified.append((unit, entry))
        statuses[unit_id] = status
    by_actor = {}
    for unit, entry in verified:
        by_actor.setdefault(unit['actor'], []).append(entry)
    for actor, items in by_actor.items():
        items.sort(key=lambda e: e['started'])
        if any(b['started']-a['ended'] < plan['buffer_seconds'] for a, b in zip(items, items[1:])):
            problems.append('actual history buffer between units violated for actor ' + actor)
    if len(verified) < plan['minimum_bola_units']:
        problems.append('verified units %d below preregistered minimum %d (no replacement allowed)'
                        % (len(verified), plan['minimum_bola_units']))
    if not any(u['variant_group'].startswith('holdout:') for u, _ in verified):
        problems.append('no verified holdout-variant unit')
    hours, rejected = background_hours(plan, chunks)
    if hours < plan['minimum_background_hours']:
        problems.append('QA-valid attested background %.2fh below minimum %.0fh' % (hours, plan['minimum_background_hours']))
    outcome = dict(
        format=FORMAT, passed=not problems, problems=problems,
        freeze_dir=str(freeze_folder.resolve()), freeze_sha256=freeze_sha,
        ledger=str(Path(ledger_path).resolve()), ledger_sha256=_sha(ledger_path),
        chunks=str(Path(chunks_path).resolve()), chunks_sha256=_sha(chunks_path),
        planned_units=len(units), verified_units=len(verified),
        unit_status={s: sum(v == s for v in statuses.values()) for s in sorted(set(statuses.values()))},
        not_run_units=sorted(set(units)-set(terminals)),
        verified=[dict(unit_id=u['unit_id'], pair_id=u['pair_id'], actor=u['actor'], episode_ids=e['episode_ids'])
                  for u, e in verified],
        valid_background_hours=hours, rejected_background_chunks=rejected,
        statistical_independence_established=False,
        limits='Schedule/ledger reconciliation only. Independence beyond declared resets, arrival-time '
               'availability and model gain are separate verifications; background hours are wall-clock '
               'union and are not reduced by attack-unit exposure.')
    out.mkdir(parents=True)
    target = out/ACCEPTANCE
    target.write_text(json.dumps(outcome, indent=2, allow_nan=False)+'\n')
    (out/(ACCEPTANCE+'.sha256')).write_text(_sha(target)+'\n')
    return outcome


def load_acceptance(folder):
    """Re-verify the acceptance and every artifact it names; raise unless it passed untouched."""
    folder = Path(folder)
    target = folder/ACCEPTANCE
    if _sha(target) != (folder/(ACCEPTANCE+'.sha256')).read_text().strip():
        raise ValueError('Sampling acceptance digest mismatch')
    outcome = json.loads(target.read_text())
    if outcome.get('format') != FORMAT or outcome.get('passed') is not True:
        raise ValueError('Sampling acceptance did not pass: ' + json.dumps(outcome.get('problems')))
    for key, path_key in (('freeze_sha256', 'freeze_dir'), ('ledger_sha256', 'ledger'), ('chunks_sha256', 'chunks')):
        path = Path(outcome[path_key])
        path = path/'sampling-freeze.json' if key == 'freeze_sha256' else path
        if _sha(path) != outcome[key]:
            raise ValueError('Artifact changed after acceptance: ' + str(path))
    Ledger(outcome['ledger']).records()
    _load_freeze(outcome['freeze_dir'])
    return outcome


def confirm(bundle_file, datasets, acceptance_folder, out):
    """Frozen-model confirmation gated on a passed, untampered sampling acceptance."""
    import bola_experiment as exp
    acceptance = load_acceptance(acceptance_folder)
    freeze = _load_freeze(acceptance['freeze_dir'])
    if freeze['source_sha256'].get(str(Path(bundle_file).resolve())) != _sha(bundle_file):
        raise ValueError('Model bundle is not the one frozen with the sampling plan')
    frame = exp.load_partition(datasets)[0]
    episodes = {e for item in acceptance['verified'] for e in item['episode_ids']}
    pairs = {item['pair_id'] for item in acceptance['verified']}
    foreign = (set(frame.run_id)-{''})-episodes
    if foreign:
        raise ValueError('Dataset contains episodes the executed schedule did not verify: %s' % sorted(foreign)[:5])
    if (set(frame.pair_id)-{''})-pairs:
        raise ValueError('Dataset contains pairs outside the verified schedule')
    report = exp.confirm(bundle_file, datasets, out)
    path = Path(out)/'report.json'
    report.update(confirmation_sampling_preregistered=True, proposal_acceptance_established=False,
                  sampling_acceptance=dict(sha256=_sha(Path(acceptance_folder)/ACCEPTANCE),
                                           verified_units=acceptance['verified_units'],
                                           valid_background_hours=acceptance['valid_background_hours'],
                                           verified_units_absent_from_dataset=len(episodes-set(frame.run_id))),
                  outstanding=['statistical independence of units beyond declared resets',
                               'arrival-time deadline validation', 'shadow operational validation'])
    path.write_text(json.dumps(report, indent=2, allow_nan=False))
    return report


def _adapter(spec):
    module, _, name = spec.partition(':')
    return getattr(importlib.import_module(module), name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('run'); p.add_argument('--freeze', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True); p.add_argument('--adapter', required=True, help='module:function')
    p = sub.add_parser('accept'); p.add_argument('--freeze', type=Path, required=True)
    p.add_argument('--ledger', type=Path, required=True); p.add_argument('--chunks', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p = sub.add_parser('confirm'); p.add_argument('--bundle', type=Path, required=True)
    p.add_argument('--datasets', nargs='+', required=True); p.add_argument('--acceptance', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'run':
        Executor(args.freeze, args.out).run(_adapter(args.adapter)); result = dict(ledger=str(args.out/LEDGER))
    elif args.command == 'accept':
        result = accept(args.freeze, args.ledger, args.chunks, args.out)
    else:
        result = confirm(args.bundle, args.datasets, args.acceptance, args.out)
    print(json.dumps(result, indent=2, allow_nan=False))
