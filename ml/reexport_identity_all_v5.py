#!/usr/bin/env python3
"""Re-export every VALID v5 background chunk with the user kept and credentials dropped (see reexport_identity_v5).

Resumable: a chunk whose `raw-identity/<id>/export-audit.json` already says passed is skipped; a half-written directory
from an interrupted run is moved aside (never deleted) and the chunk is exported again. Sequential, `nice`d, and it
stops before the disk fills. Originals under `raw/` are never modified. Use --dry-run to see the plan.
"""
import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reexport_identity_v5 as one  # noqa: E402


def dir_bytes(path):
    return sum(f.stat().st_size for f in Path(path).rglob('*') if f.is_file())


def valid_chunks(bg):
    rows = [json.loads(line) for line in (bg / 'chunks.jsonl').read_text().splitlines() if line.strip()]
    return [r['chunk_id'] for r in rows if r.get('status') == 'valid']


def done(out):
    audit = out / 'export-audit.json'
    try:
        return audit.exists() and json.loads(audit.read_text()).get('passed') is True
    except ValueError:
        return False


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bg', type=Path, required=True, help='campaign bg dir (has chunks.jsonl and raw/)')
    p.add_argument('--loki', default='http://localhost:13100')
    p.add_argument('--min-free-gb', type=float, default=3.0, help='extra free space required beyond the chunk size')
    p.add_argument('--dry-run', action='store_true')
    args = p.parse_args()
    os.nice(5)
    bg, target = args.bg, args.bg / 'raw-identity'
    target.mkdir(exist_ok=True)
    todo = []
    for cid in valid_chunks(bg):
        src = bg / 'raw' / cid
        if not (src / 'export-audit.json').exists():
            print(f'skip {cid}: no original export', flush=True)
        elif done(target / cid):
            print(f'done {cid}', flush=True)
        else:
            todo.append(cid)
    print(f'to do: {len(todo)} chunk(s): {todo}', flush=True)
    for cid in todo:
        need = dir_bytes(bg / 'raw' / cid) + args.min_free_gb * 2**30
        free = shutil.disk_usage(bg).free
        if free < need:
            print(f'STOP before {cid}: free {free / 2**30:.1f} GiB < needed {need / 2**30:.1f} GiB', flush=True)
            return 2
        if args.dry_run:
            print(f'would export {cid} (needs {need / 2**30:.1f} GiB, free {free / 2**30:.1f})', flush=True)
            continue
        out = target / cid
        if out.exists():
            aside = target / f'{cid}.incomplete-{int(time.time())}'
            out.rename(aside)
            print(f'moved half-written {cid} aside -> {aside.name}', flush=True)
        started = time.time()
        one.reexport(args.loki, bg / 'raw' / cid, out)
        print(f'ok {cid} in {time.time() - started:.0f}s', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
