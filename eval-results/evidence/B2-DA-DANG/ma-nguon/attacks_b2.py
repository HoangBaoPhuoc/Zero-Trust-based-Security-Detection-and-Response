"""usage: attacks_b2.py run --plan <dir>/plan.json --out <dir>/exec     B2 runner: the H7 adapter; only reports named in plan.targets.json are existing ones, all else is as in H7."""
import argparse, json, os, sys
from pathlib import Path
sys.dont_write_bytecode = True; sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
import campaign_adapter_h7 as h7, campaign_adapter_v7 as v7
class Runner(h7.Runner):
    targets = {}
    def _object(self, unit, victim):
        t = self.targets.get(unit['unit_id']); return str(t[victim]) if t else super()._object(unit, victim)
_RUNNER = None
def run_unit(unit):
    global _RUNNER
    if _RUNNER is None:
        _RUNNER = v7._build_real(); _RUNNER.__class__ = Runner; _RUNNER.used_objects = {}
        _RUNNER.targets = json.loads(Path(os.environ['CAMPAIGN_VICTIMS']).with_name('plan.targets.json').read_text())
    return _RUNNER.run(unit)
if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('cmd', choices=['run']); p.add_argument('--plan', type=Path, required=True); p.add_argument('--out', type=Path, required=True); a = p.parse_args()
    import campaign_attacks_env2 as env2; sys.modules['campaign_adapter_v7'] = sys.modules['__main__']; env2.cmd_run(a)
