"""B1 attack adapter: the H7 adapter (burst, slow, interleave, scan, single), except that the target is an EXISTING report of the
victim, older than the BFF's 24 h ownership memory, taken from the frozen plan. Nothing is created and no setting is changed."""
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
import campaign_adapter_h7 as h7, campaign_adapter_v7 as v7

class Runner(h7.Runner):
    targets = {}
    def _object(self, unit, victim):
        if unit['workflow'] != 'mechanic_report': raise ValueError('B1 attacks reports only')
        return str(self.targets[unit['unit_id']][victim])

_RUNNER = None
def run_unit(unit):
    global _RUNNER
    if _RUNNER is None:
        _RUNNER = v7._build_real(); _RUNNER.__class__ = Runner; _RUNNER.used_objects = {}
        _RUNNER.targets = json.loads(Path(os.environ['CAMPAIGN_VICTIMS']).with_name('plan.targets.json').read_text())
    return _RUNNER.run(unit)
