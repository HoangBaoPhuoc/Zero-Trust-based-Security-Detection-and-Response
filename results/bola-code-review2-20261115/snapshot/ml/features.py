#!/usr/bin/env python3
"""Default feature builder for new owner-verified BOLA collections.

Fails before extraction on incomplete actor/workflow controls. Uses a versioned
feature contract; old features_v2/model artifacts retain their original meaning.
"""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
import collection_quality
import feature_contract as contract
import matched_features_v2 as matched
import ab_features as ab


def build(raw,requests,out):
    if out.exists():raise ValueError('Preserve earlier dataset; use a new output directory')
    rows=[json.loads(line) for line in requests.read_text().splitlines() if line.strip()]
    plan=json.loads((requests.parent/'plan.json').read_text())
    quality=collection_quality.validate(rows,plan)
    if not quality['passed']:
        raise ValueError('Collection design quality failed before extraction: '+json.dumps(quality['problems']))
    # These overrides are local to this invocation and restored even on failure.
    with patch.object(matched.fv,'_make_opa_parser',contract.strict_opa_parser), \
         patch.object(matched,'object_ids',contract.object_ids), \
         patch.object(ab,'deduplicate',contract.canonical), \
         patch.object(ab,'window_features',contract.window_features):
        audit=matched.build_dataset(raw,requests,out)
    schema=dict(format=contract.SCHEMA,window_seconds=300,step_seconds=60,
        A=list(contract.A_COLS),B_original=list(contract.B_COLS),
        secondary_B=list(ab.B_CONTEXT),collection_quality=quality,
        HTTP_unit='canonical entity/request-id/method/path; earliest duplicate',
        PDP_unit='canonical entity/request-id/source/destination/method/path policy hop',
        missing_decision='NaN; never implicit allow',
        object_scope='UUID, numeric resource IDs, opaque resource IDs and ID query parameters, including public posts',
        model_compatibility='Requires a model trained and frozen with this exact feature schema; no legacy model hot-swap',
        source_sha256={str(p):ab.sha256(p) for p in [Path(__file__),Path(contract.__file__),Path(collection_quality.__file__),Path(matched.__file__)]})
    (out/'feature-schema.json').write_text(json.dumps(schema,indent=2))
    (out/'collection-quality.json').write_text(json.dumps(quality,indent=2))
    return dict(audit,feature_schema=contract.SCHEMA,collection_quality=quality)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',type=Path,required=True)
    p.add_argument('--requests',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    print(json.dumps(build(args.raw,args.requests,args.out),indent=2))
