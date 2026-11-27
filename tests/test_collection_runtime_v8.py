import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collection_runtime_v8 as rt


def cluster(ctx, policy_files, ready=True, extra_pod=False):
    """Fake kubectl output for one cluster. `policy_files` maps ConfigMap key -> body."""
    pods = [dict(kind='Pod', metadata=dict(name='bff-1', labels=dict(app='bff')), spec=dict(nodeName='n1', serviceAccountName='bff'),
                 status=dict(phase='Running', containerStatuses=[dict(imageID='sha256:aaa')]))]
    if extra_pod:
        pods.append(dict(kind='Pod', metadata=dict(name='bff-2', labels=dict(app='bff')), spec=dict(nodeName='n2'),
                         status=dict(phase='Running', containerStatuses=[dict(imageID='sha256:aaa')])))
    items = [dict(kind='ConfigMap', metadata=dict(name='opa-policies-crapi'), data=dict(policy_files)),
             dict(kind='ConfigMap', metadata=dict(name='opa-config'), data=dict(config='x')),
             dict(kind='Deployment', metadata=dict(name='bff'), spec=dict(replicas=1, template=dict(spec=dict(containers=[dict(image='bff:1')]))),
                  status=dict(readyReplicas=1 if ready else 0))] + pods
    return items


class RuntimeV8(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.main, self.v6 = base / 'main', base / 'v6'
        self.main.mkdir(); self.v6.mkdir()
        self.bodies = {}
        for key in rt.COMMON:
            self.bodies[key] = 'package x // ' + key
            (self.main / key).write_text(self.bodies[key])
        for key in rt.OBJECT_POLICY.values():
            self.bodies[key] = 'package v6 // ' + key
            (self.v6 / key).write_text(self.bodies[key])
        self.dirs = (self.main, self.v6)

    def kube(self, ready=True, aws_extra=None, extra_pod=False):
        def fake(ctx, *args):
            kind = args[-1]
            if kind == 'deploy,configmap,pods':
                files = {k: self.bodies[k] for k in rt.COMMON | {rt.OBJECT_POLICY[ctx]}}
                files.update(aws_extra or {} if ctx == 'ctx-aws' else {})
                return dict(items=cluster(ctx, files, ready, extra_pod))
            if kind == 'configmap' or args[-1] == 'istio':
                return dict(data=dict(mesh='m'))
            return dict(items=[])
        return fake

    def test_v6_policy_is_accepted_when_source_is_in_v6_directory(self):
        snap, inventory = rt.snapshot(dirs=self.dirs, kube=self.kube())
        self.assertIn('object_authz_v6.rego', snap['ctx-aws']['policy_sha256'])
        self.assertIn('object_authz_v6_crosscloud.rego', snap['ctx-openstack']['policy_sha256'])
        self.assertEqual(inventory['ctx-aws']['pods'][0]['app'], 'bff')

    def test_v7_behaviour_is_the_regression_it_fixes(self):
        with self.assertRaises(ValueError) as error:          # only the v7 directory is known
            rt.snapshot(dirs=(self.main,), kube=self.kube())
        self.assertIn('Live policy/source mismatch', str(error.exception))

    def test_edited_live_policy_is_rejected(self):
        (self.v6 / 'object_authz_v6.rego').write_text('package v6 // changed on disk')
        with self.assertRaises(ValueError):
            rt.snapshot(dirs=self.dirs, kube=self.kube())

    def test_unexpected_extra_policy_is_rejected(self):
        extra = {'rogue.rego': 'package rogue'}
        (self.main / 'rogue.rego').write_text('package rogue')
        with self.assertRaises(ValueError) as error:
            rt.snapshot(dirs=self.dirs, kube=self.kube(aws_extra=extra))
        self.assertIn('unexpected', str(error.exception))

    def test_unready_deployment_is_rejected(self):
        with self.assertRaises(ValueError):
            rt.snapshot(dirs=self.dirs, kube=self.kube(ready=False))

    def test_pod_inventory_change_does_not_change_the_compared_snapshot(self):
        before, _ = rt.snapshot(dirs=self.dirs, kube=self.kube())
        after, inventory = rt.snapshot(dirs=self.dirs, kube=self.kube(extra_pod=True))
        self.assertEqual(before, after)
        self.assertEqual(len(inventory['ctx-aws']['pods']), 2)

    def test_dump_dir_receives_the_live_policy_bodies(self):
        rt.snapshot(dirs=self.dirs, kube=self.kube(), dump_dir=Path(self.tmp.name) / 'dump')
        self.assertEqual((Path(self.tmp.name) / 'dump' / 'ctx-aws' / 'object_authz_v6.rego').read_text(),
                         self.bodies['object_authz_v6.rego'])


if __name__ == '__main__':
    unittest.main()
