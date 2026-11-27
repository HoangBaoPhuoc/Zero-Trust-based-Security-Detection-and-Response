import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import freeze_campaign_v8 as f8

ROOT = Path(__file__).resolve().parents[1]


class FreezeV8(unittest.TestCase):
    def test_every_listed_file_exists(self):
        self.assertEqual([f for f in f8.FILES if not (ROOT / f).is_file()], [])

    def test_no_duplicates_and_v7_launcher_is_not_frozen(self):
        self.assertEqual(len(f8.FILES), len(set(f8.FILES)))
        self.assertNotIn('scripts/launch_campaign_v7.sh', f8.FILES)

    def test_the_files_that_decide_what_is_collected_are_frozen(self):
        for name in ('tests/campaign_chunks_v8.py', 'tests/collection_runtime_v8.py', 'tests/campaign_probes_v8.py',
                     'tests/campaign_adapter_v7.py', 'tests/campaign_plan_v7.py', 'ml/dataset_inventory.py',
                     'scripts/launch_campaign_v8.sh'):
            self.assertIn(name, f8.FILES)


if __name__ == '__main__':
    unittest.main()
