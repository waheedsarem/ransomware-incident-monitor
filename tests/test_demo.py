import tempfile
import unittest
from pathlib import Path

from detector.demo import BATCH_SIZE, SAMPLE, SCENARIOS, prepared_workload
from detector.scoring import shannon_entropy


class DemoTests(unittest.TestCase):
    def test_workloads_leave_surrounding_files_untouched(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            neighbor = parent / 'sample-00.bin'
            neighbor.write_bytes(b'keep this')
            for scenario in SCENARIOS:
                with self.subTest(scenario=scenario):
                    with prepared_workload(scenario, parent) as (directory, run):
                        self.assertEqual(directory.parent, parent)
                        run()
                        self.assertEqual(len(list(directory.iterdir())), 1 if scenario == 'normal' else BATCH_SIZE)
                    self.assertEqual(list(parent.iterdir()), [neighbor])
                    self.assertEqual(neighbor.read_bytes(), b'keep this')

    def test_prepared_files_match_the_intended_scenarios(self):
        with prepared_workload('normal') as (directory, run):
            note = directory / 'note.txt'
            original = note.read_bytes()
            run()
            self.assertGreater(len(note.read_bytes()), len(original))
            self.assertTrue(note.read_bytes().startswith(original))
        with prepared_workload('backup') as (directory, run):
            self.assertEqual(list(directory.iterdir()), [])
            run()
            self.assertEqual({path.suffix for path in directory.iterdir()}, {'.txt'})
        with prepared_workload('rename-burst') as (directory, run):
            self.assertEqual((directory / 'sample-00.bin').read_bytes(), SAMPLE)
            run()
            self.assertFalse((directory / 'sample-00.bin').exists())
            self.assertEqual((directory / 'sample-00.revised').read_bytes(), b'B' * len(SAMPLE))
        with prepared_workload('entropy-burst') as (directory, run):
            sample = directory / 'sample-00.bin'
            self.assertEqual(shannon_entropy(sample.read_bytes()), 0)
            run()
            self.assertEqual(shannon_entropy(sample.read_bytes()), 8)

    def test_cleanup_on_interruption(self):
        with self.assertRaises(KeyboardInterrupt):
            with prepared_workload('normal') as (directory, _):
                raise KeyboardInterrupt
        self.assertFalse(directory.exists())
