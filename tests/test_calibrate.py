import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detector.calibrate import ActivityWindows, main, recommend_threshold
from detector.scoring import Assessment, Event, Rules


class CalibrationTests(unittest.TestCase):
    def test_threshold_uses_headroom_and_falls_back_for_sparse_activity(self):
        self.assertEqual(recommend_threshold([20, 20, 20, 20, 20, 0], 12), (24, 5))
        self.assertEqual(recommend_threshold([20, 20, 20, 20, 0], 12), (12, 4))
        self.assertEqual(recommend_threshold([1, 1, 1, 1, 1], 12), (12, 5))

    def test_counts_distinct_files_in_complete_windows(self):
        activity = ActivityWindows(5, 2)
        activity.start = 10
        for event in (
            Event(9, "modified", "before"),
            Event(10, "modified", "same", file_id="1"),
            Event(12, "modified", "same", file_id="1"),
            Event(14, "renamed", "same", "after", file_id="1"),
            Event(15, "modified", "after", file_id="1"),
            Event(20, "modified", "outside"),
        ):
            activity.record(event, Assessment())
        self.assertEqual([len(bucket) for bucket in activity.writes], [1, 1])
        self.assertEqual([len(bucket) for bucket in activity.renames], [1, 0])

    def test_output_loads_as_normal_rules(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp, "watch")
            root.mkdir()
            output = Path(temp, "rules.json")
            activity = ActivityWindows(5, 5)
            for bucket in activity.writes:
                bucket.update(range(20))
            argv = ["calibrate", "--watch", str(root), "--output", str(output)]
            with patch("sys.argv", argv), patch("detector.calibrate.capture", return_value=activity):
                main()
            rules = Rules.load(output)
            self.assertEqual((rules.write_files, rules.rename_files), (24, 8))
