import tempfile
import unittest
from pathlib import Path
from queue import Queue
from time import monotonic

from detector.monitor import Monitor
from detector.scoring import CanaryEvidence


class MonitorTests(unittest.TestCase):
    def test_samples_file_before_and_after_live_write(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sample = root / "sample.bin"
            sample.write_bytes(b"A" * 4096)
            records = Queue()
            with Monitor(root, on_record=lambda event, assessment: records.put(event)):
                sample.write_bytes(bytes(range(256)) * 16)
                event = self.await_event(records, "modified")
                self.assertAlmostEqual(event.entropy_delta, 8)

    def test_observes_file_operations_and_calls_hooks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            records = Queue()
            with Monitor(
                root, on_record=lambda event, assessment: records.put(event),
                canary_check=lambda event: CanaryEvidence(event.path, "test evidence"),
            ) as monitor:
                source = root / "sample.txt"
                source.write_text("example", encoding="utf-8")
                created = self.await_event(records, "created")
                source.rename(root / "renamed.txt")
                event = self.await_event(records, "renamed")
                self.assertEqual((event.path, event.destination), ("sample.txt", "renamed.txt"))
                self.assertIsNotNone(created.file_id)
                self.assertEqual(created.file_id, event.file_id)
                self.assertEqual(event.canary.path, "sample.txt")
                self.assertTrue(monitor.healthy)

    def await_event(self, records, kind):
        deadline = monotonic() + 4
        while monotonic() < deadline:
            event = records.get(timeout=max(.01, deadline - monotonic()))
            if event.kind == kind:
                return event
        self.fail(f"No {kind} event")
