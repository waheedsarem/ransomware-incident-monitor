import tempfile
import unittest
from pathlib import Path
from threading import Event as Signal
from time import time

from detector.canary import CanaryChecker, MAX_CANARY_BYTES
from detector.monitor import Monitor
from detector.scoring import CanaryEvidence, Event, Rules
from detector.storage import History
from detector.web import create_app


class CanaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.root = self.folder / "watched"
        self.root.mkdir()
        self.decoy = self.root / "decoy.txt"
        self.decoy.write_bytes(b"original")
        self.checker = CanaryChecker(self.root, ["decoy.txt"])

    def check(self, kind="modified", path="decoy.txt", destination=None):
        return self.checker(Event(time(), kind, path, destination))

    def test_reports_content_change_and_ignores_unchanged_contents(self):
        self.decoy.write_bytes(b"original")
        self.assertIsNone(self.check())
        self.decoy.write_bytes(b"revision")
        self.assertEqual(self.check(), CanaryEvidence("decoy.txt", "content changed"))
        self.assertIsNone(self.check(path="other.txt"))

    def test_reports_rename_at_registered_path(self):
        self.decoy.rename(self.root / "moved.txt")
        self.assertEqual(self.check("renamed", destination="moved.txt"), CanaryEvidence("decoy.txt", "renamed"))

    def test_reports_deletion(self):
        self.decoy.unlink()
        self.assertIsNone(self.check())
        self.assertEqual(self.check("deleted"), CanaryEvidence("decoy.txt", "deleted"))

    def test_checks_contents_when_another_file_is_renamed_over_the_canary(self):
        replacement = self.root / "replacement.txt"
        replacement.write_bytes(b"replacement")
        replacement.replace(self.decoy)
        self.assertEqual(self.check("renamed", "replacement.txt", "decoy.txt"),
                         CanaryEvidence("decoy.txt", "content changed"))

    def test_rejects_outside_paths_and_links(self):
        outside = self.folder / "outside.txt"
        outside.write_bytes(b"keep this")
        for path in (outside, "../outside.txt"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "inside the watched directory"):
                CanaryChecker(self.root, [path])
        link = self.root / "link.txt"
        try:
            link.symlink_to(outside)
        except OSError as error:
            self.skipTest(f"Symlinks require platform support and permissions: {error}")
        with self.assertRaisesRegex(ValueError, "direct path"):
            CanaryChecker(self.root, [link])

    def test_size_limit_and_growing_canary(self):
        self.decoy.write_bytes(b"x" * MAX_CANARY_BYTES)
        self.checker = CanaryChecker(self.root, ["decoy.txt"])
        self.assertIsNone(self.check())
        with self.decoy.open("ab") as stream:
            stream.write(b"x")
        self.assertEqual(self.check(), CanaryEvidence("decoy.txt", "content changed"))
        with self.assertRaisesRegex(ValueError, "64 KiB"):
            CanaryChecker(self.root, ["decoy.txt"])

    def test_single_change_reaches_high_and_is_served_in_incident_timeline(self):
        recorded = Signal()
        rules = Rules()
        history = History(self.folder / "history.sqlite", self.root)

        def record(event, assessment):
            history.record(event, assessment)
            if event.canary:
                recorded.set()

        with Monitor(self.root, rules=rules, canary_check=self.checker, on_record=record) as monitor:
            self.decoy.write_bytes(b"changed")
            self.assertTrue(recorded.wait(5), monitor.error)
            client = create_app(monitor, history).test_client()
            incident, = client.get("/api/status").get_json()["incidents"]
            details = client.get(f"/api/incidents/{incident['id']}").get_json()
            self.assertEqual((details["peak_level"], details["peak_score"]), ("high", rules.high_score))
            self.assertEqual([signal["label"] for signal in details["signals"]], ["Canary file changed"])
            evidence = [event["canary"] for file in details["files"] for event in file["events"] if event["canary"]]
            self.assertIn({"path": "decoy.txt", "reason": "content changed"}, evidence)
