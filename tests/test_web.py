import tempfile
import unittest
from pathlib import Path

from detector.monitor import Monitor
from detector.scoring import Assessment, Event, Signal
from detector.storage import History
from detector.web import create_app


class DashboardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.watched = root / "watched & local"
        self.watched.mkdir()
        self.history = History(root / "history.sqlite", self.watched)
        self.monitor = Monitor(self.watched, on_record=self.history.record)
        self.client = create_app(self.monitor, self.history).test_client()

    def test_dashboard_escapes_path(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Ransomware Incident Monitor", response.data)
        self.assertIn(b"watched &amp; local", response.data)

    def test_status_separates_live_assessment_from_alert_history(self):
        self.history.record(Event(1, "created", "draft.txt"), Assessment(
            "suspicious", 2, signals=(Signal("Rapid file writes", 1, 1, 2, ("draft.txt",)),)))
        with self.monitor:
            response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        status = response.json
        self.assertTrue(status["healthy"])
        self.assertIsNone(status["error"])
        self.assertEqual(status["assessment"]["level"], "normal")
        self.assertEqual(status["events"][0]["path"], "draft.txt")
        self.assertEqual(status["alerts"][0]["signals"][0]["files"], ["draft.txt"])

    def test_status_is_read_only_and_reports_inactive_monitor(self):
        self.assertFalse(self.client.get("/api/status").json["healthy"])
        self.assertEqual(self.client.post("/api/status").status_code, 405)
