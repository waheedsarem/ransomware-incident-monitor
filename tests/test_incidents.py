import tempfile
import unittest
from pathlib import Path

from detector.scoring import CanaryEvidence, Event, Rules, Scorer
from detector.storage import History


class IncidentTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.watched = root / "watched"
        self.watched.mkdir()
        self.database = root / "history.sqlite"
        self.rules = Rules(write_files=2, rename_files=1, rewrite_rename_files=1)
        self.history = History(self.database, self.watched)
        self.scorer = Scorer(self.rules)

    def record(self, event):
        self.scorer.add(event)
        self.history.record(event, self.scorer.assess(event.timestamp))

    def test_burst_escalates_and_keeps_renamed_file_in_one_timeline(self):
        self.record(Event(10, "modified", "report.txt", file_id="report", entropy_before=1, entropy_after=2))
        self.record(Event(11, "modified", "notes.txt", file_id="notes"))
        incident, = self.history.recent_incidents()
        self.assertEqual((incident["started_at"], incident["peak_level"], incident["peak_score"]),
                         (10, "suspicious", 2))

        self.record(Event(12, "renamed", "report.txt", "report.reviewed.txt", "report",
                          canary=CanaryEvidence("report.txt", "renamed")))
        self.assertEqual(self.scorer.assess(18).level, "normal")
        self.history.close_idle_incident(18)

        reopened = History(self.database, self.watched)
        incident, = reopened.recent_incidents()
        self.assertEqual((incident["closed_at"], incident["peak_level"], incident["peak_score"]), (18, "high", 9))
        details = reopened.incident(incident["id"])
        report = next(group for group in details["files"] if group["file_id"] == "report")
        modified, renamed = report["events"]
        self.assertEqual((modified["kind"], renamed["kind"], renamed["destination"]),
                         ("modified", "renamed", "report.reviewed.txt"))
        self.assertEqual(renamed["canary"], dict(path="report.txt", reason="renamed"))
        self.assertIn("Existing files rewritten then renamed", [signal["label"] for signal in details["signals"]])
        self.assertTrue(reopened.incident(incident["id"], event_limit=1)["truncated"])

    def test_idle_check_does_not_close_a_newer_incident(self):
        self.record(Event(11, "modified", "decoy.txt", canary=CanaryEvidence("decoy.txt", "changed")))
        self.history.close_idle_incident(10)
        self.assertIsNone(self.history.recent_incidents()[0]["closed_at"])
        self.record(Event(20, "modified", "decoy.txt", canary=CanaryEvidence("decoy.txt", "changed again")))
        newer, older = self.history.recent_incidents()
        self.assertIsNone(newer["closed_at"])
        self.assertEqual(older["closed_at"], 16)
        self.assertEqual(len(self.history.recent_alerts()), 2)

    def test_restart_closes_old_session_and_separates_new_events(self):
        canary = CanaryEvidence("decoy.txt", "changed")
        self.record(Event(10, "modified", "decoy.txt", canary=canary))
        reopened = History(self.database, self.watched)
        reopened.close_previous_session()
        event = Event(11, "modified", "decoy.txt", canary=canary)
        scorer = Scorer(self.rules)
        scorer.add(event)
        reopened.record(event, scorer.assess(11))
        newer, older = reopened.recent_incidents()
        self.assertEqual(older["closed_at"], 10)
        self.assertEqual(newer["started_at"], 11)
        self.assertEqual(len(reopened.incident(newer["id"])["files"][0]["events"]), 1)
