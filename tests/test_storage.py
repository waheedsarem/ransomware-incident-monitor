import sqlite3
import tempfile
import unittest
from pathlib import Path

from detector.scoring import Assessment, CanaryEvidence, Event, Signal
from detector.storage import History


class HistoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.watched = root / "watched"
        self.watched.mkdir()
        self.database = root / "history.sqlite"

    def test_events_and_alert_evidence_survive_reopen(self):
        history = History(self.database, self.watched)
        assessment = Assessment("high", 4, signals=(Signal("Canary file changed", 1, 1, 4, ("a",)),))
        history.record(Event(1, "modified", "a", file_id="file", entropy_before=1.0,
                             entropy_after=3.0, canary=CanaryEvidence("a", "content changed")), assessment)
        history.record(Event(2, "renamed", "a", "b", "file"), assessment)

        reopened = History(self.database, self.watched)
        renamed, modified = reopened.recent_events()
        self.assertEqual(renamed["destination"], "b")
        self.assertEqual(renamed["file_id"], modified["file_id"])
        self.assertEqual((modified["entropy_before"], modified["entropy_after"]), (1.0, 3.0))
        self.assertEqual(modified["canary"], {"path": "a", "reason": "content changed"})
        alert, = reopened.recent_alerts()
        self.assertEqual((alert["timestamp"], alert["level"], alert["score"]), (1.0, "high", 4))
        self.assertEqual(alert["signals"], [dict(label="Canary file changed", count=1,
                                               threshold=1, weight=4, files=["a"])])

    def test_migrates_older_events_and_alerts(self):
        with sqlite3.connect(self.database) as db:
            db.executescript("""
                CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp REAL NOT NULL,
                                     kind TEXT NOT NULL, path TEXT NOT NULL);
                CREATE TABLE alerts (event_id INTEGER PRIMARY KEY REFERENCES events(id),
                                     level TEXT NOT NULL, score INTEGER NOT NULL, signals TEXT NOT NULL);
                CREATE INDEX events_timestamp ON events(timestamp);
                INSERT INTO events VALUES (8, 123, 'created', 'old.txt');
                INSERT INTO alerts VALUES (8, 'suspicious', 2, '[]');
                PRAGMA user_version = 1;
            """)
        db.close()
        history = History(self.database, self.watched)
        old, = history.recent_events()
        self.assertEqual(old, dict(id=8, timestamp=123, kind="created", path="old.txt",
                                   destination=None, file_id=None, entropy_before=None,
                                   entropy_after=None, canary=None))
        self.assertEqual(history.recent_alerts()[0]["event_id"], 8)
        history.record(Event(124, "modified", "new.txt"), Assessment())
        self.assertEqual(len(History(self.database, self.watched).recent_events()), 2)

    def test_rejects_database_in_watched_directory(self):
        with self.assertRaisesRegex(ValueError, "outside the watched directory"):
            History(self.watched / "history.sqlite", self.watched)
