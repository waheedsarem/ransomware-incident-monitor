"""SQLite history for the monitor's event and assessment callback."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from threading import Lock

from .scoring import Assessment, Event, Rules


class History:
    def __init__(self, database: Path, watched: Path, *, window_seconds: float = Rules.window_seconds):
        self.path = database.resolve()
        self.window_seconds = window_seconds
        self.writer = Lock()
        if self.path.is_relative_to(watched.resolve()):
            raise ValueError("The history database must be outside the watched directory.")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 3:
                raise ValueError(f"Unsupported history schema version {version}.")
            if version == 0:
                db.execute("""
                    CREATE TABLE events (
                        id INTEGER PRIMARY KEY, timestamp REAL NOT NULL,
                        kind TEXT NOT NULL, path TEXT NOT NULL
                    )
                """)
                db.execute("""
                    CREATE TABLE alerts (
                        event_id INTEGER PRIMARY KEY REFERENCES events(id),
                        level TEXT NOT NULL, score INTEGER NOT NULL, signals TEXT NOT NULL
                    )
                """)
                db.execute("CREATE INDEX events_timestamp ON events(timestamp)")
            if version < 2:
                for column in ("destination TEXT", "file_id TEXT", "entropy_before REAL",
                               "entropy_after REAL", "canary TEXT"):
                    db.execute(f"ALTER TABLE events ADD COLUMN {column}")
            if version < 3:
                db.execute("""
                    CREATE TABLE incidents (
                        id INTEGER PRIMARY KEY, started_at REAL NOT NULL, closed_at REAL,
                        first_event_id INTEGER NOT NULL REFERENCES events(id),
                        last_event_id INTEGER NOT NULL REFERENCES events(id),
                        last_event_at REAL NOT NULL, peak_level TEXT NOT NULL,
                        peak_score INTEGER NOT NULL, signals TEXT NOT NULL
                    )
                """)
                db.execute("CREATE UNIQUE INDEX incident_open ON incidents((1)) WHERE closed_at IS NULL")
                db.execute("PRAGMA user_version = 3")
            self.previous_session_end = db.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        self.last_alert = None

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            with db:
                yield db
        finally:
            db.close()

    def record(self, event: Event, assessment: Assessment) -> None:
        signals = json.dumps([asdict(signal) for signal in assessment.signals])
        signature = (assessment.level, tuple(signal.label for signal in assessment.signals))
        with self.writer:
            with self.connect() as db:
                event_id = db.execute("""
                    INSERT INTO events (timestamp, kind, path, destination, file_id,
                                        entropy_before, entropy_after, canary)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (event.timestamp, event.kind, event.path, event.destination, event.file_id,
                      event.entropy_before, event.entropy_after,
                      json.dumps(asdict(event.canary)) if event.canary else None)).lastrowid
                started = self.update_incident(db, event, event_id, assessment, signals)
                if assessment.level != "normal" and (started or signature != self.last_alert):
                    db.execute("INSERT INTO alerts VALUES (?, ?, ?, ?)",
                               (event_id, assessment.level, assessment.score, signals))
            self.last_alert = signature

    def update_incident(self, db, event, event_id, assessment, signals) -> bool:
        active = db.execute("SELECT * FROM incidents WHERE closed_at IS NULL").fetchone()
        window_start = event.timestamp - self.window_seconds
        if active and active["last_event_at"] <= window_start:
            db.execute("UPDATE incidents SET closed_at = ? WHERE id = ?",
                       (active["last_event_at"] + self.window_seconds, active["id"]))
            active = None
        if assessment.level == "normal":
            if active:
                db.execute("UPDATE incidents SET closed_at = ? WHERE id = ?", (event.timestamp, active["id"]))
            return False
        if active is None:
            last_incident_end = db.execute("""
                SELECT last_event_id FROM incidents ORDER BY id DESC LIMIT 1
            """).fetchone()
            after_id = max(self.previous_session_end, last_incident_end[0] if last_incident_end else 0)
            first = db.execute("""
                SELECT id, timestamp FROM events WHERE timestamp > ? AND id > ?
                ORDER BY id LIMIT 1
            """, (window_start, after_id)).fetchone()
            db.execute("""
                INSERT INTO incidents (started_at, first_event_id, last_event_id, last_event_at,
                                       peak_level, peak_score, signals) VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (first["timestamp"], first["id"], event_id, event.timestamp,
                  assessment.level, assessment.score, signals))
            return True
        db.execute("UPDATE incidents SET last_event_id = ?, last_event_at = ? WHERE id = ?",
                   (event_id, event.timestamp, active["id"]))
        if assessment.score > active["peak_score"]:
            db.execute("UPDATE incidents SET peak_level = ?, peak_score = ?, signals = ? WHERE id = ?",
                       (assessment.level, assessment.score, signals, active["id"]))
        return False

    def close_idle_incident(self, observed_at: float) -> None:
        with self.writer:
            if self.last_alert is None or self.last_alert[0] == "normal":
                return
            with self.connect() as db:
                closed = db.execute("""
                    UPDATE incidents SET closed_at = ?
                    WHERE closed_at IS NULL AND last_event_at < ?
                """, (observed_at, observed_at)).rowcount
            if closed:
                self.last_alert = None

    def close_previous_session(self) -> None:
        with self.connect() as db:
            db.execute("""
                UPDATE incidents SET closed_at = last_event_at
                WHERE closed_at IS NULL AND last_event_id <= ?
            """, (self.previous_session_end,))

    @staticmethod
    def event_dict(row: sqlite3.Row) -> dict:
        event = dict(row)
        event["canary"] = json.loads(row["canary"]) if row["canary"] is not None else None
        return event

    def recent_events(self, limit: int = 30) -> list[dict]:
        with self.connect() as db:
            return [self.event_dict(row) for row in db.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))]

    def recent_alerts(self, limit: int = 10) -> list[dict]:
        with self.connect() as db:
            alerts = [dict(row) for row in db.execute("""
                SELECT alerts.*, events.timestamp FROM alerts
                JOIN events ON events.id = alerts.event_id
                ORDER BY alerts.event_id DESC LIMIT ?
            """, (limit,))]
        for alert in alerts:
            alert["signals"] = json.loads(alert["signals"])
        return alerts

    def recent_activity(self, timestamp: float) -> list[dict]:
        last_bucket = int(timestamp) // 2 * 2
        buckets = {start: dict(timestamp=start, writes=0, renames=0, deletes=0)
                   for start in range(last_bucket - 58, last_bucket + 1, 2)}
        series = {"created": "writes", "modified": "writes", "renamed": "renames", "deleted": "deletes"}
        with self.connect() as db:
            for row in db.execute("""
                SELECT CAST(timestamp / 2 AS INTEGER) * 2 AS bucket, kind, COUNT(*) AS count
                FROM events WHERE timestamp >= ? AND timestamp <= ? GROUP BY bucket, kind
            """, (last_bucket - 58, timestamp)):
                buckets[row["bucket"]][series[row["kind"]]] += row["count"]
        return list(buckets.values())

    @staticmethod
    def incident_dict(row: sqlite3.Row) -> dict:
        return {key: row[key] for key in ("id", "started_at", "closed_at", "peak_level", "peak_score",
                                          "last_event_id")}

    def recent_incidents(self, limit: int = 10) -> list[dict]:
        with self.connect() as db:
            return [self.incident_dict(row) for row in db.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,))]

    def incident(self, incident_id: int, event_limit: int = 200) -> dict | None:
        with self.connect() as db:
            db.execute("BEGIN")
            row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                return None
            events = list(db.execute("SELECT * FROM events WHERE id BETWEEN ? AND ? ORDER BY id DESC LIMIT ?",
                                     (row["first_event_id"], row["last_event_id"], event_limit + 1)))
        files = {}
        for event in reversed(events[:event_limit]):
            key = ("id", event["file_id"]) if event["file_id"] else ("path", event["path"])
            group = files.setdefault(key, dict(file_id=event["file_id"], events=[]))
            group["events"].append(self.event_dict(event))
        return dict(self.incident_dict(row), signals=json.loads(row["signals"]),
                    files=list(files.values()), truncated=len(events) > event_limit)
