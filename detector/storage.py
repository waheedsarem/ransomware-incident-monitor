"""SQLite history for the monitor's event and assessment callback."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from .scoring import Assessment, Event


class History:
    def __init__(self, database: Path, watched: Path):
        self.path = database.resolve()
        if self.path.is_relative_to(watched.resolve()):
            raise ValueError("The history database must be outside the watched directory.")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 2:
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
                db.execute("PRAGMA user_version = 2")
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
        signals = [asdict(signal) for signal in assessment.signals]
        signature = (assessment.level, tuple(signal.label for signal in assessment.signals))
        with self.connect() as db:
            event_id = db.execute("""
                INSERT INTO events (timestamp, kind, path, destination, file_id,
                                    entropy_before, entropy_after, canary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (event.timestamp, event.kind, event.path, event.destination, event.file_id,
                  event.entropy_before, event.entropy_after,
                  json.dumps(asdict(event.canary)) if event.canary else None)).lastrowid
            if assessment.level != "normal" and signature != self.last_alert:
                db.execute("INSERT INTO alerts VALUES (?, ?, ?, ?)",
                           (event_id, assessment.level, assessment.score, json.dumps(signals)))
        self.last_alert = signature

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
