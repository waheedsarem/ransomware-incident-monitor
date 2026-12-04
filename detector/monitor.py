"""Observe files inside one selected directory."""

import logging
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from threading import Lock

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .scoring import Assessment, CanaryEvidence, Event, Rules, Scorer

RecordHandler = Callable[[Event, Assessment], None]
CanaryChecker = Callable[[Event], CanaryEvidence | None]


class Monitor(FileSystemEventHandler):
    def __init__(self, root: Path, *, rules: Rules | None = None, on_record: RecordHandler | None = None,
                 canary_check: CanaryChecker | None = None):
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("The watched path must be a directory.")
        self.on_record = on_record
        self.canary_check = canary_check
        self.scorer = Scorer(rules if rules is not None else Rules())
        self.observer = Observer()
        self.lock = Lock()
        self.error: str | None = None

    def __enter__(self):
        self.observer.schedule(self, str(self.root), recursive=True)
        self.observer.start()
        return self

    def __exit__(self, *_exc):
        self.observer.stop()
        self.observer.join()

    @property
    def healthy(self):
        return self.observer.is_alive() and self.error is None

    def status(self) -> Assessment:
        with self.lock:
            return self.scorer.assess(time.time())

    def relative_path(self, raw: str) -> str | None:
        if not raw:
            return None
        path = Path(raw)
        try:
            if path.resolve().is_relative_to(self.root):
                return path.relative_to(self.root).as_posix()
        except (OSError, RuntimeError, ValueError):
            pass
        return None

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in ("created", "modified", "deleted", "moved"):
            return
        source = self.relative_path(event.src_path)
        destination = self.relative_path(event.dest_path) if event.event_type == "moved" else None
        if source is None and destination is None:
            return
        kind = event.event_type
        if kind == "moved":
            kind = "renamed"
            if source is None:
                kind = "created"
            elif destination is None:
                kind = "deleted"
        with self.lock:
            try:
                record = self.make_event(kind, source or destination, destination if kind == "renamed" else None)
                if self.canary_check is not None:
                    record = replace(record, canary=self.canary_check(record))
                assessment = self.assess_event(record)
                if self.on_record is not None:
                    self.on_record(record, assessment)
            except Exception as error:
                self.error = f"{type(error).__name__}: {error}"
                logging.exception("Could not handle file event")

    def make_event(self, kind: str, path: str, destination: str | None) -> Event:
        return Event(time.time(), kind, path, destination)

    def assess_event(self, event: Event) -> Assessment:
        self.scorer.add(event)
        return self.scorer.assess(event.timestamp)
