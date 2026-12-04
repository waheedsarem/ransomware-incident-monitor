"""Observe files inside one selected directory."""

import logging
import os
import stat
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from threading import Lock
from uuid import uuid4

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .scoring import Assessment, CanaryEvidence, Event, Rules, Scorer, shannon_entropy

RecordHandler = Callable[[Event, Assessment], None]
CanaryChecker = Callable[[Event], CanaryEvidence | None]
SAMPLE_BYTES = 4096


class Monitor(FileSystemEventHandler):
    def __init__(self, root: Path, *, rules: Rules | None = None, on_record: RecordHandler | None = None,
                 canary_check: CanaryChecker | None = None):
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("The watched path must be a directory.")
        self.on_record = on_record
        self.canary_check = canary_check
        self.scorer = Scorer(rules if rules is not None else Rules())
        self.samples: dict[str, float] = {}
        self.identities: dict[str, str] = {}
        self.observer = Observer()
        self.lock = Lock()
        self.error: str | None = None

    def __enter__(self):
        for folder, _, filenames in os.walk(self.root):
            for filename in filenames:
                path = self.relative_path(str(Path(folder, filename)))
                if path is not None and (entropy := self.sample(path)) is not None:
                    self.samples[os.path.normcase(path)] = entropy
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
        key = os.path.normcase(path)
        before = self.samples.get(key)
        after = None
        identity = self.identities.get(key) or uuid4().hex
        if kind in ("created", "modified"):
            self.identities[key] = identity
            after = self.sample(path)
            if after is not None:
                self.samples[key] = after
        elif kind == "deleted":
            self.samples.pop(key, None)
            self.identities.pop(key, None)
        elif destination is not None:
            target = os.path.normcase(destination)
            self.identities.pop(key, None)
            self.identities[target] = identity
            self.samples.pop(key, None)
            self.samples.pop(target, None)
            if before is not None:
                self.samples[target] = before
        return Event(time.time(), kind, path, destination, file_id=identity,
                     entropy_before=before, entropy_after=after)

    def sample(self, relative_path: str) -> float | None:
        path = self.root / relative_path
        try:
            if not path.resolve(strict=True).is_relative_to(self.root):
                return None
            if not stat.S_ISREG(path.lstat().st_mode):
                return None
            with path.open("rb") as stream:
                return shannon_entropy(stream.read(SAMPLE_BYTES))
        except (OSError, RuntimeError):
            return None

    def assess_event(self, event: Event) -> Assessment:
        self.scorer.add(event)
        return self.scorer.assess(event.timestamp)
