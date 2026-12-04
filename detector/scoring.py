"""Event and assessment models shared by the detector and its consumers."""

import json
import math
from collections import Counter, deque
from dataclasses import dataclass, fields
from pathlib import Path


@dataclass(frozen=True)
class Rules:
    window_seconds: float = 5.0
    write_files: int = 12
    rename_files: int = 8
    entropy_files: int = 5
    entropy_increase: float = 1.5
    write_weight: int = 2
    rename_weight: int = 1
    entropy_weight: int = 2
    suspicious_score: int = 2
    high_score: int = 4

    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            valid_type = type(value) is int if type(field.default) is int else type(value) in (int, float)
            if not valid_type or value <= 0 or (type(value) is float and not math.isfinite(value)):
                raise ValueError(f"{field.name} must be positive and finite with the correct numeric type.")
        if self.high_score <= self.suspicious_score:
            raise ValueError("high_score must exceed suspicious_score.")
        if self.entropy_increase > 8:
            raise ValueError("entropy_increase must be at most 8 bits per byte.")

    @classmethod
    def load(cls, path: Path | None = None):
        if path is None:
            return cls()
        settings = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(settings, dict):
            raise ValueError("Rules must be a JSON object.")
        return cls(**settings)


@dataclass(frozen=True)
class CanaryEvidence:
    path: str
    reason: str


@dataclass(frozen=True)
class Event:
    timestamp: float
    kind: str
    path: str
    destination: str | None = None
    file_id: str | None = None
    entropy_before: float | None = None
    entropy_after: float | None = None
    canary: CanaryEvidence | None = None

    @property
    def entropy_delta(self) -> float | None:
        if self.entropy_before is None or self.entropy_after is None:
            return None
        return self.entropy_after - self.entropy_before


def shannon_entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    probabilities = (count / len(sample) for count in Counter(sample).values())
    return -sum(probability * math.log2(probability) for probability in probabilities)


@dataclass(frozen=True)
class Signal:
    label: str
    count: int
    threshold: int
    weight: int
    files: tuple[str, ...]


@dataclass(frozen=True)
class Assessment:
    level: str = "normal"
    score: int = 0
    writes: int = 0
    renames: int = 0
    entropy_changes: int = 0
    rewrite_renames: int = 0
    signals: tuple[Signal, ...] = ()


class Scorer:
    def __init__(self, rules: Rules):
        self.rules = rules
        self.events: deque[Event] = deque()

    def add(self, event: Event):
        self.events.append(event)

    def assess(self, now: float) -> Assessment:
        rules = self.rules
        while self.events and self.events[0].timestamp <= now - rules.window_seconds:
            self.events.popleft()
        writes = {}
        renames = {}
        entropy_changes = {}
        canaries = {}
        for event in self.events:
            identity = event.file_id or event.path
            if event.kind in ("created", "modified"):
                writes[identity] = event.path
            if event.kind == "renamed":
                renames[identity] = event.destination or event.path
            delta = event.entropy_delta
            if delta is not None and delta >= rules.entropy_increase:
                entropy_changes[identity] = event.path
            if event.canary is not None:
                canaries[event.canary.path] = event.canary.path

        signals = tuple(
            Signal(label, len(paths), threshold, weight, tuple(sorted(set(paths.values()))))
            for label, paths, threshold, weight in (
                ("Rapid file writes", writes, rules.write_files, rules.write_weight),
                ("File rename burst", renames, rules.rename_files, rules.rename_weight),
                ("Sample entropy increased", entropy_changes, rules.entropy_files, rules.entropy_weight),
                ("Canary file changed", canaries, 1, rules.high_score),
            )
            if len(paths) >= threshold
        )
        score = sum(signal.weight for signal in signals)
        level = "normal"
        if score >= rules.high_score:
            level = "high"
        elif score >= rules.suspicious_score:
            level = "suspicious"
        return Assessment(level, score, len(writes), len(renames), len(entropy_changes), signals=signals)
