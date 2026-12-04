"""Event and assessment models shared by the detector and its consumers."""

from dataclasses import dataclass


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
