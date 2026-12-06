"""Measure ordinary folder activity and export detector rules."""

import argparse
import json
import math
import time
from dataclasses import asdict, replace
from pathlib import Path

from .monitor import Monitor
from .scoring import Assessment, Event, Rules

MIN_ACTIVE_WINDOWS = 5


class ActivityWindows:
    def __init__(self, width: float, count: int):
        self.width = width
        self.start: float | None = None
        self.writes = [set() for _ in range(count)]
        self.renames = [set() for _ in range(count)]

    def record(self, event: Event, _assessment: Assessment) -> None:
        if self.start is None:
            return
        index = math.floor((event.timestamp - self.start) / self.width)
        if not 0 <= index < len(self.writes):
            return
        identity = event.file_id or event.path
        if event.kind in ("created", "modified"):
            self.writes[index].add(identity)
        elif event.kind == "renamed":
            self.renames[index].add(identity)


def recommend_threshold(counts: list[int], floor: int) -> tuple[int, int]:
    active = sorted(count for count in counts if count > 0)
    if len(active) < MIN_ACTIVE_WINDOWS:
        return floor, len(active)
    percentile = active[math.ceil(.95 * len(active)) - 1]
    return max(floor, percentile + max(2, math.ceil(.2 * percentile))), len(active)


def capture(root: Path, rules: Rules, duration: float) -> ActivityWindows:
    windows = math.floor(duration / rules.window_seconds)
    if windows < MIN_ACTIVE_WINDOWS:
        minimum = MIN_ACTIVE_WINDOWS * rules.window_seconds
        raise ValueError(f"Capture at least {minimum:g} seconds with the selected window width.")
    activity = ActivityWindows(rules.window_seconds, windows)
    with Monitor(root, rules=rules, on_record=activity.record) as monitor:
        activity.start = time.time()
        print(f"Watching {monitor.root} for {duration:g} seconds. Use the folder normally.", flush=True)
        time.sleep(duration)
        if not monitor.healthy:
            raise RuntimeError(monitor.error or "The file observer stopped during calibration.")
    return activity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", required=True, type=Path, help="directory to observe")
    parser.add_argument("--duration", type=float, default=60, help="capture length in seconds")
    parser.add_argument("--rules", type=Path, help="starting rules JSON")
    parser.add_argument("--output", required=True, type=Path, help="new output rules JSON")
    args = parser.parse_args()
    try:
        if not math.isfinite(args.duration) or args.duration <= 0:
            raise ValueError("Duration must be positive and finite.")
        if args.output.exists():
            raise ValueError(f"{args.output} already exists. Choose a new output path.")
        if args.output.resolve().is_relative_to(args.watch.resolve()):
            raise ValueError("Save the rules file outside the watched folder.")
        rules = Rules.load(args.rules)
        activity = capture(args.watch, rules, args.duration)
        recommended = {}
        for name, buckets in (("write_files", activity.writes), ("rename_files", activity.renames)):
            original = getattr(rules, name)
            threshold, active = recommend_threshold([len(bucket) for bucket in buckets], original)
            recommended[name] = threshold
            note = ", threshold retained due to sparse activity" if active < MIN_ACTIVE_WINDOWS else ""
            print(f"{name}: {original} to {threshold} ({active} active windows{note})")
        with args.output.open("x", encoding="utf-8") as output:
            output.write(json.dumps(asdict(replace(rules, **recommended)), indent=2) + "\n")
        print(f"Saved {args.output}")
    except KeyboardInterrupt:
        parser.exit(130, "Calibration canceled.\n")
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        parser.exit(2, f"Calibration failed. {error}\n")


if __name__ == "__main__":
    main()
