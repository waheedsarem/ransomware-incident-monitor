"""Evaluate the live detector with labeled, disposable file workloads."""

import argparse
import json
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from statistics import median
from time import monotonic, sleep

from .benign_workloads import ADDITIONAL_BENIGN, prepared_benign_workload
from .canary import CanaryChecker
from .demo import prepared_workload
from .monitor import Monitor
from .scoring import Assessment, Event, Rules

CLASSROOM = ("normal", "backup", "rename-burst", "entropy-burst")
COMPARISON = ("backup", "decoy-edit", "entropy-burst")
BENIGN = ("backup", *ADDITIONAL_BENIGN)
POSITIVE_WORKLOADS = {"rename-burst", "entropy-burst", "decoy-edit"}
CALLBACK_GRACE_SECONDS = 1.0


@dataclass(frozen=True)
class Result:
    scenario: str
    repeat: int
    canary_enabled: bool
    expected_high: bool
    peak: Assessment
    observed_events: int
    first_high_ms: float | None

    @property
    def outcome(self) -> str:
        if self.expected_high:
            return "detected" if self.first_high_ms is not None else "missed_detection"
        return "false_alarm" if self.first_high_ms is not None else "correct_benign"


@contextmanager
def _fixtures(scenario: str):
    demo = "normal" if scenario == "decoy-edit" else scenario
    fixtures = prepared_benign_workload(scenario) if scenario in ADDITIONAL_BENIGN else prepared_workload(demo)
    with fixtures as (directory, workload):
        if scenario == "decoy-edit":
            decoy = "note.txt"
        else:
            decoy = "decoy.txt"
            (directory / decoy).write_bytes(b"Disposable evaluation decoy\n")
        yield directory, workload, decoy


def run(scenario: str, repeat: int, canary_enabled: bool, rules: Rules) -> Result:
    observations = []

    def record(_event: Event, assessment: Assessment) -> None:
        observations.append((monotonic(), assessment))

    with _fixtures(scenario) as (directory, workload, decoy):
        checker = CanaryChecker(directory, [decoy]) if canary_enabled else None
        with Monitor(directory, rules=rules, on_record=record, canary_check=checker) as monitor:
            started = monotonic()
            workload()
            sleep(CALLBACK_GRACE_SECONDS)
            if not monitor.healthy:
                raise RuntimeError(monitor.error or f"Watchdog stopped during {scenario}.")

    if not observations:
        raise RuntimeError(f"Watchdog reported no events for {scenario}.")
    first_high = next((at for at, assessment in observations if assessment.level == "high"), None)
    peak = max((assessment for _, assessment in observations), key=lambda assessment: assessment.score)
    return Result(scenario, repeat, canary_enabled, scenario in POSITIVE_WORKLOADS,
                  peak, len(observations), round((first_high - started) * 1000, 3) if first_high is not None else None)


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def summarize(results: list[Result]) -> dict:
    outcomes = Counter(result.outcome for result in results)
    latencies = [result.first_high_ms for result in results if result.expected_high and result.first_high_ms is not None]
    positive = outcomes["detected"] + outcomes["missed_detection"]
    benign = outcomes["correct_benign"] + outcomes["false_alarm"]
    return {
        "runs": len(results),
        "detected": outcomes["detected"],
        "missed_detections": outcomes["missed_detection"],
        "false_alarms": outcomes["false_alarm"],
        "correct_benign": outcomes["correct_benign"],
        "accuracy": _rate(outcomes["detected"] + outcomes["correct_benign"], len(results)),
        "detection_rate": _rate(outcomes["detected"], positive),
        "false_alarm_rate": _rate(outcomes["false_alarm"], benign),
        "median_detection_ms": round(median(latencies), 3) if latencies else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    suite = parser.add_mutually_exclusive_group()
    suite.add_argument("--compare-canary", action="store_true", help="Run a matched comparison with the canary off and on")
    suite.add_argument("--benign", action="store_true", help="Run backup, archive extraction, and repeated build output")
    parser.add_argument("--repeats", type=int, default=3, help="Runs per workload and mode (default: 3)")
    parser.add_argument("--rules", type=Path, help="Optional JSON rules used for every run")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be at least 1.")
    scenarios = COMPARISON if args.compare_canary else CLASSROOM
    if args.benign:
        scenarios = BENIGN
    results = {mode: [] for mode in ((False, True) if args.compare_canary else (False,))}
    try:
        rules = Rules.load(args.rules)
        for repeat in range(1, args.repeats + 1):
            modes = list(results) if repeat % 2 else list(reversed(results))
            for scenario in scenarios:
                for mode in modes:
                    result = run(scenario, repeat, mode, rules)
                    results[mode].append(result)
                    print(json.dumps(dict(type="run", **asdict(result), outcome=result.outcome)), flush=True)
        for mode, runs in results.items():
            print(json.dumps(dict(type="summary", canary_enabled=mode, **summarize(runs))), flush=True)
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
