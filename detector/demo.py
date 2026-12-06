"""Generate small classroom workloads in private temporary directories."""

import argparse
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep

from .scoring import Rules

BATCH_SIZE = 12
SAMPLE = b"A" * 4096
PHASE_PAUSE_SECONDS = 0.25
SCENARIOS = {
    "normal": "Edit one classroom note.",
    "backup": "Write new staged copies and rename them into place.",
    "rename-burst": "Rewrite the existing fixtures and then rename them.",
    "entropy-burst": "Replace low-entropy fixtures with evenly distributed bytes.",
}


def _batch(directory: Path, prefix: str, suffix: str) -> list[Path]:
    return [directory / f"{prefix}-{index:02d}{suffix}" for index in range(BATCH_SIZE)]


def _prepare(directory: Path, scenario: str) -> None:
    if scenario == "normal":
        (directory / "note.txt").write_bytes(b"Notes for the classroom\n")
    elif scenario in {"rename-burst", "entropy-burst"}:
        for path in _batch(directory, "sample", ".bin"):
            path.write_bytes(SAMPLE)


def _apply(directory: Path, scenario: str) -> None:
    if scenario == "normal":
        with (directory / "note.txt").open("ab") as note:
            note.write(b"Add the review date.\n")
    elif scenario == "backup":
        staged = _batch(directory, "copy", ".tmp")
        for path in staged:
            path.write_bytes(b"Disposable staged copy\n")
        sleep(PHASE_PAUSE_SECONDS)
        for path in staged:
            path.rename(path.with_suffix(".txt"))
    elif scenario == "rename-burst":
        fixtures = _batch(directory, "sample", ".bin")
        for path in fixtures:
            path.write_bytes(b"B" * len(SAMPLE))
        sleep(PHASE_PAUSE_SECONDS)
        for path in fixtures:
            path.rename(path.with_suffix(".revised"))
    elif scenario == "entropy-burst":
        payload = bytes(range(256)) * (len(SAMPLE) // 256)
        for path in _batch(directory, "sample", ".bin"):
            path.write_bytes(payload)


@contextmanager
def prepared_workload(scenario: str, parent: Path | None = None):
    """Yield the isolated fixture directory and a callable for its workload."""
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown classroom scenario: {scenario}")
    with TemporaryDirectory(prefix=f"classroom-{scenario}-", dir=parent) as temporary:
        directory = Path(temporary)
        _prepare(directory, scenario)
        yield directory, partial(_apply, directory, scenario)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("--watch", type=Path, required=True, help="Existing parent of the temporary demo directory")
    parser.add_argument("--rules", type=Path, help="The monitor's JSON rules, when using custom thresholds")
    args = parser.parse_args()
    try:
        rules = Rules.load(args.rules)
        with prepared_workload(args.scenario, args.watch) as (directory, workload):
            print(f"{SCENARIOS[args.scenario]} Working directory is {directory}.", flush=True)
            sleep((rules.window_seconds if args.scenario != "backup" else 0) + PHASE_PAUSE_SECONDS)
            workload()
            sleep(1.25)
    except (OSError, TypeError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
