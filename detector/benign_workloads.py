"""Prepare generated archive and build-output fixtures for evaluation."""

import marshal
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from zipfile import ZIP_DEFLATED, ZipFile

from .demo import BATCH_SIZE, PHASE_PAUSE_SECONDS

ADDITIONAL_BENIGN = ("archive-extraction", "build-output")


def _make_archive(path: Path) -> None:
    with ZipFile(path, "x", compression=ZIP_DEFLATED) as archive:
        for index in range(BATCH_SIZE):
            archive.writestr(f"lesson-{index:02d}.txt", f"Lesson {index} classroom handout\n" * 64)


def _extract_archive(path: Path, target: Path) -> None:
    with ZipFile(path) as archive:
        archive.extractall(target)


def _generate_outputs(paths: list[Path], generation: int) -> None:
    for index, path in enumerate(paths):
        source = "\n".join(f"value_{entry} = {(entry + index) * generation}" for entry in range(120))
        bytecode = compile(source, "<classroom-build>", "exec")
        path.write_bytes(marshal.dumps(bytecode))


def _build_twice(paths: list[Path]) -> None:
    _generate_outputs(paths, 1)
    sleep(PHASE_PAUSE_SECONDS)
    _generate_outputs(paths, 2)


@contextmanager
def prepared_benign_workload(scenario: str):
    if scenario not in ADDITIONAL_BENIGN:
        raise ValueError(f"Unknown benign scenario: {scenario}")
    with TemporaryDirectory(prefix=f"classroom-{scenario}-") as temporary:
        directory = Path(temporary) / "watched"
        directory.mkdir()
        if scenario == "archive-extraction":
            archive = directory.parent / "handouts.zip"
            _make_archive(archive)
            yield directory, partial(_extract_archive, archive, directory)
        else:
            artifacts = [directory / f"module-{index:02d}.build" for index in range(BATCH_SIZE)]
            for artifact in artifacts:
                artifact.write_bytes(bytes(4096))
            yield directory, partial(_build_twice, artifacts)
