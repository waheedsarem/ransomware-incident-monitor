"""Check registered decoy files and launch the canary-enabled dashboard."""

import argparse
import sqlite3
import stat
from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path

from werkzeug.serving import make_server

from .__main__ import HOST, track_quiet_periods
from .monitor import Monitor
from .scoring import CanaryEvidence, Event, Rules
from .storage import History
from .web import create_app

MAX_CANARY_BYTES = 64 * 1024


class CanaryChecker:
    """Compare registered paths against SHA-256 fingerprints taken at startup."""

    def __init__(self, root: Path, paths: Iterable[Path | str]):
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("The watched path must be a directory.")
        self._fingerprints: dict[Path, tuple[str, bytes]] = {}
        for supplied in paths:
            path = self.root / supplied
            if not path.is_relative_to(self.root) or ".." in path.parts:
                raise ValueError(f"Canary must be inside the watched directory: {supplied}")
            fingerprint = self._fingerprint(path)
            if fingerprint is None:
                raise ValueError(f"Canary exceeds the 64 KiB limit: {supplied}")
            relative = path.relative_to(self.root)
            self._fingerprints[relative] = (relative.as_posix(), fingerprint)

    def __len__(self) -> int:
        return len(self._fingerprints)

    @staticmethod
    def _fingerprint(path: Path) -> bytes | None:
        if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f"Canary must be a regular file with a direct path: {path}")
        with path.open("rb") as contents:
            sample = contents.read(MAX_CANARY_BYTES + 1)
        if len(sample) > MAX_CANARY_BYTES:
            return None
        return sha256(sample).digest()

    def __call__(self, event: Event) -> CanaryEvidence | None:
        path = Path(event.path)
        source = self._fingerprints.get(path)
        if source is not None and event.kind in {"deleted", "renamed"}:
            return CanaryEvidence(source[0], event.kind)

        if event.kind == "renamed" and event.destination is not None:
            path = Path(event.destination)
        elif event.kind not in {"created", "modified"}:
            return None

        registered = self._fingerprints.get(path)
        if registered is None:
            return None
        registered_path, baseline = registered
        try:
            current = self._fingerprint(self.root / path)
        except (OSError, RuntimeError, ValueError):
            # A queued write can arrive after a rename or deletion. Those events
            # have their own evidence, so wait for them if the old path is gone.
            return None
        if current != baseline:
            return CanaryEvidence(registered_path, "content changed")
        return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", type=Path, required=True, help="Existing directory to watch recursively")
    parser.add_argument("--canary", type=Path, action="append", required=True,
                        help="Registered file under --watch, at most 64 KiB. Repeat for each decoy.")
    parser.add_argument("--database", type=Path, default=Path("events.sqlite"),
                        help="SQLite history outside the watched directory (default: events.sqlite)")
    parser.add_argument("--rules", type=Path, help="Optional JSON rules configuration")
    parser.add_argument("--port", type=int, default=5050, help="Loopback HTTP port (default: 5050)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535.")
    try:
        checker = CanaryChecker(args.watch, args.canary)
        rules = Rules.load(args.rules)
        history = History(args.database, args.watch, window_seconds=rules.window_seconds)
        monitor = Monitor(args.watch, rules=rules, on_record=history.record, canary_check=checker)
        app = create_app(monitor, history)
        try:
            server = make_server(HOST, args.port, app, threaded=True)
        except (OSError, SystemExit):
            alternative = 5050 if args.port == 5051 else 5051
            parser.error(f"Could not listen on {HOST}:{args.port}. If the port is busy, use --port {alternative}.")
        with server:
            history.close_previous_session()
            with monitor, track_quiet_periods(monitor, history, rules.window_seconds):
                print(f"Monitoring {monitor.root} at http://{HOST}:{args.port}/ with {len(checker)} canary file(s).",
                      flush=True)
                server.serve_forever()
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
