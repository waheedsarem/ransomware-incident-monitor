"""Start the local dashboard and file observer together."""

import argparse
import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread
from time import time

from werkzeug.serving import make_server

from .monitor import Monitor
from .scoring import Rules
from .storage import History
from .web import create_app

HOST = "127.0.0.1"


@contextmanager
def track_quiet_periods(monitor: Monitor, history: History, window_seconds: float):
    stop = Event()

    def check():
        while not stop.wait(min(0.25, window_seconds)):
            observed_at = time()
            if monitor.status().level == "normal":
                try:
                    history.close_idle_incident(observed_at)
                except sqlite3.Error:
                    logging.exception("Could not close the idle incident")

    worker = Thread(target=check, name="incident-closure", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join()


def main() -> None:
    parser = argparse.ArgumentParser(description="Monitor a directory and serve its local dashboard.")
    parser.add_argument("--watch", type=Path, required=True, help="Directory to watch recursively")
    parser.add_argument("--database", type=Path, default=Path("events.sqlite"),
                        help="SQLite history outside the watched directory (default: events.sqlite)")
    parser.add_argument("--rules", type=Path, help="Optional JSON rules configuration")
    parser.add_argument("--port", type=int, default=5050, help="Loopback HTTP port (default: 5050)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535.")
    if not args.watch.is_dir():
        parser.error(f"--watch must name an existing directory: {args.watch}")
    try:
        rules = Rules.load(args.rules)
    except (OSError, TypeError, ValueError) as error:
        parser.error(f"Could not load --rules {args.rules}: {error}")
    try:
        history = History(args.database, args.watch, window_seconds=rules.window_seconds)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(f"Could not open --database {args.database}: {error}")
    try:
        monitor = Monitor(args.watch, rules=rules, on_record=history.record)
        app = create_app(monitor, history)
        try:
            server = make_server(HOST, args.port, app, threaded=True)
        except (OSError, SystemExit):
            alternative = 5050 if args.port == 5051 else 5051
            parser.error(f"Could not listen on {HOST}:{args.port}. If the port is busy, use --port {alternative}.")
        with server:
            history.close_previous_session()
            with monitor, track_quiet_periods(monitor, history, rules.window_seconds):
                print(f"Monitoring {monitor.root} at http://{HOST}:{args.port}/", flush=True)
                server.serve_forever()
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
        parser.error(f"Could not monitor {args.watch}: {error}")


if __name__ == "__main__":
    main()
