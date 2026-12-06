"""Start the local dashboard and file observer together."""

import argparse
import sqlite3
from pathlib import Path

from werkzeug.serving import make_server

from .monitor import Monitor
from .scoring import Rules
from .storage import History
from .web import create_app

HOST = "127.0.0.1"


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
        history = History(args.database, args.watch)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(f"Could not open --database {args.database}: {error}")
    try:
        monitor = Monitor(args.watch, rules=rules, on_record=history.record)
        app = create_app(monitor, history)
        try:
            server = make_server(HOST, args.port, app, threaded=True)
        except (OSError, SystemExit):
            parser.error(f"Could not listen on {HOST}:{args.port}. If the port is busy, use --port 5051.")
        with server, monitor:
            print(f"Monitoring {monitor.root} at http://{HOST}:{args.port}/", flush=True)
            server.serve_forever()
    except (OSError, ValueError, RuntimeError) as error:
        parser.error(f"Could not monitor {args.watch}: {error}")


if __name__ == "__main__":
    main()
