import json
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import urlopen


class StartupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.watched = self.root / "watched"
        self.watched.mkdir()
        self.rules = self.root / "rules.json"
        self.rules.write_text(json.dumps(dict(window_seconds=3, write_files=1, rename_files=1,
                                              rewrite_rename_files=1)), encoding="utf-8")

    def command(self, port):
        return [sys.executable, "-m", "detector", "--watch", str(self.watched),
                "--database", str(self.root / "history.sqlite"), "--rules", str(self.rules),
                "--port", str(port)]

    @contextmanager
    def server(self, port):
        with (self.root / "server.log").open("wb") as log:
            with subprocess.Popen(self.command(port), stdout=log, stderr=subprocess.STDOUT) as process:
                try:
                    status = self.await_json(port, "/api/status", lambda result: result["healthy"], process)
                    self.assertEqual(Path(status["watched"]), self.watched)
                    yield process
                finally:
                    process.terminate()
                    process.wait(timeout=5)

    def await_json(self, port, path, predicate, process):
        deadline = monotonic() + 10
        while monotonic() < deadline:
            if process.poll() is not None:
                log = (self.root / "server.log").read_text(encoding="utf-8", errors="replace")
                self.fail(f"Dashboard exited with code {process.returncode}: {log[-2500:]}")
            try:
                with urlopen(f"http://127.0.0.1:{port}{path}", timeout=0.5) as response:
                    data = json.load(response)
                if predicate(data):
                    return data
            except (URLError, TimeoutError):
                pass
            sleep(0.05)
        self.fail(f"Timed out waiting for {path} on port {port}")

    def test_real_http_distinguishes_backup_and_rewrite_then_retains_incidents(self):
        report = self.watched / "report.txt"
        report.write_text("original report", encoding="utf-8")
        with socket.socket() as available:
            available.bind(("127.0.0.1", 0))
            port = available.getsockname()[1]

        with self.server(port) as process:
            with urlopen(f"http://127.0.0.1:{port}/", timeout=3) as response:
                self.assertIn(b"Ransomware Incident Monitor", response.read())
            draft = self.watched / "backup.tmp"
            draft.write_text("plain-text backup", encoding="utf-8")
            self.await_json(port, "/api/status", lambda data: data["assessment"]["writes"] == 1, process)
            draft.rename(self.watched / "backup.txt")
            backup = self.await_json(port, "/api/incidents/1", lambda data: data["peak_score"] == 3, process)
            self.assertEqual(backup["peak_level"], "suspicious")
            self.assertEqual({rule["label"] for rule in backup["signals"]}, {"Rapid file writes", "File rename burst"})
            self.await_json(port, "/api/incidents/1", lambda data: data["closed_at"] is not None, process)

            report.write_text("revised report", encoding="utf-8")
            self.await_json(port, "/api/status", lambda data: data["assessment"]["level"] == "suspicious", process)
            report.rename(self.watched / "report.reviewed.txt")
            rewrite = self.await_json(port, "/api/incidents/2", lambda data: data["peak_level"] == "high", process)
            self.assertEqual(rewrite["peak_score"], 5)
            self.assertIn("Existing files rewritten then renamed", {rule["label"] for rule in rewrite["signals"]})
            file, = rewrite["files"]
            self.assertEqual((file["events"][0]["kind"], file["events"][0]["path"]), ("modified", "report.txt"))
            moved, = (event for event in file["events"] if event["kind"] == "renamed")
            self.assertEqual(moved["destination"], "report.reviewed.txt")
            rewrite = self.await_json(port, "/api/incidents/2", lambda data: data["closed_at"] is not None, process)

        with self.server(port) as process:
            status = self.await_json(port, "/api/status", lambda data: len(data["incidents"]) == 2, process)
            self.assertEqual(status["assessment"]["level"], "normal")
            self.assertEqual([incident["peak_score"] for incident in status["incidents"]], [5, 3])
            self.assertEqual(self.await_json(port, "/api/incidents/2", bool, process)["files"], rewrite["files"])

    def test_port_conflict_reports_an_alternative(self):
        with socket.socket() as occupied:
            if sys.platform == "win32":
                occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            port = occupied.getsockname()[1]
            result = subprocess.run(self.command(port), capture_output=True, text=True, timeout=8)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"Could not listen on 127.0.0.1:{port}", result.stderr)
        self.assertIn("use --port 5051", result.stderr)
