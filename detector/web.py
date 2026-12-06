"""Read-only dashboard for a running monitor and its SQLite history."""

from dataclasses import asdict
from time import time

from flask import Flask, jsonify, render_template

from .monitor import Monitor
from .storage import History


def create_app(monitor: Monitor, history: History) -> Flask:
    app = Flask(__name__)
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]

    @app.after_request
    def prevent_history_cache(response):
        if response.is_json:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", watched=monitor.root)

    @app.get("/api/status")
    def status():
        return jsonify(
            watched=str(monitor.root), healthy=monitor.healthy, error=monitor.error,
            assessment=asdict(monitor.status()), events=history.recent_events(),
            alerts=history.recent_alerts(), activity=history.recent_activity(time()),
            incidents=history.recent_incidents(),
        )

    @app.get("/api/incidents/<int:incident_id>")
    def incident(incident_id):
        if incident_id > 2**63 - 1:
            return jsonify(error="Incident not found."), 404
        details = history.incident(incident_id)
        if details is None:
            return jsonify(error="Incident not found."), 404
        return jsonify(details)

    return app
