"""The container entry point: gunicorn calls ``create()`` and serves what it returns."""

import ui.app as dashboard
from ui.wsgi import create


def test_create_returns_the_dashboard_with_its_emitter_running():
    app = create()
    assert app is dashboard.app
    assert dashboard._emitter_started
    assert app.test_client().get("/").status_code == 200
