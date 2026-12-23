"""Exercise synchronization without sending test data to Google."""
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

from flask import Flask
import pytest
from sqlalchemy import func, select

import production_sheet_sync as sync
from models import db
from production_models import ProductionJob, ProductionRun
from test_app import actors_only, application, login
from test_postgres_features import postgres_app
from test_production_flow import finish_form, start_form
from test_production_maintenance import edit_fields, path, revision


def test_admin_can_open_the_configured_sheet_beside_excel_export(application, actors_only, monkeypatch):
    monkeypatch.setenv("PRODUCTION_SHEET_ID", "configured-report_42")
    sync.configure_sheet_sync(application)
    client = application.test_client()
    login(client, "manager")
    html = client.get("/production/analytics").text
    assert html.index("匯出 Excel</a>") < html.index("雲端資料</a>")
    assert ('href="https://docs.google.com/spreadsheets/d/configured-report_42/edit?gid=0#gid=0" '
            'target="_blank" rel="noopener noreferrer">雲端資料</a>') in html
    login(client, "inspector")
    assert "configured-report_42" not in client.get("/production/history").text
    assert client.get("/production/analytics").status_code == 403


def test_only_successful_commits_wake_the_publisher(application, actors_only):
    changed = application.extensions["production_sheet_changed"] = Event()
    job = ProductionJob(name="蘋果", created_by_id=actors_only["inspector"].id)
    db.session.add(job)
    db.session.commit()
    url = f"/production/j/{job.token}"
    worker = application.test_client()
    login(worker)
    form = start_form(worker, url)
    assert worker.post(url, data={**form, "workers": "0"}).status_code == 422
    assert not changed.is_set()
    assert worker.post(url, data=form).status_code == 303 and changed.is_set()
    changed.clear()
    run = db.session.scalars(select(ProductionRun)).one()
    assert worker.post(url, data=finish_form(worker, url, run.id)).status_code == 303 and changed.is_set()
    changed.clear()
    db.session.refresh(run)
    data = edit_fields(worker, run)
    assert worker.post(path(run, "edit"), data={**data, "workers": "5"}).status_code == 303 and changed.is_set()
    changed.clear()
    admin = application.test_client()
    login(admin, "manager")
    target = path(run, "delete")
    assert admin.post(target, data={"revision": revision(admin.get(target))}).status_code == 303
    assert changed.is_set()


def test_restart_retries_without_logging_sensitive_data(application, monkeypatch, caplog):
    changed = Event()
    client = Mock()
    client.sync.side_effect = [TimeoutError("private-token"), True]
    pause = Mock()
    monkeypatch.setattr(sync, "sleep", pause)
    monkeypatch.setattr(changed, "wait", Mock(side_effect=StopIteration))
    with pytest.raises(StopIteration):
        sync._run(application, client, changed)
    assert client.sync.call_count == 2
    pause.assert_called_once_with(15)
    assert "private-token" not in caplog.text


def test_parallel_deployments_publish_one_snapshot_at_a_time(postgres_app):
    client = Mock()
    with postgres_app.app_context():
        with db.engine.begin() as other:
            assert other.scalar(select(func.pg_try_advisory_xact_lock(sync.SYNC_LOCK)))
            assert not sync._publish(client)
            client.sync.assert_not_called()
        assert sync._publish(client)
        client.sync.assert_called_once_with([])


@pytest.mark.parametrize("environment,testing,enabled", [
    (None, False, False), ("development", False, False), ("staging", False, False),
    ("production", True, False), ("production", False, True),
])
def test_only_production_web_traffic_starts_sheet_worker(monkeypatch, environment, testing, enabled):
    app = Flask(__name__)
    app.testing = testing
    if environment:
        app.config["APP_ENV"] = environment
    monkeypatch.setattr(sync, "os", SimpleNamespace(environ={
        "PRODUCTION_SHEET_ID": "fixture-report",
        "PRODUCTION_SHEETS_CLIENT_EMAIL": "publisher@example.invalid",
        "PRODUCTION_SHEETS_CREDENTIALS_JSON": '{"client_email":"publisher@example.invalid"}',
    }))
    client, thread = Mock(), Mock()
    thread.return_value.ident = None
    monkeypatch.setattr(sync, "ProductionSheetClient", client)
    monkeypatch.setattr(sync, "Thread", thread)
    sync.configure_sheet_sync(app)
    assert "/fixture-report/" in app.config["PRODUCTION_SHEET_URL"]
    thread.return_value.start.assert_not_called()
    app.test_client().get("/")
    if enabled:
        client.assert_called_once_with({"client_email": "publisher@example.invalid"}, "fixture-report", sheet_id=0)
        thread.return_value.start.assert_called_once()
        with app.app_context():
            sync.notify_sheet_sync()
        assert app.extensions["production_sheet_changed"].is_set()
    else:
        client.assert_not_called()
        thread.assert_not_called()
        assert "production_sheet_changed" not in app.extensions


def test_bad_credentials_do_not_interrupt_patrol_or_leak_secrets(application, monkeypatch, caplog):
    application.testing = False
    application.config["APP_ENV"] = "production"
    monkeypatch.setenv("PRODUCTION_SHEET_ID", "test")
    monkeypatch.setenv("PRODUCTION_SHEETS_CREDENTIALS_JSON", "private-token")
    sync.configure_sheet_sync(application)
    assert "production_sheet_changed" not in application.extensions
    assert application.test_client().get("/healthz").status_code == 200
    assert "Production Sheets inactive" in caplog.text
    assert "private-token" not in caplog.text
