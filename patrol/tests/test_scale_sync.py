"""Scale ledger serialization, lost replies and worker retries, with no network access."""
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from uuid import uuid4

from flask import Flask
import pytest

from models import User, db, utcnow
from scale_models import Scale, ScaleEvent
import scale_sync as sync


@pytest.fixture
def target(monkeypatch):
    session = MagicMock()
    session.__enter__.return_value = session
    monkeypatch.setattr(sync, "_credentials", lambda _: object())
    monkeypatch.setattr(sync, "_session", lambda _: session)
    return sync.ScaleSheetClient({}), session.request


def record(action="return"):
    start = datetime(2026, 12, 22, 8, 0, 0)
    now = start if action == "borrow" else start + timedelta(hours=8)
    return SimpleNamespace(submission_id=str(uuid4()), action=action, created_at=now,
                           scale_number="0001", scale_name="=A1", borrowed_at=start,
                           borrower_username="001", borrower_name="Nguyễn Văn An",
                           actor_username="admin" if action == "return" else "001",
                           actor_name="王小明" if action == "return" else "Nguyễn Văn An",
                           charging_until=now + timedelta(hours=8) if action == "return" else None)


def grid(*ids):
    def row(values):
        return {"values": [{"userEnteredValue": {"stringValue": value}} for value in values]}

    return {"sheets": [{
        "properties": {"sheetId": 0, "title": "磅秤借還紀錄", "sheetType": "GRID"},
        "data": [{"rowData": [row(sync.HEADERS)]},
                 {"startRow": 1, "startColumn": 10, "rowData": [row([i]) for i in ids]}]}]}


def response(body, status=200):
    return SimpleNamespace(status_code=status, json=lambda: body)


@pytest.mark.parametrize("action", ["borrow", "return"])
def test_typed_local_timestamps_literal_names_and_both_people(target, action):
    client, request = target
    event = record(action)
    request.side_effect = [response(grid("unrelated")), response({})]
    client.append(event)
    read, write = request.call_args_list
    assert read.args == ("POST", sync.ScaleSheetClient.url + ":getByDataFilter")
    assert read.kwargs["json"]["dataFilters"][1] == {"gridRange": {
        "sheetId": 0, "startColumnIndex": 10, "endColumnIndex": 11, "startRowIndex": 1}}
    assert write.args == ("POST", sync.ScaleSheetClient.url + ":batchUpdate")
    assert write.kwargs["allow_redirects"] is False
    operation, = write.kwargs["json"]["requests"]
    assert set(operation) == {"appendCells"}
    assert operation["appendCells"]["sheetId"] == 0
    row, = operation["appendCells"]["rows"]
    cells = row["values"]
    assert len(cells) == len(sync.HEADERS) == 11
    assert [cell["userEnteredValue"]["stringValue"] for cell in cells[1:8]] == [
        "借用" if action == "borrow" else "歸還／充電", "0001", "=A1",
        "001", "Nguyễn Văn An", event.actor_username, event.actor_name]
    assert cells[10] == {"userEnteredValue": {"stringValue": event.submission_id}}
    day = (datetime(2026, 12, 23) - datetime(1899, 12, 30)).days
    assert cells[8]["userEnteredValue"]["numberValue"] == pytest.approx(day - 8 / 24)
    if action == "return":
        assert cells[0]["userEnteredValue"]["numberValue"] == day
        assert cells[9]["userEnteredValue"]["numberValue"] == pytest.approx(day + 8 / 24)
        assert cells[9]["userEnteredFormat"]["numberFormat"]["type"] == "DATE_TIME"
    else:
        assert cells[0] == cells[8] and cells[9] == {}


def test_preflight_and_lost_reply_do_not_duplicate_or_replace_any_event(target):
    client, request = target
    event = record()
    request.side_effect = [response(grid()), response(grid()), TimeoutError("private"),
                           response(grid("prior", event.submission_id))]
    client.verify_access()
    assert len(request.call_args.kwargs["json"]["dataFilters"]) == 1
    with pytest.raises(sync.SheetSyncError) as error:
        client.append(event)
    assert "private" not in str(error.value)
    client.append(event)
    assert sum(call.args[1].endswith(":batchUpdate") for call in request.call_args_list) == 1


@pytest.mark.parametrize("problem", ["title", "header", "id_column", "duplicate", "unauthorized"])
def test_incompatible_target_is_left_untouched(target, problem):
    client, request = target
    event = record()
    data = grid(event.submission_id, event.submission_id) if problem == "duplicate" else grid()
    sheet = data["sheets"][0]
    if problem == "title":
        sheet["properties"]["title"] = "Other"
    if problem == "header":
        sheet["data"][0]["rowData"][0]["values"][0] = {"userEnteredValue": {"formulaValue": "=1"}}
    if problem == "id_column":
        sheet["data"].pop()
    request.return_value = response(data, status=403 if problem == "unauthorized" else 200)
    with pytest.raises(sync.SheetSyncError):
        client.append(event)
    assert request.call_count == 1


def test_no_publisher_for_tests_or_development_and_only_start_on_first_request(monkeypatch):
    thread = MagicMock()
    constructor = Mock()
    monkeypatch.setattr(sync, "Thread", thread)
    monkeypatch.setattr(sync, "ScaleSheetClient", constructor)
    monkeypatch.setenv("PRODUCTION_SHEETS_CREDENTIALS_JSON", '{"client_email":"' + sync.SERVICE_ACCOUNT + '"}')
    monkeypatch.setenv("PRODUCTION_SHEETS_CLIENT_EMAIL", sync.SERVICE_ACCOUNT)
    for testing, env in ((True, "production"), (False, "development")):
        app = Flask(__name__)
        app.config.update(TESTING=testing, APP_ENV=env)
        sync.configure_scale_sync(app)
        with app.app_context():
            sync.notify_scale_sync()
        assert "scale_changed" not in app.extensions
    constructor.assert_not_called()
    app = Flask(__name__)
    app.config["APP_ENV"] = "production"
    sync.configure_scale_sync(app)
    constructor.assert_called_once()
    thread.return_value.start.assert_not_called()
    thread.return_value.ident = None
    app.test_client().get("/")
    thread.return_value.start.assert_called_once()
    with app.app_context():
        sync.notify_scale_sync()
    assert app.extensions["scale_changed"].is_set()


def test_rejects_unexpected_service_account_without_logging_credentials(monkeypatch, caplog):
    app = Flask(__name__)
    app.config.update(APP_ENV="production")
    monkeypatch.setenv("PRODUCTION_SHEETS_CREDENTIALS_JSON",
                       '{"client_email":"other@invalid.example","private_key":"private-test-content"}')
    monkeypatch.setenv("PRODUCTION_SHEETS_CLIENT_EMAIL", "other@invalid.example")
    constructor = Mock()
    monkeypatch.setattr(sync, "ScaleSheetClient", constructor)
    sync.configure_scale_sync(app)
    constructor.assert_not_called()
    assert "scale_changed" not in app.extensions
    assert "Scale sync inactive" in caplog.text
    assert "private-test-content" not in caplog.text and "other@invalid.example" not in caplog.text


@pytest.fixture
def pending():
    app = Flask(__name__)
    app.config.update(TESTING=True, SQLALCHEMY_DATABASE_URI="sqlite://")
    db.init_app(app)
    with app.app_context():
        db.create_all()
        scale = Scale(code="0001", name="磅秤")
        user = User(username="001", display_name="Nguyễn Văn An", role="packaging_line", password_hash="test")
        db.session.add_all([scale, user])
        db.session.flush()
        event = ScaleEvent(**vars(record("borrow")), scale_id=scale.id, actor_id=user.id, borrower_id=user.id)
        db.session.add(event)
        db.session.flush()
        key = event.id
        db.session.commit()
        yield key
        db.session.remove()
        db.drop_all()


@pytest.mark.parametrize("failure", [SystemExit(), TimeoutError("private")])
def test_pending_event_survives_restart_or_timeout_until_durable_retry(pending, failure, caplog):
    client = Mock(spec=sync.ScaleSheetClient)
    client.append.side_effect = failure
    if isinstance(failure, SystemExit):
        with pytest.raises(SystemExit):
            sync._publish_next(client)
    else:
        assert sync._publish_next(client)
    db.session.remove()
    assert not sync._publish_next(client)
    assert "private" not in caplog.text
    event = db.session.get(ScaleEvent, pending)
    assert event.synced_at is None and event.retry_at > utcnow() + timedelta(minutes=4)
    event.retry_at = utcnow() - timedelta(seconds=1)
    db.session.commit()
    client.append.side_effect = None
    assert sync._publish_next(client)
    assert not sync._publish_next(client)
    assert client.append.call_count == 2
    saved = db.session.get(ScaleEvent, pending)
    assert saved.synced_at is not None and saved.retry_at is None
