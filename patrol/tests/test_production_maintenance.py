from datetime import datetime
from decimal import Decimal
from html import unescape
from urllib.parse import parse_qs, urlsplit
import json
import re

import pytest
from sqlalchemy import select
from sqlalchemy.orm.exc import StaleDataError

import production_maintenance as maintenance
from models import AuditLog, db
from production_models import ProductionJob, ProductionRun
from production_versions import employee_revision
from test_app import actors_only, application, login


START = datetime(2026, 2, 3, 2, 59, 31, 840000)
END = datetime(2026, 2, 3, 3, 8, 12, 512000)
RECORDED = datetime(2026, 2, 4, 0, 20)
DAY = {"date_from": "2026-02-03", "date_to": "2026-02-03"}


@pytest.fixture
def records(actors_only, monkeypatch):
    monkeypatch.setattr(maintenance, "utcnow", lambda: datetime(2026, 2, 7))
    owner = actors_only["inspector"]
    a, b = [ProductionJob(name=n, created_by_id=owner.id) for n in ("蘋果", "芒果")]
    db.session.add_all([a, b])
    db.session.flush()
    finished = ProductionRun(job_id=a.id, user_id=owner.id, started_at=START, ended_at=END,
                             finished_recorded_at=RECORDED, planned_quantity=12, workers=2,
                             actual_quantity=10, defect_quantity=1)
    ongoing = ProductionRun(job_id=a.id, user_id=owner.id, started_at=END, planned_quantity=5, workers=1)
    db.session.add_all([finished, ongoing])
    db.session.commit()
    return owner, a, b, finished, ongoing


def path(run, action):
    return f"/production/history/{run.id}/{action}"


def revision(page):
    return re.search(r'name="revision" value="([^"]+)"', page.text)[1]


def edit_fields(client, run):
    page = client.get(path(run, "edit"))
    assert page.status_code == 200
    def local_string(value):
        return maintenance.local_datetime(value).replace(tzinfo=None, microsecond=0).isoformat(timespec="seconds")
    data = dict(revision=revision(page), job_id=str(run.job_id), planned_quantity=str(run.planned_quantity),
                workers=str(run.workers), started_at=local_string(run.started_at))
    if run.ended_at:
        data.update(ended_at=local_string(run.ended_at), actual_quantity=str(run.actual_quantity),
                    defect_quantity=str(run.defect_quantity))
    return data


@pytest.mark.parametrize("role", ["inspector", "production_worker"])
def test_employees_edit_personal_results_without_changing_identity_or_submission_time(application, records, role):
    owner, _, b, run, _ = records
    if role == "production_worker":
        owner.role, owner.patrol_category = role, None
        db.session.commit()
    client = application.test_client()
    login(client)
    history = client.get("/production/history", query_string=DAY)
    assert path(run, "edit") in history.text and path(run, "delete") not in history.text
    assert "下工登錄時間" in history.text and "2026-02-04 08:20:00" in history.text
    data = edit_fields(client, run)
    assert data["started_at"] in client.get(path(run, "edit")).text
    previous_version, user_revision = run.version, employee_revision(owner.id)
    data.update(job_id=b.id, planned_quantity="15.125", workers="3", actual_quantity="13.125", defect_quantity="2")
    response = client.post(path(run, "edit"), data=data)
    assert response.status_code == 303
    db.session.refresh(run)
    assert (run.user_id, run.job_id, run.workers, run.planned_quantity) == (owner.id, b.id, 3, Decimal("15.125"))
    assert (run.actual_quantity, run.defect_quantity) == (Decimal("13.125"), 2)
    assert (run.started_at, run.ended_at, run.finished_recorded_at) == (START, END, RECORDED)
    assert run.version == previous_version + 1 and employee_revision(owner.id) == user_revision + 1
    audit = db.session.scalars(select(AuditLog).where(AuditLog.action == "production_run_edited")).one()
    assert audit.actor_id == owner.id and json.loads(audit.detail)["before"]["workers"] == 2
    assert client.post(path(run, "edit"), data={**data, "workers": "6"}).status_code == 409
    assert run.workers == 3


def test_permissions_soft_deletion_confirmation_and_csrf(application, records, actors_only):
    owner, _, _, run, _ = records
    person, peer, admin = [application.test_client() for _ in range(3)]
    login(person)
    login(peer, "colleague")
    login(admin, "manager")
    for client in (peer, admin):
        assert client.get(path(run, "edit")).status_code == 404
        assert client.post(path(run, "edit"), data={"workers": 9}).status_code == 404
    for client in (person, peer):
        assert client.get(path(run, "delete")).status_code == 403
        assert client.post(path(run, "delete"), data={"revision": "1"}).status_code == 403
    history = admin.get("/production/history", query_string=DAY).text
    assert path(run, "delete") in history and path(run, "edit") not in history
    confirm = admin.get(path(run, "delete"))
    assert all(v in confirm.text for v in (owner.username, owner.display_name, "蘋果", "2026-02-03 10:59:31"))
    old = revision(confirm)
    application.config["CSRF_ENABLED"] = True
    assert admin.post(path(run, "delete"), data={"revision": old}).status_code == 400
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', confirm.text)[1]
    assert run.deleted_at is None
    assert admin.post(path(run, "delete"), data={"revision": "stale", "csrf_token": csrf}).status_code == 409
    assert admin.post(path(run, "delete"), data={"revision": old, "csrf_token": csrf}).status_code == 303
    db.session.refresh(run)
    assert run.deleted_at is not None and (run.started_at, run.ended_at, run.actual_quantity) == (START, END, 10)
    assert path(run, "delete") not in admin.get("/production/history", query_string=DAY).text
    assert admin.get(path(run, "delete")).status_code == 404 and person.get(path(run, "edit")).status_code == 404
    audit = db.session.scalars(select(AuditLog).where(AuditLog.action == "production_run_deleted")).one()
    assert audit.actor_id == actors_only["manager"].id and audit.target == str(run.id)


def test_ongoing_run_cannot_bypass_overdue_date_state_or_duplicate_open_item(application, records):
    owner, _, b, _, run = records
    client = application.test_client()
    login(client)
    data = edit_fields(client, run)
    for changes in ({"started_at": "2026-02-07T08:00"}, {"ended_at": "2026-02-03T18:00"},
                    {"user_id": "9"}, {"workers": "0"}, {"job_id": "9999999999999999"}):
        assert client.post(path(run, "edit"), data={**data, **changes}).status_code == 422
    db.session.add(ProductionRun(job_id=b.id, user_id=owner.id, started_at=END, planned_quantity=5, workers=1))
    db.session.commit()
    assert client.post(path(run, "edit"), data={**data, "job_id": b.id}).status_code == 422
    assert client.post(path(run, "edit"), data={**data, "started_at": "2026-02-03T14:20:33"}).status_code == 303
    db.session.refresh(run)
    assert run.started_at == datetime(2026, 2, 3, 6, 20, 33) and run.ended_at is None


def test_legacy_cross_midnight_edit_and_same_minute_precision(application, records):
    _, _, _, run, _ = records
    client = application.test_client()
    login(client)
    run.ended_at = datetime(2026, 2, 3, 17, 30, 14, 123000)
    db.session.commit()
    data = edit_fields(client, run)
    # Both controls can round their own display to minutes without changing an old timestamp.
    data.update(started_at="2026-02-03T10:59", ended_at="2026-02-04T01:30", workers="4")
    assert client.post(path(run, "edit"), data=data).status_code == 303
    db.session.refresh(run)
    assert run.started_at == START and run.ended_at == datetime(2026, 2, 3, 17, 30, 14, 123000)
    data = edit_fields(client, run)
    for changes in ({"ended_at": "2026-02-04T02:10"}, {"ended_at": "2026-02-03T10:58"},
                    {"defect_quantity": "20"}, {"ended_at": ""}, {"ended_at": "2099-02-03T11:15"}):
        assert client.post(path(run, "edit"), data={**data, **changes}).status_code == 422
    assert client.post(path(run, "edit"), data={**data, "ended_at": "2026-02-03T10:59"}).status_code == 303
    db.session.refresh(run)
    assert run.ended_at == run.started_at == START and run.finished_recorded_at == RECORDED


def test_stale_write_rolls_back_audit_and_values(application, records, monkeypatch):
    owner, _, _, finished, _ = records
    client = application.test_client()
    login(client)
    fields = edit_fields(client, finished)
    initial = employee_revision(owner.id)
    def changed(_):
        raise StaleDataError("record was updated")
    monkeypatch.setattr(maintenance, "bump_employee_revision", changed)
    assert client.post(path(finished, "edit"), data={**fields, "workers": "6"}).status_code == 409
    db.session.refresh(finished)
    assert finished.workers == 2 and employee_revision(owner.id) == initial
    assert db.session.scalars(select(AuditLog).where(AuditLog.action == "production_run_edited")).all() == []


@pytest.mark.parametrize("action", ["edit", "delete"])
def test_history_context_preserved_on_cancel_and_save(application, records, action):
    _, job, _, run, other = records
    client = application.test_client()
    login(client, "manager" if action == "delete" else "inspector")
    filters = dict(date_from="2026-02-01", date_to="2026-02-05", kind="finished",
                   job_id=str(job.id), through_id=str(other.id), page="1")
    query = dict(filters, next="/dashboard", extra="anything")
    url = path(run, action)
    page = client.get(url, query_string=query)
    cancel = unescape(re.search(r'href="(/production/history\?[^"]+)"', page.text)[1])
    fields = {"revision": revision(page)} if action == "delete" else dict(edit_fields(client, run), workers="5")
    result = client.post(url, query_string=query, data=fields)
    assert result.status_code == 303
    for destination in (cancel, result.location):
        parsed = urlsplit(destination)
        assert parsed.path == "/production/history"
        assert {k: v[0] for k, v in parse_qs(parsed.query).items()} == filters
        assert client.get(destination).status_code == 200


def test_changing_last_item_does_not_return_worker_to_inaccessible_filter(application, records):
    _, job, other, run, pending = records
    pending.deleted_at = END
    db.session.commit()
    client = application.test_client()
    login(client)
    filters = dict(DAY, job_id=job.id, through_id=run.id, page=1)
    result = client.post(path(run, "edit"), query_string=filters,
                         data=dict(edit_fields(client, run), job_id=other.id))
    assert result.status_code == 303 and "job_id=" not in result.location
    assert client.get(result.location).status_code == 200
