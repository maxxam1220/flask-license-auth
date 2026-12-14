"""Renaming a product keeps its printed QR and existing work records valid."""
from datetime import datetime
import json
import re
from threading import Event

import pytest
from sqlalchemy import select

import production
from models import AuditLog, db
from production_models import ProductionJob, ProductionRun
from production_reports import daily_analytics_rows
from test_app import actors_only, application, login
from test_production_flow import finish_form


@pytest.fixture
def item(application, actors_only):
    owner = actors_only["inspector"]
    job = ProductionJob(name="三明治", created_by_id=owner.id)
    db.session.add_all([job, ProductionJob(name="藍莓", created_by_id=owner.id)])
    db.session.commit()
    application.extensions["production_sheet_changed"] = Event()
    return job


def rename_audits():
    return db.session.scalars(select(AuditLog).where(AuditLog.action == "production_job_renamed")).all()


def test_rename_preserves_label_open_work_and_completed_history(application, item, actors_only, monkeypatch):
    monkeypatch.setattr(production, "utcnow", lambda: datetime(2026, 12, 14, 5))
    old_name, token, creator, item_id = item.name, item.token, item.created_by_id, item.id
    for hour, end in [(1, datetime(2026, 12, 14, 2)), (3, None)]:
        db.session.add(ProductionRun(job_id=item_id, user_id=creator, workers=3, planned_quantity=12,
                                     started_at=datetime(2026, 12, 14, hour), ended_at=end,
                                     actual_quantity=11 if end else None, defect_quantity=1 if end else None))
    db.session.commit()
    all_runs = select(ProductionRun.__table__).order_by(ProductionRun.id)
    before = db.session.execute(all_runs).all()
    admin, worker = application.test_client(), application.test_client()
    login(admin, "manager")
    login(worker)
    scan = f"/production/j/{token}"
    pending = finish_form(worker, scan, before[1].id)
    path = f"/production/qrs/{item_id}"
    printed = admin.get(path + "/print").text
    image = re.search(r'src="data:image/png;base64,([^"]+)"', printed)[1]
    listing = admin.get("/production/qrs").text
    assert path + "/edit" in listing and "編輯名稱" in listing
    form = admin.get(path + "/edit")
    assert form.status_code == 200 and 'name="original_name"' in form.text and old_name in form.text
    new_name = "三明治(Bánh mì sandwich)"
    changed = application.extensions["production_sheet_changed"]
    result = admin.post(path + "/edit", data={"original_name": old_name, "name": new_name})
    assert result.status_code == 303 and result.location == "/production/qrs" and changed.is_set()
    db.session.expire_all()
    assert (item.id, item.name, item.token, item.created_by_id) == (item_id, new_name, token, creator)
    assert db.session.execute(all_runs).all() == before
    audit, = rename_audits()
    assert audit.actor_id == actors_only["manager"].id
    assert json.loads(audit.detail) == {"before": {"name": old_name}, "after": {"name": new_name}}
    label = admin.get(path + "/print").text
    assert new_name in label and image in label and application.config["PUBLIC_BASE_URL"] + scan in label
    assert new_name in worker.get(scan).text and new_name in worker.get("/production/").text
    dates = {"date_from": "2026-12-14", "date_to": "2026-12-14", "job_id": item_id}
    assert new_name in worker.get("/production/history", query_string=dates).text
    assert new_name in admin.get("/production/analytics", query_string=dates).text
    assert [row[1] for row in daily_analytics_rows()] == [new_name, new_name]
    # A colleague may still have the finish form open while a translation is added.
    assert worker.post(scan, data=pending).status_code == 303
    assert db.session.get(ProductionRun, before[1].id).ended_at == datetime(2026, 12, 14, 5)


def test_worker_can_rename_own_item_but_an_old_admin_form_cannot_overwrite_it(application, item, actors_only):
    creator = actors_only["inspector"]
    creator.role, creator.patrol_category = "production_worker", None
    db.session.commit()
    worker, admin = application.test_client(), application.test_client()
    login(worker)
    login(admin, "manager")
    path = f"/production/qrs/{item.id}/edit"
    assert path in worker.get("/production/qrs").text
    assert admin.get(path).status_code == worker.get(path).status_code == 200
    fields = {"original_name": "三明治", "name": "  三明治(Bánh mì sandwich)  "}
    application.config["CSRF_ENABLED"] = True
    assert worker.post(path, data=fields).status_code == 400
    changed = application.extensions["production_sheet_changed"]
    assert not changed.is_set() and not rename_audits()
    with worker.session_transaction() as session:
        fields["csrf_token"] = session["csrf_token"]
    assert worker.post(path, data=fields).status_code == 303
    assert changed.is_set()
    changed.clear()
    with admin.session_transaction() as session:
        stale = {"original_name": "三明治", "name": "另一個名稱", "csrf_token": session["csrf_token"]}
    assert admin.post(path, data=stale).status_code == 409
    db.session.refresh(item)
    assert item.name == fields["name"].strip() and not changed.is_set()
    audit, = rename_audits()
    assert audit.actor_id == creator.id


def test_cancel_invalid_duplicate_and_stale_edits_do_not_publish(application, item):
    admin = application.test_client()
    login(admin, "manager")
    path = f"/production/qrs/{item.id}/edit"
    changed = application.extensions["production_sheet_changed"]
    form = admin.get(path)
    assert form.status_code == 200 and 'href="/production/qrs"' in form.text and "取消" in form.text
    assert admin.get("/production/qrs").status_code == 200
    for bad in ("   ", "藍莓", "三" * 161, "三明治\nA"):
        assert admin.post(path, data={"name": bad, "original_name": "三明治"}).status_code == 422
    assert admin.post(path, data={"name": "覆蓋", "original_name": "先前名稱"}).status_code == 409
    assert admin.get("/production/qrs/99999/edit").status_code == 404
    assert admin.post("/production/qrs/99999/edit", data={"name": "A", "original_name": "B"}).status_code == 404
    db.session.refresh(item)
    assert item.name == "三明治" and not rename_audits() and not changed.is_set()


def test_noncreator_cannot_rename_shared_item(application, item):
    path = f"/production/qrs/{item.id}/edit"
    other = application.test_client()
    login(other, "colleague")
    assert path not in other.get("/production/qrs").text
    assert other.get(path).status_code == 403
    assert other.post(path, data={"name": "新名稱", "original_name": "三明治"}).status_code == 403
    db.session.refresh(item)
    assert item.name == "三明治" and not rename_audits()
    assert not application.extensions["production_sheet_changed"].is_set()
