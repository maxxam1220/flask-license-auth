"""A scanned run retains its starting kind, including overdue finishes and corrections."""
from datetime import datetime
from decimal import Decimal
import json
import re
from threading import Event

import pytest
from sqlalchemy import select

import production
import production_maintenance as maintenance
from models import AuditLog, User, db
from production_models import ProductionJob, ProductionRun
from test_app import application
from test_production_flow import finish_form, signed_client, start_form
from test_production_maintenance import edit_fields, path


QRS = "/production/qrs"
START = datetime(2026, 12, 14, 2, 15)
LATER = datetime(2026, 12, 16, 0, 30)


def account(application, username, role="production_worker"):
    user = User(username=username, display_name=username, role=role, password_hash="test-only")
    db.session.add(user)
    db.session.commit()
    return signed_client(application, user.id)


@pytest.fixture
def worker(application, monkeypatch):
    monkeypatch.setattr(production, "utcnow", lambda: START)
    monkeypatch.setattr(maintenance, "utcnow", lambda: LATER)
    application.extensions["production_sheet_changed"] = Event()
    return account(application, "creator")


def create(client, kind="semi", name="水果丁"):
    if kind == "semi":
        # Unmapped semi items only exist in the pre-v27 data. Keep exercising their original loss workflow.
        with client.session_transaction() as session:
            job = ProductionJob(name=name, kind=kind, created_by_id=session["user_id"])
        db.session.add(job)
        db.session.commit()
        return job
    assert client.post(QRS, data={"name": name, "kind": kind}).status_code == 303
    job = db.session.scalars(select(ProductionJob).filter_by(name=name)).one()
    assert job.kind == kind
    return job


def reclassify(client, job, kind):
    fields = dict(name=job.name, original_name=job.name, kind=kind, original_kind=job.kind)
    if kind == "semi":
        fields.update(output_name="水果盒", output_unit="盒")
    assert client.post(f"{QRS}/{job.id}/edit", data=fields).status_code == 303
    db.session.refresh(job)
    assert job.kind == kind


def scan(job):
    return f"/production/j/{job.token}"


def begin(client, job, previous=0):
    url = scan(job)
    fields = start_form(client, url, previous)
    if job.output_options:
        del fields["planned_quantity"], fields["workers"]
        fields.update(input_kg="12.345", defect_kg="0")
    assert client.post(url, data=fields).status_code == 303
    run = db.session.scalars(select(ProductionRun).filter_by(job_id=job.id, ended_at=None)).one()
    assert run.kind == job.kind and run.loss_rate is None
    return run


def test_create_and_reclassify_requires_creator_or_admin_and_current_kind(worker, application):
    job = create(worker)
    token = job.token
    peer = account(application, "peer")
    admin = account(application, "manager", "admin")
    url = f"{QRS}/{job.id}/edit"
    for page in (worker.get(QRS), worker.get(url)):
        assert 'name="kind"' in page.text and "Bán thành phẩm" in page.text and "Thành phẩm" in page.text
    assert 'name="original_kind" value="semi"' in worker.get(url).text
    fields = dict(name=job.name, original_name=job.name, original_kind="semi", kind="finished")
    assert url not in peer.get(QRS).text
    assert peer.get(url).status_code == peer.post(url, data=fields).status_code == 403
    assert worker.post(url, data=fields).status_code == 303
    assert admin.post(url, data={**fields, "name": "過期編輯"}).status_code == 409
    db.session.refresh(job)
    assert (job.kind, job.name) == ("finished", "水果丁")
    changed = application.extensions["production_sheet_changed"]
    assert not changed.is_set()
    new = dict(fields, original_kind="finished", kind="semi", name="切丁", output_name="水果盒", output_unit="盒")
    assert admin.post(url, data=new).status_code == 303
    db.session.refresh(job)
    assert (job.kind, job.name, job.token) == ("semi", "切丁", token)
    assert changed.is_set()
    logs = db.session.scalars(select(AuditLog).filter_by(action="production_job_updated").order_by(AuditLog.id)).all()
    assert len(logs) == 2 and logs[0].actor_id == job.created_by_id != logs[1].actor_id
    assert json.loads(logs[1].detail) == {
        "before": {"name": "水果丁", "kind": "finished", "output_options": None},
        "after": {"name": "切丁", "kind": "semi", "output_options": [{"name": "水果盒", "unit": "盒"}]},
    }


def test_invalid_kind_fields_and_legacy_name_only_forms(worker):
    for bad in ("", "unknown", ["finished", "semi"]):
        assert worker.post(QRS, data={"name": "錯誤", "kind": bad}).status_code == 303
    assert db.session.scalar(select(ProductionJob)) is None
    retry = worker.post(QRS, data={"name": " ", "kind": "semi"}, follow_redirects=True)
    assert 'value="semi" selected' in retry.text
    assert worker.post(QRS, data={"name": "舊品項"}).status_code == 303
    assert db.session.scalars(select(ProductionJob)).one().kind == "finished"
    job = create(worker)
    url = f"{QRS}/{job.id}/edit"
    rename = dict(original_name=job.name, name="更新品項")
    for fields in (dict(kind="finished"), dict(original_kind="semi"),
                   dict(original_kind="semi", kind="invalid"), dict(original_kind="semi", kind=["semi", "finished"]),
                   dict(original_kind=["semi", "finished"], kind="finished")):
        assert worker.post(url, data={**rename, **fields}).status_code == 422
    assert worker.post(url, data=rename).status_code == 303
    db.session.refresh(job)
    assert (job.name, job.kind) == ("更新品項", "semi")


@pytest.mark.parametrize("initial, updated", [("semi", "finished"), ("finished", "semi")])
def test_stale_start_requires_rescan_and_no_loss_at_start(worker, initial, updated):
    job = create(worker, initial)
    url = scan(job)
    assert 'name="loss_rate"' not in worker.get(url).text
    stale = start_form(worker, url)
    assert worker.post(url, data={**stale, "loss_rate": "0"}).status_code == 422
    reclassify(worker, job, updated)
    assert worker.post(url, data=stale).location == "/production/"
    assert db.session.scalar(select(ProductionRun)) is None
    assert begin(worker, job).kind == updated


def test_overdue_semi_finish_uses_original_kind_and_date_then_rescan(worker, monkeypatch):
    job = create(worker)
    other = create(worker, "finished", "水果盒")
    run = begin(worker, job)
    reclassify(worker, job, "finished")
    monkeypatch.setattr(production, "utcnow", lambda: LATER)
    for page in (worker.get("/production/"), worker.get(scan(other)), worker.get(scan(job))):
        assert "Bán thành phẩm" in page.text and "Tỷ lệ hao hụt" in page.text
        assert re.search(r'<input\b(?=[^>]*\bname="loss_rate")(?=[^>]*\bvalue="0")(?=[^>]*\brequired\b)', page.text)
    fields = finish_form(worker, scan(other), run.id, actual_end_time="14:15")
    assert worker.post(scan(job), data=fields).status_code == 422
    assert worker.post(scan(job), data={**fields, "loss_rate": "2.50"}).status_code == 303
    db.session.refresh(run)
    assert (run.kind, run.loss_rate) == ("semi", Decimal("2.50"))
    assert (run.ended_at, run.finished_recorded_at) == (datetime(2026, 12, 14, 6, 15), LATER)
    next_run = begin(worker, job, run.id)
    assert next_run.kind == "finished"
    fields = finish_form(worker, scan(job), next_run.id)
    reclassify(worker, job, "semi")
    assert 'name="loss_rate"' not in worker.get(scan(job)).text
    assert worker.post(scan(job), data={**fields, "loss_rate": "0"}).status_code == 422
    assert worker.post(scan(job), data=fields).status_code == 303
    db.session.refresh(next_run)
    assert next_run.ended_at == LATER and next_run.kind == "finished" and next_run.loss_rate is None
    assert (run.kind, run.loss_rate) == ("semi", Decimal("2.50"))


def test_semi_finish_requires_one_plain_percentage_and_errors_leave_run_open(worker, application):
    job = create(worker)
    run = begin(worker, job)
    url = scan(job)
    fields = finish_form(worker, url, run.id)
    changed = application.extensions["production_sheet_changed"]
    changed.clear()
    invalid = ("", " ", " 5", "5 ", "-1", "+1", "2.5%", "2,5", ".5", "1.", "1.234", "1e1", "100.01",
               "101", "NaN", "Infinity", ["0", "5"])
    for bad in invalid:
        response = worker.post(url, data={**fields, "loss_rate": bad})
        assert response.status_code == 422, bad
        assert "損耗率" in response.text and "không nhập dấu %" in response.text
    db.session.refresh(run)
    assert run.ended_at is None and run.actual_quantity is None and run.loss_rate is None and not changed.is_set()


@pytest.mark.parametrize("rate", ["0", "0.01", "2.5", "99.99", "100", "100.00"])
def test_semi_finish_persists_percentage_points_including_zero(worker, rate):
    job = create(worker)
    run = begin(worker, job)
    url = scan(job)
    fields = finish_form(worker, url, run.id, loss_rate=rate)
    assert worker.post(url, data=fields).status_code == 303
    assert worker.post(url, data={**fields, "loss_rate": "25"}).location == url
    db.session.refresh(run)
    assert run.ended_at == START and run.loss_rate == Decimal(rate)


def test_edit_semi_keeps_historical_kind_and_corrects_loss_only(worker, application):
    job = create(worker)
    run = begin(worker, job)
    url = scan(job)
    assert worker.post(url, data=finish_form(worker, url, run.id, loss_rate="2.50")).status_code == 303
    reclassify(worker, job, "finished")
    edit = path(run, "edit")
    page = worker.get(edit)
    assert 'name="expected_kind" value="semi"' in page.text
    assert re.search(r'<input\b(?=[^>]*\bname="loss_rate")(?=[^>]*\bvalue="2\.50?")', page.text)
    fields = dict(edit_fields(worker, run), expected_kind="semi")
    changed = application.extensions["production_sheet_changed"]
    changed.clear()
    for extra in ({}, {"loss_rate": ""}, {"loss_rate": "2.50%"}, {"loss_rate": "0", "expected_kind": "finished"}):
        assert worker.post(edit, data={**fields, **extra}).status_code == 422
    db.session.refresh(run)
    assert not changed.is_set() and run.loss_rate == Decimal("2.50")
    assert worker.post(edit, data={**fields, "loss_rate": "0"}).status_code == 303
    db.session.refresh(run)
    assert changed.is_set() and run.kind == "semi" and run.loss_rate == 0
    audit = db.session.scalars(select(AuditLog).filter_by(action="production_run_edited")).one()
    detail = json.loads(audit.detail)
    assert Decimal(detail["before"]["loss_rate"]) == Decimal("2.50") and Decimal(detail["after"]["loss_rate"]) == 0
    assert worker.post(edit, data={**fields, "loss_rate": "4"}).status_code == 409


@pytest.mark.parametrize("complete", [False, True])
def test_correcting_selected_job_uses_target_kind_with_fresh_confirmation(worker, complete):
    source = create(worker, "finished", "水果盒")
    destination = create(worker)
    run = begin(worker, source)
    if complete:
        url = scan(source)
        assert worker.post(url, data=finish_form(worker, url, run.id)).status_code == 303
        db.session.refresh(run)
    edit = path(run, "edit")
    form = dict(edit_fields(worker, run), job_id=str(destination.id))
    valid_loss = {"loss_rate": "4.25"} if complete else {}
    for kind in (None, "finished", ["semi", "finished"]):
        expect = {"expected_kind": kind} if kind is not None else {}
        assert worker.post(edit, data={**form, **expect, **valid_loss}).status_code == 422
    form["expected_kind"] = "semi"
    invalid_loss = {} if complete else {"loss_rate": "4.25"}
    assert worker.post(edit, data={**form, **invalid_loss}).status_code == 422
    db.session.refresh(run)
    assert run.job_id == source.id and run.kind == "finished" and run.loss_rate is None
    assert worker.post(edit, data={**form, **valid_loss}).status_code == 303
    db.session.refresh(run)
    assert run.job_id == destination.id and run.kind == "semi"
    assert run.loss_rate == (Decimal("4.25") if complete else None)
    back = dict(edit_fields(worker, run), job_id=str(source.id), expected_kind="finished")
    assert worker.post(edit, data={**back, "loss_rate": "0"}).status_code == 422
    assert worker.post(edit, data=back).status_code == 303
    db.session.refresh(run)
    assert run.job_id == source.id and run.kind == "finished" and run.loss_rate is None
