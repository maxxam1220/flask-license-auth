from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from decimal import Decimal
import re
from threading import Barrier
from urllib.parse import parse_qs, urlsplit

import pytest

import production
from app import create_app
from models import User, db
from production_models import ProductionJob, ProductionRun
from test_app import application  # noqa: F401


def add_staff_and_jobs():
    staff = [User(username=f"operator-{n}", display_name=f"測試人員{n}", role="executor",
                  password_hash="local-test-only") for n in range(2)]
    db.session.add_all(staff)
    db.session.flush()
    jobs = [ProductionJob(name=name, created_by_id=staff[0].id) for name in ("分裝", "貼標")]
    db.session.add_all(jobs)
    db.session.commit()
    return [user.id for user in staff], [f"/production/j/{job.token}" for job in jobs]


def signed_client(app, employee_id):
    client = app.test_client()
    with client.session_transaction() as session:
        session.update(user_id=employee_id, auth_version=1, csrf_token="local-csrf")
    return client


def start(previous=0, **fields):
    return {"action": "start", "expected_run": str(previous), "planned_quantity": "12.345",
            "workers": "3", "csrf_token": "local-csrf", **fields}


def start_form(client, path, previous=0, **fields):
    page = client.get(path)
    assert page.status_code == 200
    revision = re.search(r'name="start_revision" value="([^"]+)"', page.text)
    assert revision, "The scanned item did not offer a new start"
    return start(previous, start_revision=revision[1], **fields)


def finish(run_id, **fields):
    return {"action": "finish", "expected_run": str(run_id), "actual_quantity": "10.75",
            "defect_quantity": "0.125", "csrf_token": "local-csrf", **fields}


def finish_form(client, path, run_id, **fields):
    page = client.get(path)
    assert page.status_code == 200
    revision = re.search(r'name="finish_revision" value="([^"]+)"', page.text)
    assert revision, "The scanned item did not offer a finish"
    return finish(run_id, finish_revision=revision[1], **fields)


def test_cross_day_resume_defaults_and_replays(application, monkeypatch):
    users, (path, other) = add_staff_and_jobs()
    client = signed_client(application, users[0])
    first = datetime(2026, 12, 8, 15, 59, 48)
    last = datetime(2026, 12, 11, 0, 1, 2)
    monkeypatch.setattr(production, "utcnow", lambda: first)
    first_form, other_form = start_form(client, path), start_form(client, other)
    assert client.post(path, data=first_form).status_code == 303
    run = db.session.scalar(db.select(ProductionRun))
    assert run.started_at == first and run.ended_at is None
    assert run.planned_quantity == Decimal("12.345") and run.workers == 3
    assert client.post(path, data=first_form).location == path
    assert "上次報工尚未下工" not in client.get(path).text
    monkeypatch.setattr(production, "utcnow", lambda: datetime(2026, 12, 8, 16, 0, 0))
    assert "上次報工尚未下工" in client.get(path).text
    monkeypatch.setattr(production, "utcnow", lambda: last)
    for url in (path, "/production/", other):
        page = client.get(url)
        assert page.status_code == 200 and "2026-12-08 23:59:48" in page.text
        assert "上次報工尚未下工" in page.text
        assert f'<form method="post" action="{path}" class="production-entry-form">' in page.text
        assert 'value="finish"' in page.text and 'value="start"' not in page.text
        if url == other:
            assert "你掃描的是 貼標。請先送出 分裝 的下工資料，再重新掃描 貼標 上工。" in page.text
        else:
            assert "你掃描的是" not in page.text
    form = client.get(path).text
    assert 'value="12.345"' in form and 'value="0"' in form
    assert 'name="actual_end_time"' in form and '固定為原上工日 <strong>2026-12-08' in form
    assert "(Giờ kết thúc thực tế)" in form and "quét lại mã QR" in form
    closing = finish_form(client, other, run.id, actual_end_time="23:59:52", actual_end_date="2099-01-01")
    assert client.post(other, data=other_form).location == path
    assert client.post(other, data=closing).location == path
    assert db.session.query(ProductionRun).count() == 1 and run.ended_at is None
    for bad_time in ("", "23:58", "23:59:47", "24:00", "18:60", "2026-12-11T12:00", "18:00Z"):
        assert client.post(path, data={**closing, "actual_end_time": bad_time}).status_code == 422
        assert run.ended_at is None
    saved = client.post(path, data=closing, follow_redirects=True)
    assert saved.request.path == "/production/" and "請重新掃描品項 QR Code 上工" in saved.text
    db.session.refresh(run)
    assert (run.actual_quantity, run.defect_quantity) == (Decimal("10.75"), Decimal("0.125"))
    assert run.ended_at == datetime(2026, 12, 8, 15, 59, 52) and run.finished_recorded_at == last
    assert client.post(path, data=first_form).location == path
    assert client.post(other, data=other_form).location == "/production/"
    assert client.post(path, data={**closing, "actual_quantity": "0", "defect_quantity": "0"}).location == path
    db.session.refresh(run)
    assert db.session.query(ProductionRun).count() == 1 and run.actual_quantity == Decimal("10.75")
    assert client.post(path, data=start_form(client, path, run.id)).location == "/production/"
    assert client.post(path, data=finish(run.id)).location == path
    second = db.session.scalar(db.select(ProductionRun).where(ProductionRun.ended_at.is_(None)))
    assert second.id != run.id and second.started_at == last
    assert 'name="actual_end_time"' not in client.get(path).text
    same_day = finish_form(client, path, second.id, actual_quantity="0", defect_quantity="0", actual_end_time="23:59")
    assert client.post(path, data=same_day).location == "/production/"
    db.session.refresh(second)
    assert second.ended_at == second.finished_recorded_at == last


@pytest.mark.parametrize("time_input", ["23:59", "23:59:48"])
def test_same_minute_recovery_keeps_exact_start_if_precision_is_omitted(application, monkeypatch, time_input):
    users, (path, _) = add_staff_and_jobs()
    client = signed_client(application, users[0])
    first = datetime(2026, 12, 8, 15, 59, 48, 774000)
    monkeypatch.setattr(production, "utcnow", lambda: first)
    assert client.post(path, data=start_form(client, path)).location == "/production/"
    run = db.session.scalar(db.select(ProductionRun))
    last = datetime(2026, 12, 8, 16)
    monkeypatch.setattr(production, "utcnow", lambda: last)
    before_revision = production.start_revision(users[0], production.taipei_midnight_utc(last))
    form = finish_form(client, path, run.id, actual_end_time=time_input)
    assert client.post(path, data=form).location == "/production/"
    db.session.refresh(run)
    assert (run.ended_at, run.finished_recorded_at) == (first, last)
    assert production.start_revision(users[0], production.taipei_midnight_utc(last)) != before_revision


def test_oldest_first_across_items_and_employees(application, monkeypatch):
    users, (one, two) = add_staff_and_jobs()
    client, peer = (signed_client(application, uid) for uid in users)
    moment = [datetime(2026, 12, 8, 0)]
    monkeypatch.setattr(production, "utcnow", lambda: moment[0])
    # Both items may open on the same local date. The second item QR must give
    # priority to the older run on a later day.
    assert client.post(one, data=start_form(client, one)).location == "/production/"
    moment[0] = datetime(2026, 12, 8, 2)
    assert client.post(two, data=start_form(client, two)).location == "/production/"
    rows = db.session.scalars(db.select(ProductionRun).order_by(ProductionRun.id)).all()
    moment[0] = datetime(2026, 12, 9, 0)
    assert peer.post(two, data=start_form(peer, two)).location == "/production/"
    for path in ("/production/", one, two):
        page = client.get(path)
        assert f'action="{one}" class="production-entry-form"' in page.text
        assert f'name="expected_run" value="{rows[0].id}"' in page.text
        assert "再依序完成其他跨日報工" in page.text and "重新掃描" not in page.text
    assert client.post(two, data=finish(rows[1].id)).location == one
    assert client.post(one, data=finish(rows[1].id)).location == one
    assert all(row.ended_at is None for row in rows)
    saved = client.post(one, data=finish_form(client, one, rows[0].id, actual_end_time="14:30"), follow_redirects=True)
    assert saved.request.path == "/production/" and "還有跨日報工尚未下工，請接著補下工" in saved.text
    assert "請重新掃描品項 QR Code 上工" not in saved.text and "(Chọn mặt hàng)" not in saved.text
    for path in ("/production/", one, two):
        assert f'action="{two}" class="production-entry-form"' in client.get(path).text
    assert client.post(one, data=finish(rows[0].id)).location == two
    assert rows[1].ended_at is None
    saved = client.post(two, data=finish_form(client, two, rows[1].id, actual_end_time="17:45"), follow_redirects=True)
    assert saved.request.path == "/production/" and "請重新掃描品項 QR Code 上工" in saved.text
    assert "選擇品項" in saved.text and "(Chọn mặt hàng)" in saved.text
    assert db.session.query(ProductionRun).count() == 3
    assert client.post(two, data=start_form(client, two, rows[1].id)).location == "/production/"


def test_login_csrf_account_and_job_isolation(application):
    users, (one, two) = add_staff_and_jobs()
    application.config["CSRF_ENABLED"] = True
    anon = application.test_client()
    for result in (anon.get(one), anon.post(one, data=start())):
        target = urlsplit(result.location)
        assert target.path == "/production/login" and parse_qs(target.query)["next"] == [one]
    owner, peer = (signed_client(application, uid) for uid in users)
    assert owner.post(one, data=start(csrf_token="invalid")).status_code == 400
    assert db.session.query(ProductionRun).count() == 0
    for browser, path in ((owner, one), (owner, two), (peer, one)):
        assert browser.post(path, data=start_form(browser, path)).location == "/production/"
    rows = db.session.scalars(db.select(ProductionRun).order_by(ProductionRun.id)).all()
    assert len(rows) == 3
    assert peer.post(one, data=finish(rows[0].id)).location == one
    assert owner.post(two, data=finish(rows[0].id)).location == two
    assert all(row.ended_at is None for row in rows)
    assert owner.post(one, data=finish_form(owner, one, rows[0].id)).location == "/production/"
    assert rows[1].ended_at is None and rows[2].ended_at is None


def test_invalid_input_keeps_run_and_form_values(application):
    users, (path, _) = add_staff_and_jobs()
    client = signed_client(application, users[0])
    form = start_form(client, path)
    for fields in ({"workers": "0"}, {"workers": "1.2"}, {"planned_quantity": "0"},
                   {"planned_quantity": "1.2345"}, {"planned_quantity": "1000000000000"}):
        assert client.post(path, data={**form, **fields}).status_code == 422
    assert not db.session.scalar(db.select(ProductionRun.id))
    assert client.post(path, data=form).status_code == 303
    run = db.session.scalar(db.select(ProductionRun))
    result = client.post(path, data=finish_form(client, path, run.id, actual_quantity="1.75", defect_quantity="2"))
    assert result.status_code == 422 and 'value="1.75"' in result.text
    assert "不良數量不可超過實際投入量" in result.text
    assert client.post(path, data=finish_form(client, path, run.id, actual_quantity="-1")).status_code == 422
    assert run.ended_at is None


def test_stale_start_cannot_record_a_different_item_or_a_new_name(application):
    users, (path, other) = add_staff_and_jobs()
    worker = signed_client(application, users[0])
    fields = start_form(worker, path)
    # Both items have the same type and no previous run.
    worker.post(other, data=fields)
    assert db.session.scalar(db.select(ProductionRun.id)) is None
    item = db.session.scalar(db.select(ProductionJob).filter_by(token=path.rsplit("/", 1)[1]))
    item.name = '藍莓 "A" (Việt quất) & C'
    db.session.commit()
    worker.post(path, data=fields)
    assert db.session.scalar(db.select(ProductionRun.id)) is None
    assert worker.post(path, data=start_form(worker, path)).status_code == 303
    assert db.session.scalars(db.select(ProductionRun.job_id)).one() == item.id


def test_duplicate_amounts_cannot_silently_select_one_value(application):
    users, (path, _) = add_staff_and_jobs()
    client = signed_client(application, users[0])
    fields = start_form(client, path)
    for key in ("planned_quantity", "workers"):
        assert client.post(path, data={**fields, key: ["1", "9"]}).status_code == 422
    assert db.session.scalar(db.select(ProductionRun.id)) is None
    client.post(path, data=fields)
    run = db.session.scalars(db.select(ProductionRun)).one()
    fields = finish_form(client, path, run.id)
    for key in ("actual_quantity", "defect_quantity"):
        assert client.post(path, data={**fields, key: ["1", "9"]}).status_code == 422
    db.session.refresh(run)
    assert run.ended_at is None


def test_edits_and_soft_deletion_invalidate_open_forms_and_allow_a_new_start(application):
    users, (path, other) = add_staff_and_jobs()
    client = signed_client(application, users[0])
    assert client.post(path, data=start_form(client, path)).location == "/production/"
    run = db.session.scalar(db.select(ProductionRun))
    old_finish = finish_form(client, path, run.id)
    old_start = start_form(client, other)
    run.planned_quantity = Decimal("22.5")
    run.version += 1
    production.bump_employee_revision(users[0])
    db.session.commit()
    assert client.post(path, data=old_finish).location == path
    assert client.post(path, data=finish(run.id)).location == path
    assert client.post(other, data=old_start).location == "/production/"
    db.session.refresh(run)
    assert run.ended_at is None and run.planned_quantity == Decimal("22.5")
    assert db.session.query(ProductionRun).count() == 1
    edited_finish = finish_form(client, path, run.id)
    run.deleted_at = production.utcnow()
    run.version += 1
    production.bump_employee_revision(users[0])
    db.session.commit()
    assert client.post(path, data=edited_finish).location == path
    assert 'name="action" value="finish"' not in client.get("/production/").text
    assert client.post(path, data=start_form(client, path)).location == "/production/"
    replacement = db.session.scalars(db.select(ProductionRun).where(ProductionRun.deleted_at.is_(None))).one()
    assert replacement.id != run.id and replacement.ended_at is None


def test_simultaneous_start_and_finish(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "test", "COOKIE_SECURE": False,
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{(tmp_path / 'concurrent.db').as_posix()}"})
    with app.app_context():
        db.create_all()
        users, (path, _) = add_staff_and_jobs()
    clients = [signed_client(app, users[0]) for _ in range(2)]

    def post_together(forms):
        barrier = Barrier(2)
        def post(client, fields):
            barrier.wait(timeout=10)
            result = client.post(path, data=fields)
            assert result.status_code == 303
            return result.location
        with ThreadPoolExecutor(max_workers=2) as pool:
            destinations = list(pool.map(post, clients, forms))
        assert sorted(destinations) == sorted([path, "/production/"])

    try:
        post_together([start_form(client, path) for client in clients])
        with app.app_context():
            run_id = db.session.scalars(db.select(ProductionRun.id)).one()
        post_together([finish_form(client, path, run_id, actual_quantity=quantity)
                       for client, quantity in zip(clients, ("10", "12"))])
        with app.app_context():
            run = db.session.scalars(db.select(ProductionRun)).one()
            assert run.ended_at and run.actual_quantity in (Decimal("10"), Decimal("12"))
    finally:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
