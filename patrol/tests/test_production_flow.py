from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from decimal import Decimal
from threading import Barrier
from urllib.parse import parse_qs, urlsplit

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


def finish(run_id, **fields):
    return {"action": "finish", "expected_run": str(run_id), "actual_quantity": "10.75",
            "defect_quantity": "0.125", "csrf_token": "local-csrf", **fields}


def test_cross_day_resume_defaults_and_replays(application, monkeypatch):
    users, (path, other) = add_staff_and_jobs()
    client = signed_client(application, users[0])
    first = datetime(2026, 12, 8, 15, 59, 48)
    last = datetime(2026, 12, 11, 0, 1, 2)
    monkeypatch.setattr(production, "utcnow", lambda: first)
    assert client.post(path, data=start()).status_code == 303
    run = db.session.scalar(db.select(ProductionRun))
    assert run.started_at == first and run.ended_at is None
    assert run.planned_quantity == Decimal("12.345") and run.workers == 3
    assert client.post(path, data=start()).location == path
    assert "上次報工尚未下工" not in client.get(path).text
    monkeypatch.setattr(production, "utcnow", lambda: datetime(2026, 12, 8, 16, 0, 0))
    assert "上次報工尚未下工" in client.get(path).text
    monkeypatch.setattr(production, "utcnow", lambda: last)
    for url in (path, "/production/", other):
        page = client.get(url)
        assert page.status_code == 200 and "2026-12-08 23:59:48" in page.text
        assert "上次報工尚未下工" in page.text
    form = client.get(path).text
    assert 'value="12.345"' in form and 'value="0"' in form
    other_form = client.get(other).text
    assert path in other_form and other_form.index("補下工") < other_form.index("填寫上工資料")
    assert client.post(path, data=finish(run.id)).location == "/production/"
    db.session.refresh(run)
    assert (run.actual_quantity, run.defect_quantity, run.ended_at) == (Decimal("10.75"), Decimal("0.125"), last)
    assert client.post(path, data=start()).location == path
    assert client.post(path, data=finish(run.id, actual_quantity="0", defect_quantity="0")).location == path
    db.session.refresh(run)
    assert db.session.query(ProductionRun).count() == 1 and run.actual_quantity == Decimal("10.75")
    assert client.post(path, data=start(run.id)).location == "/production/"
    assert client.post(path, data=finish(run.id)).location == path
    second = db.session.scalar(db.select(ProductionRun).where(ProductionRun.ended_at.is_(None)))
    assert second.id != run.id and second.started_at == last
    assert client.post(path, data=finish(second.id, actual_quantity="0", defect_quantity="0")).location == "/production/"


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
        assert browser.post(path, data=start()).location == "/production/"
    rows = db.session.scalars(db.select(ProductionRun).order_by(ProductionRun.id)).all()
    assert len(rows) == 3
    assert peer.post(one, data=finish(rows[0].id)).location == one
    assert owner.post(two, data=finish(rows[0].id)).location == two
    assert all(row.ended_at is None for row in rows)
    assert owner.post(one, data=finish(rows[0].id)).location == "/production/"
    assert rows[1].ended_at is None and rows[2].ended_at is None


def test_invalid_input_keeps_run_and_form_values(application):
    users, (path, _) = add_staff_and_jobs()
    client = signed_client(application, users[0])
    for fields in ({"workers": "0"}, {"workers": "1.2"}, {"planned_quantity": "0"},
                   {"planned_quantity": "1.2345"}, {"planned_quantity": "1000000000000"}):
        assert client.post(path, data=start(**fields)).status_code == 422
    assert not db.session.scalar(db.select(ProductionRun.id))
    assert client.post(path, data=start()).status_code == 303
    run = db.session.scalar(db.select(ProductionRun))
    result = client.post(path, data=finish(run.id, actual_quantity="1.75", defect_quantity="2"))
    assert result.status_code == 422 and 'value="1.75"' in result.text
    assert "不良數量不可超過實際投入量" in result.text
    assert client.post(path, data=finish(run.id, actual_quantity="-1")).status_code == 422
    assert run.ended_at is None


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
        post_together([start(), start()])
        with app.app_context():
            run_id = db.session.scalars(db.select(ProductionRun.id)).one()
        post_together([finish(run_id, actual_quantity="10"), finish(run_id, actual_quantity="12")])
        with app.app_context():
            run = db.session.scalars(db.select(ProductionRun)).one()
            assert run.ended_at and run.actual_quantity in (Decimal("10"), Decimal("12"))
    finally:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
