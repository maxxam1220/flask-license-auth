"""Manufacturing schema upgrades and competing HTTP writes on isolated PostgreSQL."""
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from decimal import Decimal
import os
from threading import Barrier

import pytest
from sqlalchemy import MetaData, inspect, select

import production
from migrations import LATEST_VERSION, upgrade_schema
from models import AuditLog, Inspection, Point, SchemaVersion, User, db
from production_models import ProductionJob, ProductionRun
from test_app import PASSWORD
from test_migrations import snapshot
from test_postgres import engine, schema_signature
from test_postgres_features import postgres_app
from test_production_flow import finish_form, start_form


pytestmark = pytest.mark.skipif(not os.environ.get("PATROL_TEST_POSTGRES_URL"),
                                reason="Requires the disposable local PostgreSQL patrol_test database.")


def test_postgres_v20_adds_only_manufacturing_tables_preserves_rows_and_reruns(engine):
    reporting = {ProductionJob.__tablename__, ProductionRun.__tablename__}
    with engine.begin() as connection:
        db.metadata.create_all(connection, tables=[t for t in db.metadata.sorted_tables if t.name not in reporting])
        connection.execute(SchemaVersion.__table__.insert(), [{"version": 19}, {"version": 20}])
        employee = connection.scalar(User.__table__.insert().values(
            username="existing", display_name="既有帳號", password_hash="preserved-hash", role="inspector",
            patrol_category="general", auth_version=7).returning(User.id))
        point = connection.scalar(Point.__table__.insert().values(
            code="1F-OLD", name="既有點位", floor=1, frequency="daily", category="general",
            schedule_start=date(2026, 1, 1), qr_token="original-qr").returning(Point.id))
        connection.execute(Inspection.__table__.insert().values(
            point_id=point, user_id=employee, period_key="2026-12-01", frequency="daily",
            point_code="1F-OLD", point_name="既有點位", point_floor=1, user_name="既有帳號"))
        connection.execute(AuditLog.__table__.insert().values(actor_id=employee, action="checkin", target="1F-OLD"))
        connection.exec_driver_sql("CREATE TABLE unrelated_app (id integer primary key, evidence text)")
        connection.exec_driver_sql("INSERT INTO unrelated_app VALUES (1, 'preserve')")
        legacy = MetaData()
        legacy.reflect(connection)
        before = snapshot(connection, legacy)

    assert upgrade_schema(engine) == LATEST_VERSION
    assert set(inspect(engine).get_table_names()) == set(legacy.tables) | reporting
    with engine.begin() as connection:
        after = snapshot(connection, legacy)
        versions = after.pop(SchemaVersion.__tablename__)
        assert versions[:-1] == before.pop(SchemaVersion.__tablename__)
        assert versions[-1].version == LATEST_VERSION
        assert after == before
        job = connection.scalar(ProductionJob.__table__.insert().values(
            name="升級後登錄", created_by_id=employee).returning(ProductionJob.id))
        connection.execute(ProductionRun.__table__.insert().values(
            job_id=job, user_id=employee, planned_quantity=Decimal("12.345"), workers=2))
        upgraded = MetaData()
        upgraded.reflect(connection)
        saved = snapshot(connection, upgraded)

    signature = schema_signature(engine)
    assert upgrade_schema(engine) == LATEST_VERSION
    assert schema_signature(engine) == signature
    with engine.connect() as connection:
        assert snapshot(connection, upgraded) == saved


def test_same_employee_concurrent_start_and_finish_commit_one_submission(postgres_app, monkeypatch):
    with postgres_app.app_context():
        employee = User(username="worker", display_name="同時報工測試", role="inspector")
        employee.set_password(PASSWORD)
        db.session.add(employee)
        db.session.flush()
        job = ProductionJob(name="測試分裝", created_by_id=employee.id)
        db.session.add(job)
        db.session.commit()
        job_url = f"/production/j/{job.token}"

    clients = [postgres_app.test_client() for _ in range(4)]
    for client in clients:
        assert client.post("/production/login", data={"username": "worker", "password": PASSWORD}).status_code == 302
        assert client.get(job_url).status_code == 200

    # All competing HTTP requests have loaded their own session/connection
    # before any takes the account lock. Use the real lock after the barrier.
    during_post = Barrier(len(clients))
    original_lock = postgres_app.extensions["production_lock_user"]

    def simultaneous_lock():
        during_post.wait(timeout=15)
        return original_lock()

    def competing_submissions(forms):
        with ThreadPoolExecutor(max_workers=len(clients)) as pool:
            submissions = [pool.submit(client.post, job_url, data=form) for client, form in zip(clients, forms)]
            responses = [future.result(timeout=25) for future in submissions]
        assert all(response.status_code == 303 for response in responses)
        destinations = [response.location for response in responses]
        assert destinations.count("/production/") == 1
        assert destinations.count(job_url) == len(clients) - 1
        return destinations.index("/production/")

    monkeypatch.setitem(postgres_app.extensions, "production_lock_user", simultaneous_lock)
    starts = [start_form(client, job_url, workers=str(i + 1), planned_quantity=f"{i + 1}.125")
              for i, client in enumerate(clients)]
    accepted = competing_submissions(starts)
    with postgres_app.app_context():
        run, = db.session.scalars(select(ProductionRun)).all()
        assert (run.workers, run.planned_quantity, run.ended_at) == (
            accepted + 1, Decimal(starts[accepted]["planned_quantity"]), None)
        run_id = run.id
        start_time = run.started_at

    finishes = [finish_form(client, job_url, run_id, actual_quantity=f"{i + 2}.875", defect_quantity=f"{i}.125")
                for i, client in enumerate(clients)]
    accepted = competing_submissions(finishes)
    with postgres_app.app_context():
        run, = db.session.scalars(select(ProductionRun)).all()
        assert (run.id, run.started_at) == (run_id, start_time)
        assert run.ended_at >= start_time and run.finished_recorded_at == run.ended_at
        assert (run.actual_quantity, run.defect_quantity) == (
            Decimal(finishes[accepted]["actual_quantity"]), Decimal(finishes[accepted]["defect_quantity"]))


def test_previous_day_run_must_finish_before_a_fresh_scan_can_start_another_item(postgres_app, monkeypatch):
    with postgres_app.app_context():
        employee = User(username="night-worker", display_name="跨日報工測試", role="production_worker")
        employee.set_password(PASSWORD)
        db.session.add(employee)
        db.session.flush()
        old = ProductionJob(name="昨日分裝", created_by_id=employee.id)
        new = ProductionJob(name="今日秤重", created_by_id=employee.id)
        db.session.add_all([old, new])
        db.session.commit()
        old_path, new_path = f"/production/j/{old.token}", f"/production/j/{new.token}"
        old_job_id, new_job_id = old.id, new.id

    employee_client = postgres_app.test_client()
    assert employee_client.post("/production/login", data={"username": "night-worker", "password": PASSWORD}).status_code == 302
    before_midnight = datetime(2026, 12, 10, 15, 59, 59)
    after_midnight = datetime(2026, 12, 10, 16, 0, 0)
    monkeypatch.setattr(production, "utcnow", lambda: before_midnight)
    assert employee_client.post(old_path, data=start_form(employee_client, old_path)).location == "/production/"
    old_tab = start_form(employee_client, new_path)
    with postgres_app.app_context():
        original, = db.session.scalars(select(ProductionRun)).all()
        original_id = original.id
        assert original.job_id == old_job_id and original.started_at == before_midnight

    monkeypatch.setattr(production, "utcnow", lambda: after_midnight)
    scanned = employee_client.get(new_path)
    assert scanned.status_code == 200 and "昨日分裝" in scanned.text
    assert f'action="{old_path}"' in scanned.text
    assert 'name="action" value="finish"' in scanned.text
    assert 'name="action" value="start"' not in scanned.text
    assert employee_client.post(new_path, data=old_tab).location == old_path
    with postgres_app.app_context():
        original, = db.session.scalars(select(ProductionRun)).all()
        assert original.id == original_id and original.ended_at is None

    # A tab may send its queued start just as the operator finishes the original.
    # Both HTTP requests must use the real account lock on independent DB connections.
    second_tab = postgres_app.test_client()
    cookie_name = postgres_app.config["SESSION_COOKIE_NAME"]
    second_tab.set_cookie(cookie_name, employee_client.get_cookie(cookie_name).value)
    before_lock = Barrier(2)
    account_lock = postgres_app.extensions["production_lock_user"]

    def competing_lock():
        before_lock.wait(timeout=15)
        return account_lock()

    recovery = finish_form(employee_client, old_path, original_id, actual_end_time="23:59",
                           actual_quantity="7.875", defect_quantity="0.125")
    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setitem(postgres_app.extensions, "production_lock_user", competing_lock)
        finish_request = pool.submit(employee_client.post, old_path, data=recovery)
        stale_request = pool.submit(second_tab.post, new_path, data=old_tab)
        assert finish_request.result(timeout=25).status_code == 303
        refused = stale_request.result(timeout=25)
        assert refused.status_code == 303 and refused.location in (old_path, "/production/")
    assert "重新掃描" in employee_client.get("/production/").text
    # A stale tab cannot create the new item even when its prior blocker has just cleared.
    assert employee_client.post(new_path, data=old_tab).location == "/production/"
    with postgres_app.app_context():
        closed, = db.session.scalars(select(ProductionRun)).all()
        assert (closed.job_id, closed.started_at, closed.ended_at) == (old_job_id, before_midnight, before_midnight)
        assert closed.finished_recorded_at == after_midnight
        assert (closed.actual_quantity, closed.defect_quantity) == (Decimal("7.875"), Decimal(".125"))

    refreshed = start_form(employee_client, new_path, workers="2", planned_quantity="9.5")
    with postgres_app.app_context():
        assert db.session.scalar(select(db.func.count(ProductionRun.id))) == 1
    assert employee_client.post(new_path, data=refreshed).location == "/production/"
    with postgres_app.app_context():
        closed, current = db.session.scalars(select(ProductionRun).order_by(ProductionRun.id)).all()
        assert closed.id == original_id and closed.ended_at == before_midnight
        assert (current.job_id, current.planned_quantity, current.workers, current.ended_at) == (
            new_job_id, Decimal("9.5"), 2, None)
