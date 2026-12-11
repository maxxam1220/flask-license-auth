"""Upgrade production history in place, including older unfinished runs."""
from datetime import datetime
import os

import pytest
from sqlalchemy import DateTime, bindparam, create_engine, select, text
from sqlalchemy.exc import IntegrityError

from migrations import LATEST_VERSION, upgrade_schema
from models import SchemaVersion, User
from production_models import ProductionJob, ProductionRun
from test_postgres import engine  # noqa: F401


def check_upgrade(database):
    upgrade_schema(database)
    runs, jobs, users = ProductionRun.__table__, ProductionJob.__table__, User.__table__
    started = datetime(2026, 12, 1, 0, 15)
    ended = datetime(2026, 12, 1, 5, 35)
    with database.begin() as conn:
        conn.exec_driver_sql("DROP INDEX uq_production_open_employee_job")
        conn.exec_driver_sql("CREATE UNIQUE INDEX uq_production_open_employee_job ON patrol_production_runs "
                             "(user_id, job_id) WHERE ended_at IS NULL")
        for col in ("deleted_at", "finished_recorded_at", "version"):
            conn.exec_driver_sql(f"ALTER TABLE patrol_production_runs DROP COLUMN {col}")
        conn.exec_driver_sql("ALTER TABLE patrol_users DROP COLUMN production_revision")
        conn.execute(SchemaVersion.__table__.delete())
        conn.execute(SchemaVersion.__table__.insert().values(version=21))
        conn.exec_driver_sql("INSERT INTO patrol_users (id, username, display_name, password_hash, role, active, "
                             "must_change_password, auth_version, created_at) VALUES "
                             "(31, 'worker31', '報工員', 'saved-hash', 'production_worker', true, false, 1, CURRENT_TIMESTAMP)")
        conn.execute(jobs.insert().values(id=25, token="original-token", name="原有品項", created_by_id=31))
        row = dict(user=31, job=25, started=started, ended=ended)
        conn.execute(text("INSERT INTO patrol_production_runs (id, user_id, job_id, workers, planned_quantity, "
                          "started_at, ended_at, actual_quantity, defect_quantity) VALUES "
                          "(7,:user,:job,2,12,:started,:ended,11,1),(8,:user,:job,2,12,:started,NULL,NULL,NULL)")
                     .bindparams(bindparam("started", type_=DateTime), bindparam("ended", type_=DateTime)), row)

    assert upgrade_schema(database) == LATEST_VERSION
    assert upgrade_schema(database) == LATEST_VERSION
    with database.begin() as conn:
        assert conn.execute(select(users.c.production_revision, users.c.password_hash)).one() == (0, "saved-hash")
        assert conn.execute(select(jobs.c.token, jobs.c.name)).one() == ("original-token", "原有品項")
        old, pending = conn.execute(select(runs).order_by(runs.c.id)).all()
        assert (old.id, old.started_at, old.ended_at, old.actual_quantity, old.defect_quantity) == (7, started, ended, 11, 1)
        assert pending.id == 8 and pending.ended_at is None
        for row in (old, pending):
            assert row.version == 1 and row.deleted_at is None and row.finished_recorded_at is None
        replacement = runs.insert().values(job_id=25, user_id=31, workers=3, planned_quantity=15, started_at=started)
        with pytest.raises(IntegrityError), conn.begin_nested():
            conn.execute(replacement)
        conn.execute(runs.update().where(runs.c.id == 8).values(deleted_at=ended))
        conn.execute(replacement)
        assert len(conn.execute(select(runs.c.id).where(runs.c.deleted_at.is_(None), runs.c.ended_at.is_(None))).all()) == 1


def test_upgrade_v21_sqlite(tmp_path):
    database = create_engine("sqlite:///" + (tmp_path / "v21.sqlite").as_posix())
    try:
        check_upgrade(database)
    finally:
        database.dispose()


@pytest.mark.skipif(not os.environ.get("PATROL_TEST_POSTGRES_URL"), reason="Requires isolated local PostgreSQL")
def test_upgrade_v21_postgres(engine):
    check_upgrade(engine)
