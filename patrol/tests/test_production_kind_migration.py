"""Preserve live v23 manufacturing and pest history when adding item kinds."""
from decimal import Decimal
import os

import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from migrations import LATEST_VERSION, SchemaMigrationError, upgrade_schema
from models import SchemaVersion, User
from pest_models import PestPhoto, PestRecord
from production_models import ProductionJob, ProductionRun
from test_postgres import engine  # noqa: F401


def _version_23(database):
    upgrade_schema(database)
    with database.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE patrol_production_runs DROP COLUMN loss_rate")
        conn.exec_driver_sql("ALTER TABLE patrol_production_runs DROP COLUMN kind")
        conn.exec_driver_sql("ALTER TABLE patrol_production_jobs DROP COLUMN kind")
        conn.execute(SchemaVersion.__table__.delete())
        conn.execute(SchemaVersion.__table__.insert().values(version=23))
        conn.execute(User.__table__.insert().values(
            id=31, username="worker31", display_name="報工員", password_hash="saved-hash",
            role="production_worker", production_revision=15))
        conn.execute(PestRecord.__table__.insert().values(
            id=2, submission_id="c13efaa6-d594-4f20-b8c1-b7373f1b9b9a", kind="box", code="1F-01",
            location="1F", user_id=31, inspector="報工員", answers=[True, True, False, False]))
        conn.execute(PestPhoto.__table__.insert().values(id=3, record_id=2, size_bytes=3, data=b"pic"))
        conn.exec_driver_sql(
            "INSERT INTO patrol_production_jobs (id, token, name, created_by_id, created_at) "
            "VALUES (25, 'original-token', '藍莓(Việt quất)', 31, CURRENT_TIMESTAMP)")
        conn.exec_driver_sql(
            "INSERT INTO patrol_production_runs (id, user_id, job_id, workers, planned_quantity, "
            "started_at, ended_at, finished_recorded_at, actual_quantity, defect_quantity, deleted_at, version) "
            "VALUES (7,31,25,2,12,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,11,1,NULL,2),"
            "(8,31,25,2,12,CURRENT_TIMESTAMP,NULL,NULL,NULL,NULL,CURRENT_TIMESTAMP,3),"
            "(9,31,25,2,12,CURRENT_TIMESTAMP,NULL,NULL,NULL,NULL,NULL,1)")


def _check_upgrade(database):
    _version_23(database)
    assert upgrade_schema(database) == LATEST_VERSION
    assert upgrade_schema(database) == LATEST_VERSION
    with Session(database) as session:
        assert session.get(User, 31).production_revision == 15
        assert session.get(PestRecord, 2).answers == [True, True, False, False]
        assert session.get(PestPhoto, 3).data == b"pic"
        job = session.get(ProductionJob, 25)
        assert (job.token, job.name, job.kind) == ("original-token", "藍莓(Việt quất)", "finished")
        completed, deleted, pending = session.scalars(select(ProductionRun).order_by(ProductionRun.id))
        assert (completed.actual_quantity, completed.defect_quantity, completed.version) == (11, 1, 2)
        assert completed.finished_recorded_at == completed.ended_at == completed.started_at
        assert deleted.deleted_at is not None and deleted.version == 3
        assert pending.ended_at is None and pending.deleted_at is None
        for run in (completed, deleted, pending):
            assert (run.kind, run.kind_label, run.kind_vi) == ("finished", "製成品", "Thành phẩm")
            assert run.loss_rate is None
        job.kind = "semi"
        session.commit()
        assert (job.kind_label, job.kind_vi) == ("半成品", "Bán thành phẩm")
        assert completed.kind == pending.kind == "finished"

    jobs, runs = ProductionJob.__table__, ProductionRun.__table__
    with database.begin() as conn:
        # An older instance can finish writing records during a rolling deployment.
        conn.exec_driver_sql("INSERT INTO patrol_production_jobs (id, token, name, created_by_id, created_at) "
                             "VALUES (26, 'another-token', '新品', 31, CURRENT_TIMESTAMP)")
        conn.exec_driver_sql("INSERT INTO patrol_production_runs (id, user_id, job_id, workers, planned_quantity, started_at) "
                             "VALUES (10,31,26,1,1,CURRENT_TIMESTAMP)")
        assert conn.scalar(select(jobs.c.kind).where(jobs.c.id == 26)) == "finished"
        assert conn.scalar(select(runs.c.kind).where(runs.c.id == 10)) == "finished"
        for table in (jobs, runs):
            for kind in ("unknown", None):
                with pytest.raises(IntegrityError), conn.begin_nested():
                    conn.execute(table.update().values(kind=kind))
        complete = runs.update().where(runs.c.id == 7)
        active = runs.update().where(runs.c.id == 9)
        for invalid in (complete.values(loss_rate=0), active.values(kind="semi", loss_rate=1),
                        complete.values(kind="semi", loss_rate=-1), complete.values(kind="semi", loss_rate=100.01)):
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(invalid)
        for rate in (Decimal("0.00"), Decimal("100.00"), None, Decimal("2.50")):
            conn.execute(complete.values(kind="semi", loss_rate=rate))
            assert conn.scalar(select(runs.c.loss_rate).where(runs.c.id == 7)) == rate
    assert upgrade_schema(database) == LATEST_VERSION
    with Session(database) as session:
        run = session.get(ProductionRun, 7)
        assert (run.kind_label, run.kind_vi, run.loss_rate) == ("半成品", "Bán thành phẩm", Decimal("2.50"))


def test_upgrade_v23_sqlite():
    _check_upgrade(create_engine("sqlite:///:memory:"))


@pytest.mark.skipif(not os.environ.get("PATROL_TEST_POSTGRES_URL"), reason="Requires isolated local PostgreSQL")
def test_upgrade_v23_postgres(engine):
    _check_upgrade(engine)


def test_incompatible_partial_v23_upgrade_rolls_back():
    database = create_engine("sqlite:///:memory:")
    _version_23(database)
    with database.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE patrol_production_runs ADD COLUMN loss_rate INTEGER")
    with pytest.raises(SchemaMigrationError, match="manufacturing"):
        upgrade_schema(database)
    with database.connect() as conn:
        assert conn.scalars(select(SchemaVersion.version)).all() == [23]
        for model in (ProductionJob, ProductionRun):
            assert "kind" not in {c["name"] for c in inspect(conn).get_columns(model.__tablename__)}
