"""Preserve manufacturing and pest history across item kind and material workflow migrations."""
from datetime import datetime, timedelta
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


def _legacy_schema(database, version=23):
    upgrade_schema(database)
    with database.begin() as conn:
        # Reproduce the original NOT NULL and finish checks, not a v27 table with columns removed.
        conn.exec_driver_sql("DROP TABLE patrol_production_runs")
        conn.exec_driver_sql("ALTER TABLE patrol_production_jobs DROP COLUMN output_options")
        conn.exec_driver_sql("ALTER TABLE patrol_production_jobs DROP COLUMN deleted_at")
        if version == 23:
            conn.exec_driver_sql("ALTER TABLE patrol_production_jobs DROP COLUMN kind")
        key = "SERIAL" if conn.dialect.name == "postgresql" else "INTEGER"
        conn.exec_driver_sql(f"""
            CREATE TABLE patrol_production_runs (
                id {key} NOT NULL PRIMARY KEY,
                job_id INTEGER NOT NULL REFERENCES patrol_production_jobs(id),
                user_id INTEGER NOT NULL REFERENCES patrol_users(id),
                planned_quantity NUMERIC(15,3) NOT NULL, workers INTEGER NOT NULL,
                actual_quantity NUMERIC(15,3), defect_quantity NUMERIC(15,3),
                started_at TIMESTAMP NOT NULL, ended_at TIMESTAMP, finished_recorded_at TIMESTAMP,
                deleted_at TIMESTAMP, version INTEGER NOT NULL DEFAULT '1',
                CONSTRAINT production_positive_start CHECK (planned_quantity > 0 AND workers > 0),
                CONSTRAINT production_valid_finish CHECK ((ended_at IS NULL AND actual_quantity IS NULL AND defect_quantity IS NULL) OR (ended_at IS NOT NULL AND ended_at >= started_at AND actual_quantity IS NOT NULL AND defect_quantity IS NOT NULL AND defect_quantity >= 0 AND actual_quantity >= defect_quantity))
            )
        """)
        for index in ProductionRun.__table__.indexes:
            index.create(conn)
        if version == 26:
            conn.exec_driver_sql("ALTER TABLE patrol_production_runs ADD COLUMN kind VARCHAR(16) DEFAULT 'finished' "
                                 "NOT NULL CONSTRAINT production_kind CHECK (kind IN ('finished', 'semi'))")
            conn.exec_driver_sql("ALTER TABLE patrol_production_runs ADD COLUMN loss_rate NUMERIC(5,2) "
                                 "CONSTRAINT production_loss_rate CHECK (loss_rate IS NULL OR (kind = 'semi' AND "
                                 "ended_at IS NOT NULL AND loss_rate >= 0 AND loss_rate <= 100))")
        conn.execute(SchemaVersion.__table__.delete())
        conn.execute(SchemaVersion.__table__.insert().values(version=version))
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
        if version == 26:
            conn.exec_driver_sql("UPDATE patrol_production_jobs SET kind='semi'")
            conn.exec_driver_sql("UPDATE patrol_production_runs SET kind='semi'")
            conn.exec_driver_sql("UPDATE patrol_production_runs SET loss_rate=2.50 WHERE id=7")


def _check_upgrade(database):
    _legacy_schema(database)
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
    _legacy_schema(database)
    with database.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE patrol_production_runs ADD COLUMN loss_rate INTEGER")
    with pytest.raises(SchemaMigrationError, match="manufacturing"):
        upgrade_schema(database)
    with database.connect() as conn:
        assert conn.scalars(select(SchemaVersion.version)).all() == [23]
        for model in (ProductionJob, ProductionRun):
            assert "kind" not in {c["name"] for c in inspect(conn).get_columns(model.__tablename__)}


def _check_material_upgrade(database):
    _legacy_schema(database, 26)
    assert upgrade_schema(database) == LATEST_VERSION
    assert upgrade_schema(database) == LATEST_VERSION
    options = [{"name": "桑葚汁", "unit": "瓶"}, {"name": "桑葚肉", "unit": "包"}]
    with Session(database) as session:
        job = session.get(ProductionJob, 25)
        assert (job.token, job.kind, job.output_options) == ("original-token", "semi", None)
        assert job.deleted_at is None
        completed, deleted, pending = session.scalars(select(ProductionRun).order_by(ProductionRun.id))
        assert (completed.actual_quantity, completed.defect_quantity, completed.loss_rate) == (11, 1, Decimal("2.50"))
        assert deleted.deleted_at is not None and deleted.version == 3
        assert pending.ended_at is None and pending.deleted_at is None and pending.workers == 2
        assert session.get(PestPhoto, 3).data == b"pic"
        assert session.get(User, 31).production_revision == 15
        job.output_options = options
        session.commit()
        for run in (completed, deleted, pending):
            assert run.kind == "semi" and not run.is_material
            assert run.net_kg is run.yield_ratio is run.output_name is run.output_unit is None
        # The legacy open run can still finish with a manually entered loss after the job was configured.
        pending.ended_at = pending.started_at + timedelta(hours=1)
        pending.actual_quantity, pending.defect_quantity, pending.loss_rate = 12, 1, Decimal("1.25")
        session.commit()
        assert pending.loss_rate == Decimal("1.25")
        new = ProductionRun(id=10, user_id=31, job_id=25, kind="semi", output_options=job.output_options,
                            planned_quantity=Decimal("12.500"), defect_quantity=Decimal("0.125"))
        session.add(new)
        session.commit()
        assert new.is_material and new.workers is None
        assert (new.net_kg, new.yield_ratio) == (Decimal("12.375"), Decimal("0.99"))
        assert new.output_name is new.output_unit is new.output_quantity is None
        job.output_options = options[:1]
        session.commit()
        assert new.output_options == options
        end = new.started_at + timedelta(hours=2)

    jobs, runs = ProductionJob.__table__, ProductionRun.__table__
    with database.begin() as conn:
        active = runs.update().where(runs.c.id == 10)
        finish = active.values(ended_at=end, workers=2, output_index=1, output_quantity=12)
        invalid = [
            jobs.update().values(kind="finished"), jobs.update().values(output_options=[]),
            runs.update().where(runs.c.id == 7).values(workers=None),
            runs.update().where(runs.c.id == 9).values(output_quantity=1, output_index=0),
            active.values(kind="finished"), active.values(output_options=[]),
            active.values(planned_quantity=0), active.values(defect_quantity=None),
            active.values(defect_quantity=-1), active.values(defect_quantity=13),
            active.values(workers=1), active.values(output_index=0), active.values(output_quantity=1),
            finish.values(workers=None), finish.values(workers=0), finish.values(loss_rate=0),
            finish.values(actual_quantity=2), finish.values(ended_at=end - timedelta(days=1)),
            finish.values(output_index=None), finish.values(output_index=-1), finish.values(output_index=2),
            finish.values(output_quantity=None), finish.values(output_quantity=-1),
            finish.values(output_quantity=1_000_000_000_000),
            runs.insert().values(id=11, user_id=31, job_id=25, planned_quantity=1, workers=1),
        ]
        if conn.dialect.name == "sqlite":
            invalid.extend([finish.values(output_quantity=1.25), finish.values(output_index=0.5)])
        for statement in invalid:
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(statement)
        conn.execute(active.values(defect_quantity=Decimal("12.500")))
        conn.execute(finish.values(output_quantity=999_999_999_999))
        conn.execute(finish.values(output_quantity=0))
        conn.execute(jobs.update().where(jobs.c.id == 25).values(deleted_at=end))
    with Session(database) as session:
        run = session.get(ProductionRun, 10)
        assert run.job.deleted_at == end and run.job.token == "original-token"
        assert session.get(ProductionRun, 7).job_id == run.job_id
        assert run.net_kg == run.yield_ratio == 0
        assert (run.workers, run.output_name, run.output_unit, run.output_quantity) == (2, "桑葚肉", "包", 0)
        assert run.actual_quantity is run.loss_rate is None
    assert upgrade_schema(database) == LATEST_VERSION


def test_upgrade_v26_sqlite():
    _check_material_upgrade(create_engine("sqlite:///:memory:"))


@pytest.mark.skipif(not os.environ.get("PATROL_TEST_POSTGRES_URL"), reason="Requires isolated local PostgreSQL")
def test_upgrade_v26_postgres(engine):
    _check_material_upgrade(engine)


def test_partial_material_upgrade_rolls_back():
    database = create_engine("sqlite:///:memory:")
    _legacy_schema(database, 26)
    with database.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE patrol_production_runs ADD COLUMN output_quantity TEXT")
    with pytest.raises(SchemaMigrationError, match="manufacturing"):
        upgrade_schema(database)
    with database.connect() as conn:
        assert conn.scalars(select(SchemaVersion.version)).all() == [26]
        for model in (ProductionJob, ProductionRun):
            assert "output_options" not in {c["name"] for c in inspect(conn).get_columns(model.__tablename__)}
        assert conn.exec_driver_sql("SELECT workers FROM patrol_production_runs WHERE id=9").scalar_one() == 2


def _check_multiple_output_upgrade(database):
    upgrade_schema(database)
    runs = ProductionRun.__table__
    options = [{"name": "桑葚汁", "unit": "瓶"}, {"name": "桑葚肉", "unit": "包"}]
    with database.begin() as conn:
        conn.execute(User.__table__.insert().values(
            id=31, username="worker31", display_name="報工員", password_hash="saved-hash",
            role="production_worker", production_revision=15))
        conn.execute(ProductionJob.__table__.insert().values(
            id=25, name="桑葚", created_by_id=31, kind="semi", output_options=options))
        start = datetime(2026, 12, 30, 2, 0)
        insert = runs.insert().values(user_id=31, job_id=25, planned_quantity=500, defect_quantity=50,
                                      started_at=start)
        conn.execute(insert.values(id=7, workers=3, actual_quantity=500, ended_at=start))
        material = insert.values(kind="semi", output_options=options)
        conn.execute(material.values(id=8, workers=2, output_index=1, output_quantity=500, version=4, ended_at=start))
        conn.execute(material.values(id=9))
        conn.exec_driver_sql("ALTER TABLE patrol_production_runs DROP COLUMN additional_outputs")
        conn.execute(SchemaVersion.__table__.delete())
        conn.execute(SchemaVersion.__table__.insert().values(version=28))

    assert upgrade_schema(database) == LATEST_VERSION
    assert upgrade_schema(database) == LATEST_VERSION
    extra = [dict(index=1, quantity=85, workers=3)]
    with Session(database) as session:
        old, single, active = session.scalars(select(ProductionRun).order_by(ProductionRun.id))
        assert all(run.additional_outputs is None for run in (old, single, active))
        assert old.output_lines == active.output_lines == []
        assert single.version == 4 and single.output_lines == [
            dict(index=1, name="桑葚肉", unit="包", quantity=500, workers=2)]
        end = active.started_at + timedelta(hours=1)
    with database.begin() as conn:
        update = runs.update().where(runs.c.id == 9)
        finish = update.values(ended_at=end, output_index=0, output_quantity=400, workers=2)
        for bad in (runs.update().where(runs.c.id == 7).values(additional_outputs=extra),
                    update.values(additional_outputs=extra), finish.values(additional_outputs=[]),
                    finish.values(additional_outputs=extra * 2)):
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(bad)
        conn.execute(finish.values(additional_outputs=extra))
        conn.execute(ProductionJob.__table__.update().values(output_options=options[:1]))
    assert upgrade_schema(database) == LATEST_VERSION
    with Session(database) as session:
        completed = session.get(ProductionRun, 9)
        assert completed.output_lines == [
            dict(index=0, name="桑葚汁", unit="瓶", quantity=400, workers=2),
            dict(index=1, name="桑葚肉", unit="包", quantity=85, workers=3)]
        assert completed.net_kg == 450 and completed.yield_ratio == Decimal("0.9")
        completed.additional_outputs = None
        session.commit()
        assert len(completed.output_lines) == 1


def test_upgrade_v28_sqlite():
    _check_multiple_output_upgrade(create_engine("sqlite:///:memory:"))


@pytest.mark.skipif(not os.environ.get("PATROL_TEST_POSTGRES_URL"), reason="Requires isolated local PostgreSQL")
def test_upgrade_v28_postgres(engine):
    _check_multiple_output_upgrade(engine)
